// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";

/// @notice Stateful DAG handler fuzzing single chains, diamonds, multi-parent joins, evidence revocations, and package upgrades.
contract RecognitionDependenciesHandler is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("deps.invariant.app");
    uint256 private constant MAX_NODES = 12;

    uint256[] private objectIds;
    uint256[] private stateIds;
    uint256[] private transitionIds;
    uint256[] private evidenceIds;
    uint256[] private packageIds;
    uint64 private packageVersion = 1;
    uint256 private nonce;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("deps.invariant.object"));
        // Seed two root nodes so the first invariant step already exercises non-empty batches.
        addNode(0, 0, 0);
        addNode(0, 0, 0);
    }

    /// @param parentMode 0 = root, 1 = single parent chain, 2 = two-parent diamond/join.
    function addNode(uint256 seedA, uint256 seedB, uint8 parentMode) public {
        if (objectIds.length >= MAX_NODES) return;
        uint8 mode = objectIds.length == 0 ? 0 : uint8(parentMode % 3);
        AVACoreTypes.SourceOccurrence[] memory deps;
        if (mode == 1) {
            uint256 idx = seedA % stateIds.length;
            deps = new AVACoreTypes.SourceOccurrence[](1);
            deps[0] = AVACoreTypes.SourceOccurrence(stateIds[idx], transitionIds[idx]);
        } else if (mode == 2 && stateIds.length >= 2) {
            uint256 idxA = seedA % stateIds.length;
            uint256 idxB = seedB % stateIds.length;
            if (idxA == idxB) idxB = (idxA + 1) % stateIds.length;
            if (stateIds[idxA] > stateIds[idxB]) (idxA, idxB) = (idxB, idxA);
            deps = new AVACoreTypes.SourceOccurrence[](2);
            deps[0] = AVACoreTypes.SourceOccurrence(stateIds[idxA], transitionIds[idxA]);
            deps[1] = AVACoreTypes.SourceOccurrence(stateIds[idxB], transitionIds[idxB]);
        } else {
            deps = new AVACoreTypes.SourceOccurrence[](0);
        }

        bytes32 tag = keccak256(abi.encode("deps.node", ++nonce));
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(tag, "ev")),
                evidenceTypeHash: keccak256("deps.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "test:deps-ev"
            })
        );
        AVAGovernanceKernel.GovernedObjectInput memory objInput = AVAGovernanceKernel.GovernedObjectInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            objectTypeKey: requestObjectTypeKey,
            objectCommitment: tag,
            parentObjectId: 0,
            subjectId: _authority(ROLE_SOURCE),
            evidenceReceiptId: evId,
            disclosurePolicyId: requestPolicyId,
            metadataHash: tag,
            authorityId: _authority(ROLE_SOURCE),
            uri: "test:deps-obj"
        });
        uint256 objId;
        if (deps.length == 0) {
            objId = kernel.registerGovernedObject(objInput);
        } else {
            (bool ok, bytes memory ret) = address(kernel)
                .call(abi.encodeCall(AVAGovernanceKernel.registerGovernedObjectWithDependencies, (objInput, deps)));
            if (!ok) {
                requestVm.stopPrank();
                return;
            }
            objId = abi.decode(ret, (uint256));
        }
        requestVm.stopPrank();

        requestVm.startPrank(VERIFIER_ACTOR);
        uint256 stId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: tag,
                reasonURI: "test:deps-form"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        uint256 trId = kernel.vestRecognisedState(_transitionInput(stId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();

        objectIds.push(objId);
        stateIds.push(stId);
        transitionIds.push(trId);
        evidenceIds.push(evId);
        packageIds.push(requestPackageId);
    }

    function revokeEvidence(uint256 seed) public {
        uint256 index = seed % evidenceIds.length;
        uint256 evId = evidenceIds[index];
        if (evidenceRegistry.getEvidenceReference(evId).status == AVACoreTypes.EvidenceStatus.Revoked) return;

        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            evId,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256(abi.encode("revoke", evId)),
            "test:revoke"
        );
        require(!evidenceRegistry.isEvidenceAvailableForPackage(evId, packageIds[index]), "revoked evidence usable");
    }

    function upgradePackage() public {
        if (packageVersion >= 4) return;
        ++packageVersion;
        requestPackageId = _registerRequestPackage(new PermissiveApplicationModule(APP), packageVersion);
    }

    function assertDifferentialInvariants() external view {
        uint256 len = objectIds.length;
        require(len > 0, "empty DAG");
        uint256[] memory ids = new uint256[](len);
        uint256[] memory evs = new uint256[](len);
        uint256[] memory pkgs = new uint256[](len);
        for (uint256 i; i < len; ++i) {
            ids[i] = objectIds[i];
            evs[i] = evidenceIds[i];
            pkgs[i] = packageIds[i];
        }

        // Differential check 1: dependenciesCurrentBatch must match single dependenciesCurrent on every node.
        bool[] memory batchCurrent = kernel.DEPENDENCIES().dependenciesCurrentBatch(ids);
        require(batchCurrent.length == len, "batch deps length mismatch");
        bool allCurrent = true;
        for (uint256 i; i < len; ++i) {
            bool single = kernel.DEPENDENCIES().dependenciesCurrent(ids[i]);
            require(batchCurrent[i] == single, "batch DAG memoizer diverged from single traversal");
            if (!single) allCurrent = false;
        }
        (bool requireAllOk,) = address(kernel.DEPENDENCIES())
            .staticcall(abi.encodeCall(kernel.DEPENDENCIES().requireAllCurrent, (ids)));
        require(requireAllOk == allCurrent, "requireAllCurrent diverged from dependenciesCurrent");

        // Differential check 2: areEvidenceAvailableForPackages must match single isEvidenceAvailableForPackage.
        bool[] memory batchAvail = evidenceRegistry.areEvidenceAvailableForPackages(evs, pkgs);
        require(batchAvail.length == len, "batch evidence length mismatch");
        for (uint256 i; i < len; ++i) {
            bool singleAvail = evidenceRegistry.isEvidenceAvailableForPackage(evs[i], pkgs[i]);
            require(batchAvail[i] == singleAvail, "batch evidence availability diverged from single call");
        }
    }
}

contract RecognitionDependenciesInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    RecognitionDependenciesHandler private handler;

    function setUp() public {
        handler = new RecognitionDependenciesHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](3);
        selectors[0] = RecognitionDependenciesHandler.addNode.selector;
        selectors[1] = RecognitionDependenciesHandler.revokeEvidence.selector;
        selectors[2] = RecognitionDependenciesHandler.upgradePackage.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantBatchDependenciesAndEvidenceMatchSingleCalls() public view {
        handler.assertDifferentialInvariants();
    }
}
