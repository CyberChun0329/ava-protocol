// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {
    AVAStandingRecordExtension,
    AVAAllocationRecordExtension,
    AVAConsequenceRecordExtension
} from "../../src/extensions/downstream/AVADownstreamRecordExtensions.sol";
import {IAVAStandingRevision} from "../../src/extensions/standing/IAVAStandingRevision.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";

/// @notice Stateful handler fuzzing standing, allocation, and consequence recording across Attribution and Verification states.
contract DownstreamRecordInvariantHandler is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("downstream.invariant.app");
    bytes32 private constant OBJECT_TYPE = keccak256("downstream.invariant.object");
    bytes32 private constant REASON = keccak256("downstream.invariant.reason");
    uint256 private constant MAX_STATES = 16;

    AVAStandingRecordExtension public standing;
    AVAAllocationRecordExtension public allocations;
    AVAConsequenceRecordExtension public consequences;

    uint256[] private stateIds;
    uint256 private nonce;
    bool public nonVerificationAccepted;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), OBJECT_TYPE);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_STANDING_UPDATE, true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_CONSEQUENCE, true);

        standing = new AVAStandingRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry, IAVAStandingRevision(address(0))
        );
        allocations = new AVAAllocationRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );
        consequences = new AVAConsequenceRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );

        // Seed both Attribution and Verification vested states before fuzz calls begin.
        createState(false);
        createState(true);
    }

    function createState(bool verified) public {
        if (stateIds.length >= MAX_STATES) return;
        AVACoreTypes.Stage stage = verified ? AVACoreTypes.Stage.Verification : AVACoreTypes.Stage.Attribution;
        bytes32 tag = keccak256(abi.encode("downstream.inv.state", ++nonce));

        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evidenceId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(tag, "ev")),
                evidenceTypeHash: keccak256("downstream.inv.ev"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "test:downstream-inv-ev"
            })
        );
        uint256 objectId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: tag,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evidenceId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: tag,
                authorityId: _authority(ROLE_SOURCE),
                uri: "test:downstream-inv-obj"
            })
        );
        requestVm.stopPrank();

        requestVm.startPrank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: stage,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: tag,
                reasonURI: "test:downstream-inv-form"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();

        stateIds.push(stateId);
    }

    function recordStanding(uint256 seed, int16 rawDelta) public {
        (bool found, uint256 stateId, AVAGovernanceKernel.RecognisedStateReference memory state) = _pickState(seed);
        if (!found) return;
        int256 delta = rawDelta == 0 ? int256(1) : int256(rawDelta);
        _callDownstream(
            address(standing),
            abi.encodeCall(
                AVAStandingRecordExtension.recordStandingUpdate,
                (
                    AVAStandingRecordExtension.StandingInput({
                        recognisedStateId: stateId,
                        roleKey: ROLE_ALLOCATOR,
                        authorityId: _authority(ROLE_ALLOCATOR),
                        subjectId: _authority(ROLE_SOURCE),
                        evidenceId: state.evidenceReceiptId,
                        dimensionKey: keccak256(abi.encode("dimension", ++nonce)),
                        delta: delta,
                        reasonHash: REASON,
                        uri: "test:inv-standing"
                    })
                )
            ),
            state.stage
        );
    }

    function recordAllocation(uint256 seed, uint16 rawUnits) public {
        (bool found, uint256 stateId, AVAGovernanceKernel.RecognisedStateReference memory state) = _pickState(seed);
        if (!found) return;
        _callDownstream(
            address(allocations),
            abi.encodeCall(
                AVAAllocationRecordExtension.recordAllocation,
                (
                    AVAAllocationRecordExtension.AllocationInput({
                        recognisedStateId: stateId,
                        roleKey: ROLE_ALLOCATOR,
                        authorityId: _authority(ROLE_ALLOCATOR),
                        subjectId: _authority(ROLE_SOURCE),
                        evidenceId: state.evidenceReceiptId,
                        allocationKindKey: keccak256(abi.encode("alloc", ++nonce)),
                        units: uint256(rawUnits % 10_000) + 1,
                        reasonHash: REASON,
                        uri: "test:inv-allocation"
                    })
                )
            ),
            state.stage
        );
    }

    function recordConsequence(uint256 seed) public {
        (bool found, uint256 stateId, AVAGovernanceKernel.RecognisedStateReference memory state) = _pickState(seed);
        if (!found) return;
        _callDownstream(
            address(consequences),
            abi.encodeCall(
                AVAConsequenceRecordExtension.recordConsequence,
                (
                    AVAConsequenceRecordExtension.ConsequenceInput({
                        recognisedStateId: stateId,
                        roleKey: ROLE_ALLOCATOR,
                        authorityId: _authority(ROLE_ALLOCATOR),
                        subjectId: _authority(ROLE_SOURCE),
                        evidenceId: state.evidenceReceiptId,
                        consequenceKindKey: keccak256(abi.encode("conseq", ++nonce)),
                        reasonHash: REASON,
                        uri: "test:inv-consequence"
                    })
                )
            ),
            state.stage
        );
    }

    function _pickState(uint256 seed)
        private
        view
        returns (bool found, uint256 stateId, AVAGovernanceKernel.RecognisedStateReference memory state)
    {
        if (stateIds.length == 0) return (false, 0, state);
        stateId = stateIds[seed % stateIds.length];
        state = kernel.getRecognisedStateReference(stateId);
        return (true, stateId, state);
    }

    function _callDownstream(address target, bytes memory payload, AVACoreTypes.Stage stage) private {
        requestVm.prank(ALLOCATOR_ACTOR);
        (bool ok,) = target.call(payload);
        if (ok && stage != AVACoreTypes.Stage.Verification) {
            nonVerificationAccepted = true;
        }
    }

    function assertAllDownstreamRecordsRequireVerificationStage() external view {
        require(!nonVerificationAccepted, "non-verification state accepted by downstream extension");

        uint256 standingCount = standing.nextStandingUpdateId();
        for (uint256 id = 1; id < standingCount; ++id) {
            uint256 stateId = standing.getStandingUpdate(id).recognisedStateId;
            require(
                kernel.getRecognisedStateReference(stateId).stage == AVACoreTypes.Stage.Verification,
                "standing record references non-verification state"
            );
        }

        uint256 allocationCount = allocations.nextAllocationId();
        for (uint256 id = 1; id < allocationCount; ++id) {
            uint256 stateId = allocations.getAllocation(id).recognisedStateId;
            require(
                kernel.getRecognisedStateReference(stateId).stage == AVACoreTypes.Stage.Verification,
                "allocation record references non-verification state"
            );
        }

        uint256 consequenceCount = consequences.nextConsequenceId();
        for (uint256 id = 1; id < consequenceCount; ++id) {
            uint256 stateId = consequences.getConsequence(id).recognisedStateId;
            require(
                kernel.getRecognisedStateReference(stateId).stage == AVACoreTypes.Stage.Verification,
                "consequence record references non-verification state"
            );
        }
    }
}

contract DownstreamRecordInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    DownstreamRecordInvariantHandler private handler;

    function setUp() public {
        handler = new DownstreamRecordInvariantHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](4);
        selectors[0] = DownstreamRecordInvariantHandler.createState.selector;
        selectors[1] = DownstreamRecordInvariantHandler.recordStanding.selector;
        selectors[2] = DownstreamRecordInvariantHandler.recordAllocation.selector;
        selectors[3] = DownstreamRecordInvariantHandler.recordConsequence.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantEveryDownstreamRecordBelongsToVerificationStage() public view {
        handler.assertAllDownstreamRecordsRequireVerificationStage();
    }
}
