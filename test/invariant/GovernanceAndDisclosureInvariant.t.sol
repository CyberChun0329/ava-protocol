// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {AVAChallengeExtension} from "../../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVARecognisedRuleGovernance} from "../../src/extensions/governance/AVARecognisedRuleGovernance.sol";
import {AVALocalRuleRevisionPolicy} from "../../src/extensions/governance/AVALocalRuleRevisionPolicy.sol";
import {AVAPrivacyRegistry} from "../../src/extensions/privacy/AVAPrivacyRegistry.sol";
import {AVAEvidenceResourceBinding} from "../../src/extensions/privacy/AVAEvidenceResourceBinding.sol";
import {AVAGovernedDisclosure} from "../../src/extensions/privacy/AVAGovernedDisclosure.sol";
import {AVARequestAllocation} from "../../src/extensions/requests/AVARequestAllocation.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";

contract RuleGovernanceInvariantHandler is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("inv.rule-gov.app");
    bytes32 private constant BUSINESS = keccak256("inv.rule-gov.business");
    uint64 private constant DELAY = 5;

    AVARecognisedRuleGovernance public governor;
    address public boundChallenges;
    uint256 public businessPackageId;
    uint256[] public businessHistory;
    uint256[] public proposalIds;
    mapping(uint256 => uint256) public proposalBasePackage;
    mapping(uint256 => string) private proposalUriById;
    mapping(uint256 => uint256) public observedActivationId;
    mapping(uint256 => uint256) public observedReplacementId;
    bool public invalidSuccess;
    uint256 private nonce;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("ava.rule-revision.proposal.v1"));
        bytes32[] memory electorate = new bytes32[](3);
        electorate[0] = _authority(ROLE_ALLOCATOR);
        electorate[1] = _authority(ROLE_SOURCE);
        electorate[2] = _authority(ROLE_VERIFIER);
        AVALocalRuleRevisionPolicy revisionPolicy = new AVALocalRuleRevisionPolicy(
            identityRegistry, APP, REQUEST_WORKFLOW, DELAY, true, true, electorate
        );
        AVACoreRulePackageRegistry.ModuleBinding[] memory baseBindings = _bindingsFor(requestPackageId);
        AVACoreRulePackageRegistry.ModuleBinding[] memory govBindings =
            new AVACoreRulePackageRegistry.ModuleBinding[](baseBindings.length + 1);
        for (uint256 i; i < baseBindings.length; ++i) {
            govBindings[i] = baseBindings[i];
        }
        govBindings[baseBindings.length] = _coreBinding(AVACapabilityKeys.RULE_REVISION, address(revisionPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _nextInput(REQUEST_WORKFLOW, requestPackageId, "inv:gov-bootstrap"), requestPackageId, govBindings
        );

        businessPackageId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP, BUSINESS, ROLE_PACKAGE, _authority(ROLE_PACKAGE), 1, keccak256("inv.biz.compat"), "inv:biz-v1"
            ),
            _coreBindings(new PermissiveApplicationModule(APP))
        );
        businessHistory.push(businessPackageId);

        governor = new AVARecognisedRuleGovernance(kernel, REQUEST_WORKFLOW);
        AVAChallengeExtension challenges =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        boundChallenges = address(challenges);
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(challenges));
        kernel.bindTransitionGuard(requestPackageId, address(challenges));
        kernel.bindSourceBoundTransitionRequester(businessPackageId, address(challenges));
        kernel.bindTransitionGuard(businessPackageId, address(challenges));
        packageRegistry.sealGovernance(APP, REQUEST_WORKFLOW, requestPackageId, governor);
        packageRegistry.sealGovernance(APP, BUSINESS, businessPackageId, governor);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, governor.ACTION_PROPOSE_RULE_REVISION(), true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, governor.ACTION_REVISE_RULE(), true);
    }

    function proposeRevision() public {
        if (proposalIds.length >= 16) return;
        uint256 baseId = businessPackageId;
        uint256 seq = ++nonce;
        string memory uri = string(abi.encodePacked("inv:biz-next-", _uintToString(seq)));
        AVACoreRulePackageRegistry.PackageRegistrationInput memory next = _nextInput(BUSINESS, baseId, uri);
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _bindingsFor(baseId);
        bytes32 revCommit = packageRegistry.revisionCommitment(next, baseId, bindings);
        bytes32 propCommit = governor.proposalCommitmentFor(revCommit, 0);

        requestVm.prank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode("gov.ev", seq, propCommit)),
                evidenceTypeHash: keccak256("inv.gov.support"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "inv:gov-ev"
            })
        );
        bytes32 ruleRevObjType = governor.RULE_REVISION_OBJECT();
        requestVm.prank(SOURCE_ACTOR);
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: ruleRevObjType,
                objectCommitment: propCommit,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: propCommit,
                authorityId: _authority(ROLE_SOURCE),
                uri: "inv:gov-obj"
            })
        );
        requestVm.prank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: propCommit,
                reasonURI: "inv:gov-state"
            })
        );
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        AVARecognisedRuleGovernance.ProposalInput memory pInput = AVARecognisedRuleGovernance.ProposalInput(
            stateId, kernel.getRecognisedStateReference(stateId).lastTransitionId, baseId, 0
        );
        requestVm.prank(SOURCE_ACTOR);
        (bool ok, bytes memory ret) = address(governor)
            .call(
                abi.encodeCall(
                    AVARecognisedRuleGovernance.registerProposal,
                    (pInput, next, bindings, ROLE_SOURCE, _authority(ROLE_SOURCE))
                )
            );
        if (ok) {
            uint256 pid = abi.decode(ret, (uint256));
            proposalIds.push(pid);
            proposalBasePackage[pid] = baseId;
            proposalUriById[pid] = uri;
        }
    }

    function executeRevision(uint256 seed) public {
        if (proposalIds.length == 0) return;
        uint256 pid = proposalIds[seed % proposalIds.length];
        uint256 baseId = proposalBasePackage[pid];
        AVACoreRulePackageRegistry.PackageRegistrationInput memory next =
            _nextInput(BUSINESS, baseId, proposalUriById[pid]);
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _bindingsFor(baseId);
        bool alreadyExecuted = observedActivationId[pid] != 0;
        bool staleBase = baseId != businessPackageId;

        requestVm.prank(ALLOCATOR_ACTOR);
        (bool ok, bytes memory ret) = address(governor)
            .call(
                abi.encodeCall(
                    AVARecognisedRuleGovernance.executeProposal,
                    (pid, next, bindings, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR))
                )
            );
        if (ok) {
            if (alreadyExecuted || staleBase) invalidSuccess = true;
            uint256 replacement = abi.decode(ret, (uint256));
            AVARecognisedRuleGovernance.ProposalRecord memory rec = governor.getProposal(pid);
            observedActivationId[pid] = rec.activationId;
            observedReplacementId[pid] = replacement;
            businessPackageId = replacement;
            businessHistory.push(replacement);
        }
    }

    function warpForward(uint8 delta) public {
        requestVm.warp(block.timestamp + (uint256(delta) % 10) + 1);
    }

    function _uintToString(uint256 value) private pure returns (string memory) {
        if (value == 0) return "0";
        uint256 temp = value;
        uint256 digits;
        while (temp != 0) {
            ++digits;
            temp /= 10;
        }
        bytes memory buf = new bytes(digits);
        while (value != 0) {
            --digits;
            buf[digits] = bytes1(uint8(48 + (value % 10)));
            value /= 10;
        }
        return string(buf);
    }

    function _nextInput(bytes32 workflow, uint256 previous, string memory uri)
        private
        view
        returns (AVACoreRulePackageRegistry.PackageRegistrationInput memory)
    {
        AVACoreRulePackageRegistry.RulePackage memory old = packageRegistry.getRulePackageById(previous);
        return _corePackageInput(
            APP, workflow, ROLE_PACKAGE, _authority(ROLE_PACKAGE), old.version + 1, old.compatibilityKey, uri
        );
    }

    function _bindingsFor(uint256 packageId)
        private
        view
        returns (AVACoreRulePackageRegistry.ModuleBinding[] memory result)
    {
        bytes32[] memory keys = packageRegistry.getCapabilityKeys(packageId);
        result = new AVACoreRulePackageRegistry.ModuleBinding[](keys.length);
        for (uint256 i; i < keys.length; ++i) {
            result[i] = _coreBinding(keys[i], packageRegistry.getModule(packageId, keys[i]));
        }
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "duplicate or stale rule governance execution succeeded");
        require(
            packageRegistry.getActivePackageId(APP, BUSINESS) == businessHistory[businessHistory.length - 1],
            "active business package mismatch"
        );
        for (uint256 i; i < businessHistory.length; ++i) {
            uint256 pkgId = businessHistory[i];
            AVACoreRulePackageRegistry.RulePackage memory pkg = packageRegistry.getRulePackageById(pkgId);
            require(pkg.version == i + 1, "business package version non-monotonic");
            if (i > 0) require(pkgId > businessHistory[i - 1], "business package id non-monotonic");
            require(
                kernel.sourceBoundTransitionRequesterByPackage(pkgId) == boundChallenges,
                "business package lost inherited source-bound requester"
            );
            require(
                address(kernel.transitionGuardByPackage(pkgId)) == boundChallenges,
                "business package lost inherited transition guard"
            );
        }
        for (uint256 i; i < proposalIds.length; ++i) {
            uint256 pid = proposalIds[i];
            AVARecognisedRuleGovernance.ProposalRecord memory rec = governor.getProposal(pid);
            if (observedActivationId[pid] != 0) {
                require(rec.activationId == observedActivationId[pid], "activationId mutated");
                require(
                    governor.getActivation(rec.activationId).replacementPackageId == observedReplacementId[pid],
                    "replacementPackageId mutated"
                );
            }
        }
    }
}

contract RuleGovernanceInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    RuleGovernanceInvariantHandler private handler;

    function setUp() public {
        handler = new RuleGovernanceInvariantHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](3);
        selectors[0] = RuleGovernanceInvariantHandler.proposeRevision.selector;
        selectors[1] = RuleGovernanceInvariantHandler.executeRevision.selector;
        selectors[2] = RuleGovernanceInvariantHandler.warpForward.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantRuleGovernanceSingleActivationAndMonotonicVersions() public view {
        handler.assertInvariants();
    }
}

contract GovernedDisclosureInvariantHandler is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("inv.disclosure.app");
    bytes32 private constant OBJECT = keccak256("inv.disclosure.object");
    bytes32 private constant CASE_ID = keccak256("inv.disclosure.case");
    bytes32 private constant RESOURCE = keccak256("inv.disclosure.resource");
    bytes32 private constant MATERIAL = keccak256("inv.disclosure.identity");
    bytes32 private constant PERSONA = keccak256("inv.disclosure.persona");
    bytes32 private constant READER = keccak256("inv.disclosure.panel");
    bytes32 private constant PURPOSE = keccak256("inv.disclosure.adjudicate");
    bytes32 private constant RESPONSE = keccak256("inv.disclosure.authorize");
    bytes32 private constant BURDEN = keccak256("inv.disclosure.burden");

    AVAPrivacyRegistry public privacy;
    AVAEvidenceResourceBinding public bindings;
    AVAGovernedDisclosure public executor;
    uint256 public targetEvidenceId;

    uint256[] public requestIds;
    mapping(uint256 => AVAGovernedDisclosure.DisclosureParameters) private paramsByRequest;
    mapping(uint256 => bytes32) public receiptHashByRequest;
    mapping(uint256 => bool) public withdrawnByRequest;
    mapping(uint256 => bool) public fencedEffectByRequest;
    uint256 public activeExecutedRequestId;
    bool public activeRevoked;
    bool public invalidSuccess;
    uint256 private reqNonce;

    constructor() {
        requestVm.warp(1000);
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), OBJECT);
        privacy = new AVAPrivacyRegistry(authorityMatrix);
        bindings = new AVAEvidenceResourceBinding(privacy, evidenceRegistry);
        executor = new AVAGovernedDisclosure(
            privacy, requestAllocation, bindings, APP, REQUEST_WORKFLOW, OBJECT, RESPONSE, BURDEN
        );
        authorityMatrix.setPermission(APP, ROLE_SOURCE, requestAllocation.ACTION_FILE_REQUEST_CHALLENGE(), true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, requestAllocation.ACTION_RESOLVE_REQUEST_CHALLENGE(), true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, privacy.MANAGE_POLICY(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, privacy.MANAGE_CASE(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, privacy.REGISTER_RESOURCE(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, privacy.GRANT_ACCESS(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, bindings.BIND_EVIDENCE(), true);

        AVAPrivacyRegistry.Rule[] memory rules = new AVAPrivacyRegistry.Rule[](1);
        rules[0] = AVAPrivacyRegistry.Rule(MATERIAL, READER, PURPOSE, 1, 1000, address(executor));
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 policyId = privacy.publishPolicy(APP, ROLE_SOURCE, _authority(ROLE_SOURCE), rules);
        privacy.openCase(CASE_ID, APP, policyId, ROLE_SOURCE, _authority(ROLE_SOURCE));
        privacy.setMember(CASE_ID, PERSONA, READER, 10_000, true, ROLE_SOURCE, _authority(ROLE_SOURCE));
        privacy.registerResource(
            RESOURCE, CASE_ID, MATERIAL, keccak256("inv.ciphertext"), ROLE_SOURCE, _authority(ROLE_SOURCE)
        );
        targetEvidenceId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256("inv.ciphertext"),
                evidenceTypeHash: keccak256("sha256.encrypted-envelope.v1"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: bindings.uriFor(RESOURCE)
            })
        );
        bindings.bindEvidence(targetEvidenceId, RESOURCE, ROLE_SOURCE, _authority(ROLE_SOURCE));
        requestVm.stopPrank();
        createApprovedDisclosure(200);
    }

    function createApprovedDisclosure(uint16 leaseDelta) public {
        if (requestIds.length >= 12 || block.timestamp >= 8_500) return;
        uint64 expiresAt = uint64(block.timestamp + 50 + ((uint256(leaseDelta) + ++reqNonce) % 400));
        uint64 deadline = uint64(block.timestamp + 500 + reqNonce);
        uint256 memberGen = privacy.membershipGeneration(CASE_ID, PERSONA, READER);
        uint256 grantRev = privacy.grantRevision(RESOURCE, PERSONA, READER, PURPOSE);
        AVAGovernedDisclosure.DisclosureParameters memory params = AVAGovernedDisclosure.DisclosureParameters(
            RESOURCE, PERSONA, READER, PURPOSE, expiresAt, memberGen, grantRev
        );
        bytes32 pHash = executor.parametersHash(params);
        bytes32 commit = requestAllocation.commitmentFor(APP, address(executor), RESPONSE, pHash, BURDEN, deadline);
        bytes32 supportRes = keccak256(abi.encode("inv.support.res", evidenceRegistry.nextEvidenceId()));
        bytes32 supportHash = keccak256(abi.encode("inv.support.ct", commit));

        requestVm.startPrank(SOURCE_ACTOR);
        privacy.registerResource(supportRes, CASE_ID, MATERIAL, supportHash, ROLE_SOURCE, _authority(ROLE_SOURCE));
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: supportHash,
                evidenceTypeHash: keccak256("sha256.encrypted-envelope.v1"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: bindings.uriFor(supportRes)
            })
        );
        bindings.bindEvidence(evId, supportRes, ROLE_SOURCE, _authority(ROLE_SOURCE));
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT,
                objectCommitment: commit,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commit,
                authorityId: _authority(ROLE_SOURCE),
                uri: "inv:disc-req"
            })
        );
        requestVm.stopPrank();
        requestVm.startPrank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: commit,
                reasonURI: "inv:disc-state"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();

        uint256 reqId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE, pHash, BURDEN, deadline)
        );
        _approveRequest(reqId);
        requestIds.push(reqId);
        paramsByRequest[reqId] = params;
    }

    function executeDisclosure(uint256 seed) public {
        if (requestIds.length == 0) return;
        uint256 reqId = requestIds[seed % requestIds.length];
        bool alreadyExecuted = receiptHashByRequest[reqId] != bytes32(0);
        bool withdrawn = withdrawnByRequest[reqId];
        AVAGovernedDisclosure.DisclosureParameters memory params = paramsByRequest[reqId];

        (bool ok,) = address(executor).call(abi.encodeCall(AVAGovernedDisclosure.executeDisclosure, (reqId, params)));
        if (ok) {
            if (alreadyExecuted || withdrawn) invalidSuccess = true;
            receiptHashByRequest[reqId] = keccak256(abi.encode(executor.getReceipt(reqId)));
            activeExecutedRequestId = reqId;
            activeRevoked = false;
        }
    }

    function withdrawConcern(uint256 seed) public {
        if (requestIds.length == 0) return;
        uint256 reqId = requestIds[seed % requestIds.length];
        bool executed = receiptHashByRequest[reqId] != bytes32(0);
        bytes32 fCommit = keccak256(abi.encode("inv.wd.f", reqId, evidenceRegistry.nextEvidenceId()));
        requestVm.prank(SOURCE_ACTOR);
        uint256 fEv = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: fCommit,
                evidenceTypeHash: keccak256("inv.wd"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "inv:wd-f"
            })
        );
        requestVm.prank(SOURCE_ACTOR);
        (bool fOk, bytes memory fRet) = address(requestAllocation)
            .call(
                abi.encodeCall(
                    AVARequestAllocation.fileRequestChallenge,
                    (
                        reqId,
                        executed
                            ? AVARequestAllocation.ChallengeTarget.Effect
                            : AVARequestAllocation.ChallengeTarget.Allocation,
                        fEv,
                        ROLE_SOURCE,
                        _authority(ROLE_SOURCE),
                        keccak256(abi.encode("inv.concern", reqId, fEv))
                    )
                )
            );
        if (!fOk) return;
        uint256 chId = abi.decode(fRet, (uint256));
        bytes32 dCommit = keccak256(abi.encode("inv.wd.d", chId, evidenceRegistry.nextEvidenceId()));
        requestVm.prank(VERIFIER_ACTOR);
        uint256 dEv = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_VERIFIER,
                subjectId: _authority(ROLE_VERIFIER),
                commitment: dCommit,
                evidenceTypeHash: keccak256("inv.wd.dec"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_VERIFIER),
                uri: "inv:wd-d"
            })
        );
        requestVm.prank(VERIFIER_ACTOR);
        (bool rOk,) = address(requestAllocation)
            .call(
                abi.encodeCall(
                    AVARequestAllocation.resolveRequestChallenge,
                    (
                        AVARequestAllocation.ResolutionInput({
                            challengeId: chId,
                            expectedPreviousResolutionId: requestAllocation.lastResolutionIdByRequest(reqId),
                            roleKey: ROLE_VERIFIER,
                            authorityId: _authority(ROLE_VERIFIER),
                            decisionEvidenceId: dEv,
                            outcome: executed
                                ? AVARequestAllocation.ResolutionOutcome.Residual
                                : AVARequestAllocation.ResolutionOutcome.Withdrawn,
                            reasonHash: keccak256(abi.encode("inv.wd.reason", chId)),
                            remedy: AVARequestAllocation.RemedyTerms(address(0), address(0), 0),
                            finding: _findingInput(true)
                        })
                    )
                )
            );
        if (rOk) {
            if (executed) fencedEffectByRequest[reqId] = true;
            else withdrawnByRequest[reqId] = true;
        }
    }

    function revokeAccess() public {
        requestVm.prank(SOURCE_ACTOR);
        (bool ok,) = address(privacy)
            .call(
                abi.encodeCall(
                    AVAPrivacyRegistry.revokeAccess,
                    (RESOURCE, PERSONA, READER, PURPOSE, ROLE_SOURCE, _authority(ROLE_SOURCE))
                )
            );
        if (ok) activeRevoked = true;
    }

    function warpForward(uint8 delta) public {
        requestVm.warp(block.timestamp + (uint256(delta) % 60) + 1);
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "duplicate or withdrawn disclosure execution succeeded");
        // Every executed disclosure receipt remains immutable history forever.
        for (uint256 i; i < requestIds.length; ++i) {
            uint256 reqId = requestIds[i];
            if (receiptHashByRequest[reqId] != bytes32(0)) {
                require(
                    keccak256(abi.encode(executor.getReceipt(reqId))) == receiptHashByRequest[reqId],
                    "disclosure receipt mutated"
                );
                if (fencedEffectByRequest[reqId]) {
                    require(!executor.isGrantCurrent(reqId), "post-execution challenged grant still reports current");
                }
            }
        }
        // If the most recently executed grant was fenced by an effect challenge or revoked, privacy.canAccess must fail closed.
        if (activeExecutedRequestId != 0 && (fencedEffectByRequest[activeExecutedRequestId] || activeRevoked)) {
            require(!privacy.canAccess(RESOURCE, PERSONA, READER, PURPOSE), "fenced disclosure grant remained accessible");
        }
    }
}

contract GovernedDisclosureInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    GovernedDisclosureInvariantHandler private handler;

    function setUp() public {
        handler = new GovernedDisclosureInvariantHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](5);
        selectors[0] = GovernedDisclosureInvariantHandler.createApprovedDisclosure.selector;
        selectors[1] = GovernedDisclosureInvariantHandler.executeDisclosure.selector;
        selectors[2] = GovernedDisclosureInvariantHandler.withdrawConcern.selector;
        selectors[3] = GovernedDisclosureInvariantHandler.revokeAccess.selector;
        selectors[4] = GovernedDisclosureInvariantHandler.warpForward.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantGovernedDisclosureFencingAndReceiptImmutability() public view {
        handler.assertInvariants();
    }
}
