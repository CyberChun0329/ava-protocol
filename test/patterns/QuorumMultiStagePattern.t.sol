// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {IAVATransitionRuleModule, IAVAVerificationModule} from "../../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVAApplicationModule} from "../../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../src/interfaces/IRuleModuleIdentity.sol";
import {AVARequestAllocation} from "../../src/extensions/requests/AVARequestAllocation.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";

/// @notice Combined recognition needs at least M current, matching claims from distinct verifier accounts and subjects.
///         Each input points to a specific source transition.
contract QuorumSynthesisRuleModule is IAVAVerificationModule, IAVATransitionRuleModule, RuleModuleIdentity {
    error QuorumNotMet(uint256 provided, uint256 required);
    error InvalidPeerClaimObject(uint256 dependencyStateId);
    error PeerClaimNotVested(uint256 dependencyStateId);
    error PeerClaimMismatch(bytes32 expectedClaim, bytes32 actualClaim);
    error DuplicateVerifierInQuorum(address verifier);
    error DuplicateVerifierSubjectInQuorum(bytes32 authorityId);
    error DependenciesStale(uint256 governedObjectId);

    AVAGovernanceKernel public immutable KERNEL;
    bytes32 public immutable PEER_CLAIM_TYPE;
    bytes32 public immutable SYNTHESIS_TYPE;
    uint256 public immutable REQUIRED_QUORUM;

    constructor(
        AVAGovernanceKernel kernel_,
        bytes32 peerClaimType_,
        bytes32 synthesisType_,
        uint256 requiredQuorum_
    ) {
        if (requiredQuorum_ < 2) revert AVACoreTypes.InvalidState(requiredQuorum_);
        KERNEL = kernel_;
        PEER_CLAIM_TYPE = peerClaimType_;
        SYNTHESIS_TYPE = synthesisType_;
        REQUIRED_QUORUM = requiredQuorum_;
    }

    function validateVerification(IAVAApplicationModule.RecognisedStateFormationContext calldata context) external view {
        if (context.objectTypeKey == SYNTHESIS_TYPE) {
            _validateQuorum(context.governedObjectId);
        }
    }

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata context) external view {
        if (context.objectTypeKey == SYNTHESIS_TYPE && context.toStatus == AVACoreTypes.RecognisedStateStatus.Vested) {
            _validateQuorum(context.governedObjectId);
        }
    }

    function _validateQuorum(uint256 synthesisObjectId) private view {
        AVACoreTypes.SourceOccurrence[] memory deps = KERNEL.DEPENDENCIES().getDependencies(synthesisObjectId);
        if (deps.length < REQUIRED_QUORUM) {
            revert QuorumNotMet(deps.length, REQUIRED_QUORUM);
        }
        if (!KERNEL.DEPENDENCIES().dependenciesCurrent(synthesisObjectId)) {
            revert DependenciesStale(synthesisObjectId);
        }

        bytes32 expectedClaimKey = KERNEL.getGovernedObject(synthesisObjectId).metadataHash;
        address[] memory seenVerifiers = new address[](deps.length);
        bytes32[] memory seenAuthorities = new bytes32[](deps.length);

        for (uint256 i; i < deps.length; ++i) {
            AVAGovernanceKernel.RecognisedStateReference memory depState =
                KERNEL.getRecognisedStateReference(deps[i].recognisedStateId);
            if (depState.status != AVACoreTypes.RecognisedStateStatus.Vested) {
                revert PeerClaimNotVested(deps[i].recognisedStateId);
            }
            AVACoreTypes.GovernedObjectRecord memory depObj = KERNEL.getGovernedObject(depState.governedObjectId);
            if (depObj.objectTypeKey != PEER_CLAIM_TYPE) {
                revert InvalidPeerClaimObject(deps[i].recognisedStateId);
            }
            if (depObj.metadataHash != expectedClaimKey) {
                revert PeerClaimMismatch(expectedClaimKey, depObj.metadataHash);
            }

            AVACoreTypes.RecognisedStateTransitionRecord memory depTx =
                KERNEL.getRecognisedStateTransition(deps[i].transitionId);
            address verifier = depTx.createdBy;
            bytes32 authority = depTx.authorityId;

            for (uint256 j; j < i; ++j) {
                if (seenVerifiers[j] == verifier) revert DuplicateVerifierInQuorum(verifier);
                if (seenAuthorities[j] == authority) revert DuplicateVerifierSubjectInQuorum(authority);
            }
            seenVerifiers[i] = verifier;
            seenAuthorities[i] = authority;
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(address(KERNEL), PEER_CLAIM_TYPE, SYNTHESIS_TYPE, REQUIRED_QUORUM));
    }
}

contract QuorumTransitionRequester is RuleModuleIdentity {
    function change(AVAGovernanceKernel kernel_, AVAGovernanceKernel.SourceBoundTransitionInput calldata input) external {
        kernel_.requestSourceBoundTransition(input);
    }
}

contract QuorumExecutor {
    uint256 public executedCount;

    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 response, bytes32 params) external {
        allocation.consume(requestId, response, params, msg.sender);
        ++executedCount;
        allocation.complete(requestId, keccak256(abi.encode("pattern2.effect", requestId, executedCount)));
    }
}

interface QuorumVm {
    function expectRevert(bytes calldata revertData) external;
}

/// @notice Two distinct peer verifiers can support the combined recognition.
contract QuorumMultiStagePatternTest is RequestAllocationFixture {
    QuorumVm private constant qvm = QuorumVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.pattern.quorum-multistage.app.v1");
    bytes32 private constant PEER_CLAIM_TYPE = keccak256("ava.pattern.quorum.peer-claim.v1");
    bytes32 private constant SYNTHESIS_TYPE = keccak256("ava.pattern.quorum.synthesis.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.pattern.quorum.response.v1");
    bytes32 private constant PARAMETERS = keccak256("ava.pattern.quorum.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.pattern.quorum.burden.v1");
    bytes32 private constant CLAIM_KEY_ALPHA = keccak256("ava.pattern.quorum.claim.alpha");
    bytes32 private constant CLAIM_KEY_BETA = keccak256("ava.pattern.quorum.claim.beta");

    address private constant VERIFIER_1 = address(0xF1);
    address private constant VERIFIER_2 = address(0xF2);
    address private constant VERIFIER_3 = address(0xF3);
    bytes32 private constant VERIFIER_1_SUBJECT = keccak256("pattern2.verifier.1");
    bytes32 private constant VERIFIER_2_SUBJECT = keccak256("pattern2.verifier.2");
    bytes32 private constant VERIFIER_3_SUBJECT = keccak256("pattern2.verifier.3");
    bytes32 private constant ROLE_VERIFIER_ALIAS = keccak256("pattern2.role.verifier.alias");

    QuorumSynthesisRuleModule private quorumModule;
    QuorumTransitionRequester private transitionRequester;
    QuorumExecutor private executor;
    uint256 private nonce;

    function setUp() public {
        PermissiveApplicationModule appMod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appMod, SYNTHESIS_TYPE);

        quorumModule = new QuorumSynthesisRuleModule(kernel, PEER_CLAIM_TYPE, SYNTHESIS_TYPE, 2);
        transitionRequester = new QuorumTransitionRequester();
        executor = new QuorumExecutor();

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(quorumModule));
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(quorumModule));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "pattern:quorum-v2"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(transitionRequester));

        identityRegistry.assignSubject(VERIFIER_1, APP, ROLE_VERIFIER, VERIFIER_1_SUBJECT, "pattern2:v1");
        identityRegistry.assignSubject(VERIFIER_2, APP, ROLE_VERIFIER, VERIFIER_2_SUBJECT, "pattern2:v2");
        identityRegistry.assignSubject(VERIFIER_3, APP, ROLE_VERIFIER, VERIFIER_3_SUBJECT, "pattern2:v3");
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
    }

    function _formPeerClaim(bytes32 claimKey, address verifier, bytes32 verifierRole, bytes32 verifierSubject)
        private
        returns (AVACoreTypes.SourceOccurrence memory occ)
    {
        uint256 salt = ++nonce;
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(claimKey, verifier, salt, "ev")),
                evidenceTypeHash: keccak256("pattern2.peer-evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern2:peer-ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: PEER_CLAIM_TYPE,
                objectCommitment: keccak256(abi.encode(claimKey, verifier, salt, "obj")),
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: claimKey,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern2:peer-obj"
            })
        );
        requestVm.stopPrank();

        requestVm.startPrank(verifier);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: verifierRole,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode("peer.form", salt)),
                reasonURI: "pattern2:peer-form"
            })
        );
        kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: verifierRole,
                authorityId: verifierSubject,
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256(abi.encode("peer.chal", salt)),
                reasonURI: "pattern2:peer-chal"
            })
        );
        uint256 vestTx = kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: verifierRole,
                authorityId: verifierSubject,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256(abi.encode("peer.vest", salt)),
                reasonURI: "pattern2:peer-vest"
            })
        );
        requestVm.stopPrank();
        occ = AVACoreTypes.SourceOccurrence(stateId, vestTx);
    }

    function _registerSynthesisObject(
        bytes32 claimKey,
        bytes32 exactCommitment,
        AVACoreTypes.SourceOccurrence[] memory deps
    ) private returns (uint256 objectId) {
        uint256 salt = ++nonce;
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(exactCommitment, salt, "syn-ev")),
                evidenceTypeHash: keccak256("pattern2.synthesis-evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern2:syn-ev"
            })
        );
        AVAGovernanceKernel.GovernedObjectInput memory input = AVAGovernanceKernel.GovernedObjectInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            objectTypeKey: SYNTHESIS_TYPE,
            objectCommitment: exactCommitment,
            parentObjectId: 0,
            subjectId: _authority(ROLE_SOURCE),
            evidenceReceiptId: evId,
            disclosurePolicyId: requestPolicyId,
            metadataHash: claimKey,
            authorityId: _authority(ROLE_SOURCE),
            uri: "pattern2:syn-obj"
        });
        objectId = deps.length == 0
            ? kernel.registerGovernedObject(input)
            : kernel.registerGovernedObjectWithDependencies(input, deps);
        requestVm.stopPrank();
    }

    function _vestSynthesis(uint256 synthesisObjId) private returns (uint256 stateId) {
        requestVm.startPrank(VERIFIER_ACTOR);
        stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: synthesisObjId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("syn.form"),
                reasonURI: "pattern2:syn-form"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();
    }

    function testPositiveTwoOfThreeDistinctVerifiersFormSynthesisAndAllocate() public {
        AVACoreTypes.SourceOccurrence memory p1 = _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_1, ROLE_VERIFIER, VERIFIER_1_SUBJECT);
        AVACoreTypes.SourceOccurrence memory p2 = _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_2, ROLE_VERIFIER, VERIFIER_2_SUBJECT);

        AVACoreTypes.SourceOccurrence[] memory deps = new AVACoreTypes.SourceOccurrence[](2);
        deps[0] = p1;
        deps[1] = p2;

        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
        );
        uint256 synObjId = _registerSynthesisObject(CLAIM_KEY_ALPHA, commitment, deps);
        uint256 synStateId = _vestSynthesis(synObjId);

        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(synStateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );
        _approveRequest(requestId);
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
        require(requestAllocation.getRequest(requestId).completed, "2-of-3 quorum allocation must complete");
    }

    function testInsufficientQuorumFailsClosed() public {
        AVACoreTypes.SourceOccurrence memory p1 = _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_1, ROLE_VERIFIER, VERIFIER_1_SUBJECT);
        AVACoreTypes.SourceOccurrence[] memory singleDep = new AVACoreTypes.SourceOccurrence[](1);
        singleDep[0] = p1;

        uint256 synObjId = _registerSynthesisObject(CLAIM_KEY_ALPHA, keccak256("pattern2.insufficient"), singleDep);

        requestVm.prank(VERIFIER_ACTOR);
        qvm.expectRevert(abi.encodeWithSelector(QuorumSynthesisRuleModule.QuorumNotMet.selector, 1, 2));
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: synObjId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("syn.insufficient"),
                reasonURI: "pattern2:syn-insufficient"
            })
        );
    }

    function testAdversarialDuplicateVerifierGamingFailsClosedEvenWithAliasRole() public {
        // Assign the same account a second role and subject to test whether it can count twice.
        bytes32 v1AliasSubject = keccak256("pattern2.verifier.1.alias");
        identityRegistry.assignSubject(VERIFIER_1, APP, ROLE_VERIFIER_ALIAS, v1AliasSubject, "pattern2:v1-alias");
        authorityMatrix.setPermission(APP, ROLE_VERIFIER_ALIAS, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER_ALIAS, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER_ALIAS, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, true);

        AVACoreTypes.SourceOccurrence memory p1a =
            _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_1, ROLE_VERIFIER, VERIFIER_1_SUBJECT);
        AVACoreTypes.SourceOccurrence memory p1b =
            _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_1, ROLE_VERIFIER_ALIAS, v1AliasSubject);

        AVACoreTypes.SourceOccurrence[] memory dupDeps = new AVACoreTypes.SourceOccurrence[](2);
        dupDeps[0] = p1a;
        dupDeps[1] = p1b;

        uint256 synObjId = _registerSynthesisObject(CLAIM_KEY_ALPHA, keccak256("pattern2.dup-verifier"), dupDeps);

        requestVm.prank(VERIFIER_ACTOR);
        qvm.expectRevert(abi.encodeWithSelector(QuorumSynthesisRuleModule.DuplicateVerifierInQuorum.selector, VERIFIER_1));
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: synObjId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("syn.dup"),
                reasonURI: "pattern2:syn-dup"
            })
        );
    }

    function testAdversarialCrossClaimMixingFailsClosed() public {
        AVACoreTypes.SourceOccurrence memory pAlpha =
            _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_1, ROLE_VERIFIER, VERIFIER_1_SUBJECT);
        AVACoreTypes.SourceOccurrence memory pBeta =
            _formPeerClaim(CLAIM_KEY_BETA, VERIFIER_2, ROLE_VERIFIER, VERIFIER_2_SUBJECT);

        AVACoreTypes.SourceOccurrence[] memory mixed = new AVACoreTypes.SourceOccurrence[](2);
        mixed[0] = pAlpha;
        mixed[1] = pBeta;

        uint256 synObjId = _registerSynthesisObject(CLAIM_KEY_ALPHA, keccak256("pattern2.mixed"), mixed);

        requestVm.prank(VERIFIER_ACTOR);
        qvm.expectRevert(
            abi.encodeWithSelector(QuorumSynthesisRuleModule.PeerClaimMismatch.selector, CLAIM_KEY_ALPHA, CLAIM_KEY_BETA)
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: synObjId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("syn.mixed"),
                reasonURI: "pattern2:syn-mixed"
            })
        );
    }

    function testUpstreamInvalidationOfOneOfMBreaksLiveRelianceWithoutRewritingHistory() public {
        AVACoreTypes.SourceOccurrence memory p1 = _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_1, ROLE_VERIFIER, VERIFIER_1_SUBJECT);
        AVACoreTypes.SourceOccurrence memory p2 = _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_2, ROLE_VERIFIER, VERIFIER_2_SUBJECT);
        AVACoreTypes.SourceOccurrence memory p3 = _formPeerClaim(CLAIM_KEY_ALPHA, VERIFIER_3, ROLE_VERIFIER, VERIFIER_3_SUBJECT);

        AVACoreTypes.SourceOccurrence[] memory deps12 = new AVACoreTypes.SourceOccurrence[](2);
        deps12[0] = p1;
        deps12[1] = p2;

        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 commitment1 = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
        );
        uint256 synObjId = _registerSynthesisObject(CLAIM_KEY_ALPHA, commitment1, deps12);
        uint256 synStateId = _vestSynthesis(synObjId);
        uint256 synLastTxBefore = kernel.getRecognisedStateReference(synStateId).lastTransitionId;

        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(synStateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );
        _approveRequest(requestId);
        require(kernel.DEPENDENCIES().dependenciesCurrent(synObjId), "quorum initially current");

        // Correct one of the two source recognitions.
        uint256 corrEvidenceId = kernel.getRecognisedStateReference(p1.recognisedStateId).evidenceReceiptId;
        transitionRequester.change(
            kernel,
            AVAGovernanceKernel.SourceBoundTransitionInput({
                recognisedStateId: p1.recognisedStateId,
                expectedTransitionId: p1.transitionId,
                decisionPackageId: requestPackageId,
                sourceRecordId: 1,
                decisionEvidenceReceiptId: corrEvidenceId,
                disclosureTargetId: kernel.getRecognisedStateReference(p1.recognisedStateId).governedObjectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                actionKey: AVACoreTypes.ACTION_RESOLVE_CHALLENGE,
                decisionHash: keccak256("pattern2.void-p1"),
                toStatus: AVACoreTypes.RecognisedStateStatus.Voided,
                kind: AVACoreTypes.TransitionKind.ChallengeCorrection,
                reasonHash: keccak256("pattern2.p1-defect"),
                reasonURI: "pattern2:p1-defect"
            })
        );

        // The combined record remains in history but can no longer support new work.
        require(!kernel.DEPENDENCIES().dependenciesCurrent(synObjId), "broken quorum must fail closed");
        require(requestAllocation.SUPPORT().occurrenceChanged(requestId), "request support must report changed");
        require(
            kernel.getRecognisedStateReference(synStateId).lastTransitionId == synLastTxBefore,
            "synthesis history must not be rewritten"
        );

        requestVm.expectRevert();
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);

        // Form a new quorum with the two remaining sources.
        AVACoreTypes.SourceOccurrence[] memory deps23 = new AVACoreTypes.SourceOccurrence[](2);
        deps23[0] = p2;
        deps23[1] = p3;
        bytes32 params2 = keccak256("ava.pattern.quorum.params.v2");
        bytes32 commitment2 = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, params2, BURDEN, expiry
        );
        uint256 freshSynObjId = _registerSynthesisObject(CLAIM_KEY_ALPHA, commitment2, deps23);
        uint256 freshSynStateId = _vestSynthesis(freshSynObjId);
        uint256 freshRequestId = _createRequest(
            AVARequestAllocation.RequestInput(freshSynStateId, address(executor), RESPONSE_CLASS, params2, BURDEN, expiry)
        );
        _approveRequest(freshRequestId);
        executor.execute(requestAllocation, freshRequestId, RESPONSE_CLASS, params2);
        require(requestAllocation.getRequest(freshRequestId).completed, "fresh [p2,p3] quorum must complete");
    }
}
