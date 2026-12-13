// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {IAVAEvidencePolicyModule} from "../../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVACorrectionReview} from "../../src/core/interfaces/IAVACorrectionReview.sol";
import {IAVAPostTransitionHook} from "../../src/core/interfaces/IAVAPostTransitionHook.sol";
import {IAVAApplicationModule} from "../../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../src/interfaces/IRuleModuleIdentity.sol";
import {AVAChallengeExtension} from "../../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVALocalRuleRevisionPolicy} from "../../src/extensions/governance/AVALocalRuleRevisionPolicy.sol";
import {AVARecognisedRuleGovernance} from "../../src/extensions/governance/AVARecognisedRuleGovernance.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";

/// @notice The revised package accepts audited evidence and preserves the route for challenges.
contract StrictAuditedEvidencePolicy is IAVAEvidencePolicyModule, RuleModuleIdentity {
    error UnauditedEvidenceRejected(bytes32 evidenceTypeHash);

    bytes32 public immutable REQUIRED_AUDITED_TYPE;
    bytes32 public immutable CHALLENGE_EVIDENCE_TYPE;

    constructor(bytes32 requiredAuditedType_, bytes32 challengeEvidenceType_) {
        REQUIRED_AUDITED_TYPE = requiredAuditedType_;
        CHALLENGE_EVIDENCE_TYPE = challengeEvidenceType_;
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata context) external view {
        if (
            context.evidenceTypeHash != REQUIRED_AUDITED_TYPE
                && context.evidenceTypeHash != CHALLENGE_EVIDENCE_TYPE
        ) {
            revert UnauditedEvidenceRejected(context.evidenceTypeHash);
        }
    }

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure {}

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(REQUIRED_AUDITED_TYPE, CHALLENGE_EVIDENCE_TYPE));
    }
}

contract RevisionAuditPostHook is IAVAPostTransitionHook, RuleModuleIdentity {
    uint256 public observedTransitions;

    function onRecognisedStateTransition(TransitionContext calldata) external {
        ++observedTransitions;
    }
}

interface RevisionVm {
    function expectRevert(bytes calldata revertData) external;
}

/// @notice A correction finding supports a proposal to change the evidence rule. Activating the
///         new package carries over correction bindings and preserves records under the old package.
contract RuleRevisionUnderCorrectionPatternTest is RequestAllocationFixture {
    RevisionVm private constant rvm = RevisionVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.pattern.rule-revision.app.v1");
    bytes32 private constant BUSINESS_WORKFLOW = keccak256("ava.pattern.rule-revision.business.v1");
    bytes32 private constant BUSINESS_OBJECT = keccak256("ava.pattern.rule-revision.business.object.v1");
    bytes32 private constant UNAUDITED_EVIDENCE = keccak256("ava.pattern.rule-revision.ev.unaudited.v1");
    bytes32 private constant AUDITED_EVIDENCE = keccak256("ava.pattern.rule-revision.ev.audited.v1");
    bytes32 private constant CHALLENGE_EVIDENCE = keccak256("ava.pattern.rule-revision.ev.challenge.v1");
    bytes32 private constant CHALLENGER_SUBJECT = keccak256("pattern6.subject.challenger");
    address private constant CHALLENGER = address(0x6601);
    uint64 private constant REVISION_DELAY = 10;

    AVARecognisedRuleGovernance private governor;
    AVAChallengeExtension private challenges;
    RevisionAuditPostHook private postHook;
    PermissiveApplicationModule private appModule;
    uint256 private businessV1PackageId;
    uint256 private salt;

    function setUp() public {
        appModule = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appModule, keccak256("ava.rule-revision.proposal.v1"));

        bytes32[] memory electorate = new bytes32[](1);
        electorate[0] = _authority(ROLE_ALLOCATOR);
        AVALocalRuleRevisionPolicy revisionPolicy = new AVALocalRuleRevisionPolicy(
            identityRegistry, APP, REQUEST_WORKFLOW, REVISION_DELAY, true, true, electorate
        );

        AVACoreRulePackageRegistry.ModuleBinding[] memory baseGov = _coreBindings(appModule);
        AVACoreRulePackageRegistry.ModuleBinding[] memory govBindings =
            new AVACoreRulePackageRegistry.ModuleBinding[](20);
        for (uint256 i; i < baseGov.length; ++i) {
            govBindings[i] = baseGov[i];
        }
        govBindings[19] = _coreBinding(AVACapabilityKeys.RULE_REVISION, address(revisionPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "pattern6:governance-v2"
            ),
            requestPackageId,
            govBindings
        );

        businessV1PackageId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                BUSINESS_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("pattern6.business.compat"),
                "pattern6:business-v1"
            ),
            _coreBindings(appModule)
        );

        governor = new AVARecognisedRuleGovernance(kernel, REQUEST_WORKFLOW);
        challenges =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        postHook = new RevisionAuditPostHook();

        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(challenges));
        kernel.bindTransitionGuard(requestPackageId, address(challenges));
        kernel.bindSourceBoundTransitionRequester(businessV1PackageId, address(challenges));
        kernel.bindTransitionGuard(businessV1PackageId, address(challenges));
        kernel.bindPostTransitionHook(businessV1PackageId, address(postHook));

        packageRegistry.sealGovernance(APP, REQUEST_WORKFLOW, requestPackageId, governor);
        packageRegistry.sealGovernance(APP, BUSINESS_WORKFLOW, businessV1PackageId, governor);

        identityRegistry.assignSubject(CHALLENGER, APP, ROLE_SOURCE, CHALLENGER_SUBJECT, "pattern6:challenger");
        authorityMatrix.setPermission(APP, ROLE_SOURCE, governor.ACTION_PROPOSE_RULE_REVISION(), true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, governor.ACTION_REVISE_RULE(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_CLOSE_CHALLENGE, true);
    }

    function _registerAndVestBusinessState(uint256 pkgId, bytes32 evidenceType, bytes32 commitment)
        private
        returns (uint256 stateId)
    {
        uint256 s = ++salt;
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: BUSINESS_WORKFLOW,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(commitment, s, "ev")),
                evidenceTypeHash: evidenceType,
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern6:business-ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: BUSINESS_WORKFLOW,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: BUSINESS_OBJECT,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern6:business-obj"
            })
        );
        requestVm.stopPrank();

        requestVm.startPrank(VERIFIER_ACTOR);
        stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode("pattern6.form", s)),
                reasonURI: "pattern6:form"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();
    }

    function _challengeAndVoidBusinessState(uint256 targetStateId, uint256 targetPkgId)
        private
        returns (uint256 challengeId, uint256 caseId, uint256 findingId)
    {
        uint256 s = ++salt;
        requestVm.startPrank(CHALLENGER);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: BUSINESS_WORKFLOW,
                packageId: targetPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: CHALLENGER_SUBJECT,
                commitment: keccak256(abi.encode("pattern6.chal-ev", targetStateId, s)),
                evidenceTypeHash: CHALLENGE_EVIDENCE,
                disclosurePolicyId: requestPolicyId,
                authorityId: CHALLENGER_SUBJECT,
                uri: "pattern6:chal-ev"
            })
        );
        uint256 chalObjId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: BUSINESS_WORKFLOW,
                packageId: targetPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: keccak256("pattern6.challenge.obj"),
                objectCommitment: keccak256(abi.encode("pattern6.chal-obj", targetStateId, s)),
                parentObjectId: kernel.getRecognisedStateReference(targetStateId).governedObjectId,
                subjectId: CHALLENGER_SUBJECT,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256(abi.encode("pattern6.chal-meta", targetStateId, s)),
                authorityId: CHALLENGER_SUBJECT,
                uri: "pattern6:chal-obj"
            })
        );
        uint256 chalStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chalObjId,
                roleKey: ROLE_SOURCE,
                authorityId: CHALLENGER_SUBJECT,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256("pattern6.chal-form"),
                reasonURI: "pattern6:chal-form"
            })
        );
        challengeId = challenges.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP,
                workflowKey: BUSINESS_WORKFLOW,
                packageId: targetPkgId,
                challengeRecognisedStateId: chalStateId,
                challengedRecognisedStateId: targetStateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256("pattern6.defect-found"),
                reasonURI: "pattern6:defect-found"
            })
        );
        requestVm.stopPrank();

        requestVm.startPrank(VERIFIER_ACTOR);
        challenges.screenChallenge(challengeId, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        caseId = challenges.correctionReviewCaseIdByChallenge(challengeId);
        challenges.resolveChallenge(
            AVAChallengeExtension.ChallengeResolutionInput({
                challengeId: challengeId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                outcome: AVAChallengeExtension.ChallengeOutcome.Upheld,
                correctionStatus: AVACoreTypes.RecognisedStateStatus.Voided,
                reasonHash: keccak256("pattern6.upheld-defect"),
                reasonURI: "pattern6:upheld-defect",
                finding: _findingInput(true)
            })
        );
        requestVm.stopPrank();
        findingId = kernel.CORRECTIONS().findingIdByCase(caseId);
    }

    function testCorrectionDrivenRuleRevisionActivatesV2InheritsBindingsAndPreservesV1History() public {
        // The sealed v1 rule admits unaudited evidence as well as audited evidence.
        uint256 goodStateV1 = _registerAndVestBusinessState(
            businessV1PackageId, AUDITED_EVIDENCE, keccak256("pattern6.v1.good")
        );
        uint256 defectiveStateV1 = _registerAndVestBusinessState(
            businessV1PackageId, UNAUDITED_EVIDENCE, keccak256("pattern6.v1.defective")
        );
        bytes32 goodV1TxHash = keccak256(
            abi.encode(kernel.getRecognisedStateTransition(kernel.getRecognisedStateReference(goodStateV1).lastTransitionId))
        );

        // The review voids the affected state. Its case and finding identify the source of the revision.
        (, uint256 correctionCaseId, uint256 findingId) =
            _challengeAndVoidBusinessState(defectiveStateV1, businessV1PackageId);
        require(findingId != 0, "correction must produce recognised finding");
        require(
            kernel.getRecognisedStateReference(defectiveStateV1).status == AVACoreTypes.RecognisedStateStatus.Voided,
            "defective v1 state must be Voided"
        );
        bytes32 defectiveVoidTxHash = keccak256(
            abi.encode(
                kernel.getRecognisedStateTransition(kernel.getRecognisedStateReference(defectiveStateV1).lastTransitionId)
            )
        );

        // Bind the stricter evidence policy to v2.
        StrictAuditedEvidencePolicy strictPolicy = new StrictAuditedEvidencePolicy(AUDITED_EVIDENCE, CHALLENGE_EVIDENCE);
        AVACoreRulePackageRegistry.ModuleBinding[] memory v2Bindings = _coreBindings(appModule);
        v2Bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(strictPolicy));
        AVACoreRulePackageRegistry.PackageRegistrationInput memory v2Input = _corePackageInput(
            APP,
            BUSINESS_WORKFLOW,
            ROLE_PACKAGE,
            _authority(ROLE_PACKAGE),
            2,
            keccak256("pattern6.business.compat"),
            "pattern6:business-v2-strict"
        );
        bytes32 revCommit = packageRegistry.revisionCommitment(v2Input, businessV1PackageId, v2Bindings);

        // Sealing the package prevents direct replacement, even by the root administrator.
        requestVm.expectRevert();
        packageRegistry.supersedeRulePackage(v2Input, businessV1PackageId, v2Bindings);

        // The proposal cites the correction case, the finding and the revision commitment.
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 propEvId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode("pattern6.correction-evidence", correctionCaseId, findingId, revCommit)),
                evidenceTypeHash: keccak256("pattern6.governance.correction-basis"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern6:proposal-correction-evidence"
            })
        );
        uint256 propObjId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: governor.RULE_REVISION_OBJECT(),
                objectCommitment: revCommit,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: propEvId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: revCommit,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern6:proposal-v2"
            })
        );
        requestVm.stopPrank();

        requestVm.startPrank(VERIFIER_ACTOR);
        uint256 propStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: propObjId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("pattern6.prop.form"),
                reasonURI: "pattern6:prop-form"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(propStateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        uint256 propTxId = kernel.vestRecognisedState(_transitionInput(propStateId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();

        requestVm.prank(SOURCE_ACTOR);
        uint256 proposalId = governor.registerProposal(
            AVARecognisedRuleGovernance.ProposalInput({
                sourceStateId: propStateId,
                expectedSourceTransitionId: propTxId,
                expectedTargetPackageId: businessV1PackageId,
                correctionOfAppliedProposal: 0
            }),
            v2Input,
            v2Bindings,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );

        // The proposal cannot take effect before the delay elapses.
        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        governor.executeProposal(proposalId, v2Input, v2Bindings, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR));

        // After the delay, ratify the proposal and activate v2.
        requestVm.warp(block.timestamp + REVISION_DELAY + 1);
        requestVm.prank(ALLOCATOR_ACTOR);
        uint256 businessV2PackageId =
            governor.executeProposal(proposalId, v2Input, v2Bindings, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR));

        require(packageRegistry.getActivePackageId(APP, BUSINESS_WORKFLOW) == businessV2PackageId, "v2 must be active");
        require(packageRegistry.getRulePackageById(businessV1PackageId).version == 1, "v1 metadata preserved");
        require(packageRegistry.getRulePackageById(businessV2PackageId).version == 2, "v2 version is 2");

        // Activation carries over the requester, transition guard and post-transition hook together.
        require(kernel.governedBindingsInheritedFrom(businessV2PackageId) == businessV1PackageId, "inherited from v1");
        require(
            kernel.sourceBoundTransitionRequesterByPackage(businessV2PackageId) == address(challenges),
            "requester inherited"
        );
        require(address(kernel.transitionGuardByPackage(businessV2PackageId)) == address(challenges), "guard inherited");
        require(address(kernel.postTransitionHookByPackage(businessV2PackageId)) == address(postHook), "hook inherited");

        // The inheritance entry point also checks the caller.
        requestVm.prank(CHALLENGER);
        requestVm.expectRevert();
        kernel.inheritGovernedPackageBindings(businessV1PackageId, businessV2PackageId);

        // The original and voiding transitions remain verifiable under v1.
        require(
            kernel.getRecognisedStateReference(goodStateV1).packageId == businessV1PackageId
                && kernel.getRecognisedStateReference(goodStateV1).status == AVACoreTypes.RecognisedStateStatus.Vested,
            "good v1 state untouched"
        );
        require(
            keccak256(
                abi.encode(
                    kernel.getRecognisedStateTransition(kernel.getRecognisedStateReference(goodStateV1).lastTransitionId)
                )
            ) == goodV1TxHash,
            "good v1 transition hash unchanged"
        );
        require(
            keccak256(
                abi.encode(
                    kernel.getRecognisedStateTransition(
                        kernel.getRecognisedStateReference(defectiveStateV1).lastTransitionId
                    )
                )
            ) == defectiveVoidTxHash,
            "defective v1 void hash unchanged"
        );

        // New work follows the stricter v2 evidence rule.
        requestVm.prank(SOURCE_ACTOR);
        rvm.expectRevert(
            abi.encodeWithSelector(StrictAuditedEvidencePolicy.UnauditedEvidenceRejected.selector, UNAUDITED_EVIDENCE)
        );
        evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: BUSINESS_WORKFLOW,
                packageId: businessV2PackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256("pattern6.v2.rejected"),
                evidenceTypeHash: UNAUDITED_EVIDENCE,
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern6:v2-rejected"
            })
        );

        uint256 hookBefore = postHook.observedTransitions();
        uint256 stateV2 = _registerAndVestBusinessState(
            businessV2PackageId, AUDITED_EVIDENCE, keccak256("pattern6.v2.compliant")
        );
        require(postHook.observedTransitions() > hookBefore, "inherited post-hook fired on v2");

        // Challenge the new state through the inherited correction route.
        (, uint256 v2CaseId, uint256 v2FindingId) = _challengeAndVoidBusinessState(stateV2, businessV2PackageId);
        require(v2CaseId != 0 && v2FindingId != 0, "v2 immediately correctable via inherited bindings");
        require(
            kernel.getRecognisedStateReference(stateV2).status == AVACoreTypes.RecognisedStateStatus.Voided,
            "v2 state corrected"
        );
    }

    function testAdversarialBindingSubstitutionAtActivationFailsClosed() public {
        StrictAuditedEvidencePolicy strictPolicy = new StrictAuditedEvidencePolicy(AUDITED_EVIDENCE, CHALLENGE_EVIDENCE);
        AVACoreRulePackageRegistry.ModuleBinding[] memory committedBindings = _coreBindings(appModule);
        committedBindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(strictPolicy));
        AVACoreRulePackageRegistry.PackageRegistrationInput memory v2Input = _corePackageInput(
            APP,
            BUSINESS_WORKFLOW,
            ROLE_PACKAGE,
            _authority(ROLE_PACKAGE),
            2,
            keccak256("pattern6.business.compat"),
            "pattern6:business-v2-committed"
        );
        bytes32 revCommit = packageRegistry.revisionCommitment(v2Input, businessV1PackageId, committedBindings);

        uint256 propStateId = _createStateForCommitment(revCommit);
        uint256 propTxId = kernel.getRecognisedStateReference(propStateId).lastTransitionId;

        requestVm.prank(SOURCE_ACTOR);
        uint256 proposalId = governor.registerProposal(
            AVARecognisedRuleGovernance.ProposalInput({
                sourceStateId: propStateId,
                expectedSourceTransitionId: propTxId,
                expectedTargetPackageId: businessV1PackageId,
                correctionOfAppliedProposal: 0
            }),
            v2Input,
            committedBindings,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );

        requestVm.warp(block.timestamp + REVISION_DELAY + 1);
        // Activation rejects bindings that differ from those committed in the proposal.
        AVACoreRulePackageRegistry.ModuleBinding[] memory substitutedBindings = _coreBindings(appModule);
        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        governor.executeProposal(proposalId, v2Input, substitutedBindings, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR));
        require(
            packageRegistry.getActivePackageId(APP, BUSINESS_WORKFLOW) == businessV1PackageId,
            "substituted bindings must not activate"
        );
    }
}
