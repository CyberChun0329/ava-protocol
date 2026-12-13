// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {
    IAVAAntiAbusePolicyModule,
    IAVAAuthorityPolicyModule,
    IAVAChallengePolicyModule,
    IAVAEvidencePolicyModule
} from "../../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVACorrectionReview} from "../../src/core/interfaces/IAVACorrectionReview.sol";
import {IAVAApplicationModule} from "../../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../src/interfaces/IRuleModuleIdentity.sol";
import {AVAChallengeExtension} from "../../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVARequestAllocation, AVARequestCorrectionActions} from "../../src/extensions/requests/AVARequestAllocation.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";

/// @notice Block ordinary resolution and evidence intake to test whether an independent reviewer
///         can still hear the appeal.
contract CapturedDomainAppealPolicy is
    IAVAChallengePolicyModule,
    IAVAAuthorityPolicyModule,
    IAVAAntiAbusePolicyModule,
    IAVAEvidencePolicyModule,
    RuleModuleIdentity
{
    error DomainAppealVetoed();
    error DomainEvidenceVetoed();

    bytes32 public immutable BLOCKED_EVIDENCE_TYPE;
    bool public domainBlocksResolutions;

    constructor(bytes32 blockedEvidenceType_) {
        BLOCKED_EVIDENCE_TYPE = blockedEvidenceType_;
    }

    function setDomainBlocksResolutions(bool blocked) external {
        domainBlocksResolutions = blocked;
    }

    function validateChallenge(ChallengeContext calldata context) external view {
        if (
            domainBlocksResolutions
                && (context.actionKey == AVACoreTypes.ACTION_RESOLVE_CHALLENGE
                    || context.actionKey == AVACoreTypes.ACTION_RESOLVE_REQUEST_CHALLENGE)
        ) {
            revert DomainAppealVetoed();
        }
    }

    function validateAuthority(AuthorityContext calldata context) external view {
        if (
            domainBlocksResolutions
                && (context.actionKey == AVACoreTypes.ACTION_RESOLVE_CHALLENGE
                    || context.actionKey == AVACoreTypes.ACTION_RESOLVE_REQUEST_CHALLENGE)
        ) {
            revert DomainAppealVetoed();
        }
    }

    function validateAntiAbuse(AntiAbuseContext calldata context) external view {
        if (
            domainBlocksResolutions
                && (context.actionKey == AVACoreTypes.ACTION_RESOLVE_CHALLENGE
                    || context.actionKey == AVACoreTypes.ACTION_RESOLVE_REQUEST_CHALLENGE)
        ) {
            revert DomainAppealVetoed();
        }
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata context) external view {
        if (domainBlocksResolutions && context.evidenceTypeHash == BLOCKED_EVIDENCE_TYPE) {
            revert DomainEvidenceVetoed();
        }
    }

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure {}

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return BLOCKED_EVIDENCE_TYPE;
    }
}

contract AppealRemedyToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract AppealExecutor {
    uint256 public executedCount;

    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 response, bytes32 params) external {
        allocation.consume(requestId, response, params, msg.sender);
        ++executedCount;
        allocation.complete(requestId, keccak256(abi.encode("pattern3.effect", requestId, executedCount)));
    }
}

interface AppealVm {
    function expectRevert(bytes calldata revertData) external;
}

/// @notice A second level of review can correct a decision. Compensation requires separate authority.
contract MultiLevelAppealPatternTest is RequestAllocationFixture {
    AppealVm private constant avm = AppealVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.pattern.multilevel-appeal.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.pattern.appeal.object.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.pattern.appeal.response.v1");
    bytes32 private constant PARAMETERS = keccak256("ava.pattern.appeal.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.pattern.appeal.burden.v1");
    bytes32 private constant REVIEW_EVIDENCE_TYPE = keccak256("ava.pattern.appeal.review-support.v1");

    bytes32 private constant ROLE_CONSTITUTIONAL_REVIEW = keccak256("ava.pattern.appeal.role.constitutional-review.v1");
    bytes32 private constant CHALLENGER_SUBJECT = keccak256("pattern3.subject.challenger");
    bytes32 private constant REVIEWER_SUBJECT = keccak256("pattern3.subject.constitutional-reviewer");

    address private constant CHALLENGER = address(0xA301);
    address private constant CONSTITUTIONAL_REVIEWER = address(0xA302);
    address private constant BENEFICIARY = address(0xA303);
    address private constant TREASURY = address(0xA304);

    AVAChallengeExtension private challenges;
    IAVACorrectionReview private corrections;
    CapturedDomainAppealPolicy private domainPolicy;
    AppealExecutor private executor;
    AppealRemedyToken private remedyToken;
    uint256 private saltCounter;

    function setUp() public {
        PermissiveApplicationModule appMod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appMod, OBJECT_TYPE);

        challenges =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        corrections = IAVACorrectionReview(address(kernel.CORRECTIONS()));
        domainPolicy = new CapturedDomainAppealPolicy(REVIEW_EVIDENCE_TYPE);
        executor = new AppealExecutor();
        remedyToken = new AppealRemedyToken();

        AVACoreRulePackageRegistry.ModuleBinding[] memory base = _coreBindings(appMod);
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = new AVACoreRulePackageRegistry.ModuleBinding[](20);
        for (uint256 i; i < base.length; ++i) {
            bindings[i] = base[i];
        }
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(domainPolicy));
        bindings[6] = _coreBinding(AVACapabilityKeys.CHALLENGE_POLICY, address(domainPolicy));
        bindings[7] = _coreBinding(AVACapabilityKeys.AUTHORITY_POLICY, address(domainPolicy));
        bindings[19] = _coreBinding(AVACapabilityKeys.ANTI_ABUSE, address(domainPolicy));

        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "pattern:appeal-v2"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(challenges));
        kernel.bindTransitionGuard(requestPackageId, address(challenges));

        identityRegistry.assignSubject(CHALLENGER, APP, ROLE_SOURCE, CHALLENGER_SUBJECT, "pattern3:challenger");
        identityRegistry.assignSubject(
            CONSTITUTIONAL_REVIEWER, APP, ROLE_CONSTITUTIONAL_REVIEW, REVIEWER_SUBJECT, "pattern3:reviewer"
        );

        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVARequestCorrectionActions.FILE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_CLOSE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVARequestCorrectionActions.RESOLVE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_CONSTITUTIONAL_REVIEW, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);
        authorityMatrix.setPermission(APP, ROLE_CONSTITUTIONAL_REVIEW, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
    }

    function _fileAndScreenSourceChallenge(uint256 targetStateId)
        private
        returns (uint256 challengeId, uint256 caseId)
    {
        uint256 s = ++saltCounter;
        requestVm.startPrank(CHALLENGER);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: CHALLENGER_SUBJECT,
                commitment: keccak256(abi.encode("appeal.ev", targetStateId, s)),
                evidenceTypeHash: keccak256("pattern3.filing-evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: CHALLENGER_SUBJECT,
                uri: "pattern3:filing-ev"
            })
        );
        uint256 chalObjId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: keccak256("pattern3.challenge.object"),
                objectCommitment: keccak256(abi.encode("appeal.obj", targetStateId, s)),
                parentObjectId: kernel.getRecognisedStateReference(targetStateId).governedObjectId,
                subjectId: CHALLENGER_SUBJECT,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256(abi.encode("appeal.meta", targetStateId, s)),
                authorityId: CHALLENGER_SUBJECT,
                uri: "pattern3:chal-obj"
            })
        );
        uint256 chalStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chalObjId,
                roleKey: ROLE_SOURCE,
                authorityId: CHALLENGER_SUBJECT,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256("pattern3.chal-form"),
                reasonURI: "pattern3:chal-form"
            })
        );
        challengeId = challenges.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                challengeRecognisedStateId: chalStateId,
                challengedRecognisedStateId: targetStateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256("pattern3.appeal-reason"),
                reasonURI: "pattern3:appeal-reason"
            })
        );
        requestVm.stopPrank();

        requestVm.prank(VERIFIER_ACTOR);
        challenges.screenChallenge(challengeId, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        caseId = challenges.correctionReviewCaseIdByChallenge(challengeId);
    }

    function _registerReviewSupport(uint256 caseId) private returns (uint256 supportId) {
        uint256 s = ++saltCounter;
        requestVm.prank(CONSTITUTIONAL_REVIEWER);
        supportId = evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_CONSTITUTIONAL_REVIEW,
                subjectId: REVIEWER_SUBJECT,
                commitment: keccak256(abi.encode("pattern3.review-support", caseId, s)),
                evidenceTypeHash: REVIEW_EVIDENCE_TYPE,
                disclosurePolicyId: requestPolicyId,
                authorityId: REVIEWER_SUBJECT,
                uri: "pattern3:review-support"
            }),
            corrections,
            caseId
        );
    }

    function testLevel1DomainChallengeAndLevel2ConstitutionalOverrideWhenDomainBlocks() public {
        // Approve a request that relies on the original recognised state.
        uint64 expiry = uint64(block.timestamp + 1 days);
        uint256 sourceStateId = _createRequestState(address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry);
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(sourceStateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );
        _approveRequest(requestId);

        AVAGovernanceKernel.RecognisedStateReference memory beforeState = kernel.getRecognisedStateReference(sourceStateId);
        bytes32 initialTransitionHash =
            keccak256(abi.encode(kernel.getRecognisedStateTransition(beforeState.lastTransitionId)));

        // File the challenge and complete screening.
        (uint256 challengeId, uint256 caseId) = _fileAndScreenSourceChallenge(sourceStateId);
        uint256 screenTxId = challenges.getChallenge(challengeId).lastTransitionId;
        bytes32 screenTxHash = keccak256(abi.encode(challenges.getChallengeTransition(screenTxId)));

        // The first review route now rejects both resolution and new review evidence.
        domainPolicy.setDomainBlocksResolutions(true);

        requestVm.prank(VERIFIER_ACTOR);
        avm.expectRevert(abi.encodeWithSelector(CapturedDomainAppealPolicy.DomainAppealVetoed.selector));
        challenges.resolveChallenge(
            AVAChallengeExtension.ChallengeResolutionInput({
                challengeId: challengeId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                outcome: AVAChallengeExtension.ChallengeOutcome.Upheld,
                correctionStatus: AVACoreTypes.RecognisedStateStatus.Voided,
                reasonHash: keccak256("pattern3.level1-attempt"),
                reasonURI: "pattern3:level1-attempt",
                finding: _findingInput(true)
            })
        );

        // Using the review evidence type at the ordinary entry point does not bypass the veto.
        requestVm.prank(CONSTITUTIONAL_REVIEWER);
        avm.expectRevert(abi.encodeWithSelector(CapturedDomainAppealPolicy.DomainEvidenceVetoed.selector));
        evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_CONSTITUTIONAL_REVIEW,
                subjectId: REVIEWER_SUBJECT,
                commitment: keccak256("pattern3.ordinary-blocked"),
                evidenceTypeHash: REVIEW_EVIDENCE_TYPE,
                disclosurePolicyId: requestPolicyId,
                authorityId: REVIEWER_SUBJECT,
                uri: "pattern3:ordinary-blocked"
            })
        );

        // The independent reviewer can still withdraw the challenged recognition.
        uint256 reviewSupportId = _registerReviewSupport(caseId);
        requestVm.prank(CONSTITUTIONAL_REVIEWER);
        uint256 reviewId = corrections.review(
            IAVACorrectionReview.ReviewInput({
                caseId: caseId,
                expectedTargetVersion: beforeState.lastTransitionId,
                outcome: IAVACorrectionReview.Outcome.Withdrawn,
                evidenceId: reviewSupportId,
                roleKey: ROLE_CONSTITUTIONAL_REVIEW,
                authorityId: REVIEWER_SUBJECT,
                reasonHash: keccak256("pattern3.constitutional-override"),
                asset: address(0),
                recipient: address(0),
                amount: 0,
                finding: _findingInput(true)
            })
        );

        // The correction adds a finding and preserves the original records.
        AVAGovernanceKernel.RecognisedStateReference memory afterState = kernel.getRecognisedStateReference(sourceStateId);
        require(afterState.status == AVACoreTypes.RecognisedStateStatus.Voided, "source must be Voided");
        require(afterState.lastTransitionId != beforeState.lastTransitionId, "must append new repair transition");
        require(
            kernel.getRecognisedStateTransition(afterState.lastTransitionId).kind
                == AVACoreTypes.TransitionKind.AuthorisedRepair,
            "must record AuthorisedRepair"
        );
        require(
            keccak256(abi.encode(kernel.getRecognisedStateTransition(beforeState.lastTransitionId)))
                == initialTransitionHash,
            "original recognition transition must never be rewritten"
        );
        require(
            keccak256(abi.encode(challenges.getChallengeTransition(screenTxId))) == screenTxHash,
            "screening history must never be rewritten"
        );
        require(corrections.getCase(caseId).reviewId == reviewId, "case must bind reviewId");

        // The approved request can no longer rely on the withdrawn state.
        require(requestAllocation.SUPPORT().occurrenceChanged(requestId), "downstream support must reflect change");
        requestVm.expectRevert();
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
    }

    function testCompletedEffectAppealAndSeparatelyAuthorisedCompensation() public {
        // Complete the effect before opening a challenge.
        uint64 expiry = uint64(block.timestamp + 1 days);
        uint256 sourceStateId = _createRequestState(address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry);
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(sourceStateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );
        _approveRequest(requestId);
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
        bytes32 completedRecordHash = keccak256(abi.encode(requestAllocation.getRequest(requestId)));

        // Challenge the effect while the ordinary resolution route is blocked.
        requestVm.prank(CHALLENGER);
        uint256 filingEvId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: CHALLENGER_SUBJECT,
                commitment: keccak256("pattern3.effect-challenge-ev"),
                evidenceTypeHash: keccak256("pattern3.effect-filing"),
                disclosurePolicyId: requestPolicyId,
                authorityId: CHALLENGER_SUBJECT,
                uri: "pattern3:effect-filing"
            })
        );
        requestVm.prank(CHALLENGER);
        uint256 reqChallengeId = requestAllocation.fileRequestChallenge(
            requestId,
            AVARequestAllocation.ChallengeTarget.Effect,
            filingEvId,
            ROLE_SOURCE,
            CHALLENGER_SUBJECT,
            keccak256("pattern3.harm-alleged")
        );
        uint256 caseId = requestAllocation.correctionReviewCaseIdByChallenge(reqChallengeId);
        domainPolicy.setDomainBlocksResolutions(true);

        // Review authority permits filing evidence but does not authorise compensation.
        uint256 reviewSupportId = _registerReviewSupport(caseId);
        IAVACorrectionReview.ReviewInput memory compReview = IAVACorrectionReview.ReviewInput({
            caseId: caseId,
            expectedTargetVersion: 0,
            outcome: IAVACorrectionReview.Outcome.Compensate,
            evidenceId: reviewSupportId,
            roleKey: ROLE_CONSTITUTIONAL_REVIEW,
            authorityId: REVIEWER_SUBJECT,
            reasonHash: keccak256("pattern3.award-compensation"),
            asset: address(remedyToken),
            recipient: BENEFICIARY,
            amount: 500,
            finding: _findingInput(true)
        });

        requestVm.prank(CONSTITUTIONAL_REVIEWER);
        requestVm.expectRevert();
        corrections.review(compReview);
        require(corrections.getCase(caseId).reviewId == 0, "unauthorised remedy must not close case");

        // Grant the separate remedy permission and retry the compensation decision.
        authorityMatrix.setPermission(
            APP, ROLE_CONSTITUTIONAL_REVIEW, AVACoreTypes.ACTION_AUTHORISE_REQUEST_REMEDY, true
        );
        requestVm.prank(CONSTITUTIONAL_REVIEWER);
        uint256 reviewId = corrections.review(compReview);
        require(corrections.getCase(caseId).reviewId == reviewId, "compensation review recorded");

        // Fund and pay the remedy. The record of the original effect stays intact.
        remedyToken.mint(TREASURY, 500);
        requestVm.startPrank(TREASURY);
        remedyToken.approve(address(requestAllocation), 500);
        requestAllocation.fundCompensation(reqChallengeId);
        requestVm.stopPrank();
        requestVm.prank(BENEFICIARY);
        requestAllocation.claimCompensation(reqChallengeId);

        require(remedyToken.balanceOf(BENEFICIARY) == 500, "beneficiary must receive compensation");
        require(
            keccak256(abi.encode(requestAllocation.getRequest(requestId))) == completedRecordHash,
            "completed request history must never be rewritten"
        );
    }

    function testAdversarialConflictedActorsCannotPerformLevel2Review() public {
        uint256 sourceStateId = _createStateForCommitment(keccak256("pattern3.conflict-target"));
        uint256 headTx = kernel.getRecognisedStateReference(sourceStateId).lastTransitionId;
        (, uint256 caseId) = _fileAndScreenSourceChallenge(sourceStateId);

        // Giving the review role to a conflicted actor does not remove the conflict.
        // The original verifier, challenger and affected owner cannot decide this case.
        address[3] memory conflicted = [VERIFIER_ACTOR, CHALLENGER, SOURCE_ACTOR];
        bytes32[3] memory conflictedRoles = [
            keccak256("pattern3.conflicted.verifier"),
            keccak256("pattern3.conflicted.challenger"),
            keccak256("pattern3.conflicted.owner")
        ];
        uint256 legitimateSupport = _registerReviewSupport(caseId);

        for (uint256 i; i < conflicted.length; ++i) {
            bytes32 sub = keccak256(abi.encode("pattern3.conflicted.sub", i));
            identityRegistry.assignSubject(conflicted[i], APP, conflictedRoles[i], sub, "pattern3:conflicted");
            authorityMatrix.setPermission(APP, conflictedRoles[i], AVACoreTypes.ACTION_REVIEW_CORRECTION, true);

            requestVm.prank(conflicted[i]);
            requestVm.expectRevert();
            corrections.review(
                IAVACorrectionReview.ReviewInput({
                    caseId: caseId,
                    expectedTargetVersion: headTx,
                    outcome: IAVACorrectionReview.Outcome.Affirmed,
                    evidenceId: legitimateSupport,
                    roleKey: conflictedRoles[i],
                    authorityId: sub,
                    reasonHash: keccak256("pattern3.conflicted-review"),
                    asset: address(0),
                    recipient: address(0),
                    amount: 0,
                    finding: _findingInput(true)
                })
            );
        }
        require(corrections.getCase(caseId).reviewId == 0, "conflicted actors must never resolve case");
    }
}
