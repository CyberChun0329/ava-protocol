// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {IAVACorrectionReview} from "../../src/core/interfaces/IAVACorrectionReview.sol";
import {AVAChallengeExtension} from "../../src/extensions/challenge/AVAChallengeExtension.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";

/// @notice Stateful handler covering challenge lifecycle, independent Core correction review, and package supersession.
contract ChallengeAndGovernanceHandler is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("challenge.gov.invariant.app");
    bytes32 private constant CHALLENGER_SUBJECT = keccak256("challenge.gov.challenger");
    bytes32 private constant REVIEW_ROLE = keccak256("challenge.gov.reviewer.role");
    address private constant CHALLENGER = address(0xC9);
    address private constant REVIEWER = address(0xCA);
    uint256 private constant MAX_TARGETS = 4;
    uint256 private constant MAX_CHALLENGES = 8;

    AVAChallengeExtension private challenges;
    uint256[] private targetStateIds;
    uint256[] private challengeIds;
    uint256[] private packageHistory;
    mapping(uint256 => bytes32) private resolvedDigest;
    mapping(uint256 => uint256) private observedReviewByCase;
    uint64 private packageVersion = 1;
    uint256 private nonce;
    bool public invalidSuccess;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("challenge.gov.object"));
        packageHistory.push(requestPackageId);
        identityRegistry.assignSubject(CHALLENGER, APP, ROLE_SOURCE, CHALLENGER_SUBJECT, "test:challenger");
        identityRegistry.assignSubject(REVIEWER, APP, REVIEW_ROLE, _authority(REVIEW_ROLE), "test:reviewer");
        challenges =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(challenges));
        kernel.bindTransitionGuard(requestPackageId, address(challenges));
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_CLOSE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, REVIEW_ROLE, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);
        authorityMatrix.setPermission(APP, REVIEW_ROLE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, REVIEW_ROLE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        createTarget();
        createTarget();
    }

    function createTarget() public {
        if (targetStateIds.length >= MAX_TARGETS) return;
        uint256 stateId = _createStateForCommitment(keccak256(abi.encode("target", ++nonce)));
        targetStateIds.push(stateId);
    }

    function fileChallenge(uint256 targetSeed) public {
        if (challengeIds.length >= MAX_CHALLENGES || targetStateIds.length == 0) return;
        uint256 targetStateId = targetStateIds[targetSeed % targetStateIds.length];
        bytes32 seed = keccak256(abi.encode("challenge", ++nonce));
        requestVm.startPrank(CHALLENGER);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: CHALLENGER_SUBJECT,
                commitment: keccak256(abi.encode("ch.ev", seed)),
                evidenceTypeHash: keccak256("ch.support"),
                disclosurePolicyId: requestPolicyId,
                authorityId: CHALLENGER_SUBJECT,
                uri: "test:ch-ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: keccak256("ch.concern"),
                objectCommitment: seed,
                parentObjectId: kernel.getRecognisedStateReference(targetStateId).governedObjectId,
                subjectId: CHALLENGER_SUBJECT,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: seed,
                authorityId: CHALLENGER_SUBJECT,
                uri: "test:ch-obj"
            })
        );
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_SOURCE,
                authorityId: CHALLENGER_SUBJECT,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: seed,
                reasonURI: "test:ch-state"
            })
        );
        (bool ok, bytes memory ret) = address(challenges)
            .call(
                abi.encodeCall(
                    AVAChallengeExtension.fileChallenge,
                    (
                        AVAChallengeExtension.ChallengeFilingInput({
                            appId: APP,
                            workflowKey: REQUEST_WORKFLOW,
                            packageId: requestPackageId,
                            challengeRecognisedStateId: stateId,
                            challengedRecognisedStateId: targetStateId,
                            roleKey: ROLE_SOURCE,
                            reasonHash: seed,
                            reasonURI: "test:ch-file"
                        })
                    )
                )
            );
        requestVm.stopPrank();
        if (ok) challengeIds.push(abi.decode(ret, (uint256)));
    }

    function screenChallenge(uint256 seed) public {
        if (challengeIds.length == 0) return;
        uint256 id = challengeIds[seed % challengeIds.length];
        bool alreadyResolved = resolvedDigest[id] != bytes32(0);
        requestVm.prank(VERIFIER_ACTOR);
        (bool ok,) = address(challenges)
            .call(
                abi.encodeCall(AVAChallengeExtension.screenChallenge, (id, ROLE_VERIFIER, _authority(ROLE_VERIFIER)))
            );
        if (ok && alreadyResolved) invalidSuccess = true;
    }

    function resolveChallenge(uint256 seed, bool uphold) public {
        if (challengeIds.length == 0) return;
        uint256 id = challengeIds[seed % challengeIds.length];
        bool alreadyResolved = resolvedDigest[id] != bytes32(0);
        AVAChallengeExtension.ChallengeOutcome outcome = uphold
            ? AVAChallengeExtension.ChallengeOutcome.Upheld
            : AVAChallengeExtension.ChallengeOutcome.RejectedGoodFaith;
        bytes32 reason = keccak256(abi.encode("res", id, ++nonce));
        AVAChallengeExtension.ChallengeRecord memory beforeRec = challenges.getChallenge(id);
        AVACoreTypes.RecognisedStateStatus targetStatus =
            kernel.getRecognisedStateReference(beforeRec.challengedRecognisedStateId).status;
        requestVm.prank(VERIFIER_ACTOR);
        (bool ok,) = address(challenges)
            .call(
                abi.encodeCall(
                    AVAChallengeExtension.resolveChallenge,
                    (
                        AVAChallengeExtension.ChallengeResolutionInput({
                            challengeId: id,
                            roleKey: ROLE_VERIFIER,
                            authorityId: _authority(ROLE_VERIFIER),
                            outcome: outcome,
                            correctionStatus: uphold ? AVACoreTypes.RecognisedStateStatus.Voided : targetStatus,
                            reasonHash: reason,
                            reasonURI: "test:ch-res",
                            finding: IAVACorrectionReview.FindingInput(
                                0, 0, reason, keccak256("use.scope"), keccak256("burden")
                            )
                        })
                    )
                )
            );
        if (ok) {
            if (alreadyResolved) invalidSuccess = true;
            resolvedDigest[id] = _challengeDigest(challenges.getChallenge(id));
        }
    }

    function closeChallenge(uint256 seed) public {
        if (challengeIds.length == 0) return;
        uint256 id = challengeIds[seed % challengeIds.length];
        requestVm.prank(VERIFIER_ACTOR);
        (bool closed,) = address(challenges)
            .call(
                abi.encodeCall(
                    AVAChallengeExtension.closeChallenge,
                    (id, ROLE_VERIFIER, _authority(ROLE_VERIFIER), keccak256(abi.encode("close", id)), "test:ch-close")
                )
            );
        closed;
    }

    function recordRestorationAvailability(uint256 seed) public {
        if (challengeIds.length == 0) return;
        uint256 id = challengeIds[seed % challengeIds.length];
        requestVm.prank(VERIFIER_ACTOR);
        (bool ok,) = address(challenges)
            .call(
                abi.encodeCall(
                    AVAChallengeExtension.recordRestorationAvailability,
                    (id, ROLE_VERIFIER, _authority(ROLE_VERIFIER), keccak256(abi.encode("rest-avail", id)), "test:ra")
                )
            );
        ok;
    }

    function applyRestoration(uint256 seed) public {
        if (challengeIds.length == 0) return;
        uint256 id = challengeIds[seed % challengeIds.length];
        AVAChallengeExtension.ChallengeStatus beforeStatus = challenges.getChallenge(id).status;
        requestVm.prank(VERIFIER_ACTOR);
        (bool ok,) = address(challenges)
            .call(
                abi.encodeCall(
                    AVAChallengeExtension.applyRestoration,
                    (id, ROLE_VERIFIER, _authority(ROLE_VERIFIER), keccak256(abi.encode("rest-apply", id)), "test:ar")
                )
            );
        if (ok && beforeStatus != AVAChallengeExtension.ChallengeStatus.RestorationAvailable) {
            invalidSuccess = true;
        }
    }

    function supersedePackage() public {
        if (packageVersion >= 5) return;
        ++packageVersion;
        uint256 nextId = _registerRequestPackage(new PermissiveApplicationModule(APP), packageVersion);
        kernel.bindSourceBoundTransitionRequester(nextId, address(challenges));
        kernel.bindTransitionGuard(nextId, address(challenges));
        requestPackageId = nextId;
        packageHistory.push(nextId);
    }

    function reviewAcceptedCase(uint256 seed, bool withdraw) public {
        if (challengeIds.length == 0) return;
        uint256 chId = challengeIds[seed % challengeIds.length];
        uint256 caseId = challenges.correctionReviewCaseIdByChallenge(chId);
        if (caseId == 0) return;
        uint256 prevReview = observedReviewByCase[caseId];
        IAVACorrectionReview corrections = kernel.CORRECTIONS();
        IAVACorrectionReview.CaseRecord memory record = corrections.getCase(caseId);
        uint256 targetVer = kernel.getRecognisedStateReference(record.input.targetId).lastTransitionId;
        requestVm.prank(REVIEWER);
        (bool evOk, bytes memory evRet) = address(evidenceRegistry)
            .call(
                abi.encodeCall(
                    AVAEvidenceRegistry.registerReviewEvidence,
                    (
                        AVAEvidenceRegistry.EvidenceRegistrationInput({
                            appId: APP,
                            workflowKey: REQUEST_WORKFLOW,
                            packageId: record.input.packageId,
                            roleKey: REVIEW_ROLE,
                            subjectId: _authority(REVIEW_ROLE),
                            commitment: keccak256(abi.encode("rev.ev", caseId, ++nonce)),
                            evidenceTypeHash: keccak256("rev.ev.type"),
                            disclosurePolicyId: requestPolicyId,
                            authorityId: _authority(REVIEW_ROLE),
                            uri: "test:rev-ev"
                        }),
                        corrections,
                        caseId
                    )
                )
            );
        if (!evOk) return;
        uint256 evId = abi.decode(evRet, (uint256));
        IAVACorrectionReview.Outcome outcome =
            withdraw ? IAVACorrectionReview.Outcome.Withdrawn : IAVACorrectionReview.Outcome.Affirmed;
        bytes32 claim = keccak256(abi.encode("claim", caseId, nonce));
        requestVm.prank(REVIEWER);
        (bool ok, bytes memory revRet) = address(corrections)
            .call(
                abi.encodeCall(
                    IAVACorrectionReview.review,
                    (
                        IAVACorrectionReview.ReviewInput({
                            caseId: caseId,
                            expectedTargetVersion: targetVer,
                            outcome: outcome,
                            evidenceId: evId,
                            roleKey: REVIEW_ROLE,
                            authorityId: _authority(REVIEW_ROLE),
                            reasonHash: keccak256(abi.encode("rev.reason", caseId, nonce)),
                            asset: address(0),
                            recipient: address(0),
                            amount: 0,
                            finding: IAVACorrectionReview.FindingInput(
                                0, 0, claim, keccak256("use.scope"), keccak256("burden")
                            )
                        })
                    )
                )
            );
        if (ok) {
            uint256 revId = abi.decode(revRet, (uint256));
            if (prevReview != 0) invalidSuccess = true;
            observedReviewByCase[caseId] = revId;
        }
    }

    function _challengeDigest(AVAChallengeExtension.ChallengeRecord memory c) private pure returns (bytes32) {
        return keccak256(abi.encode(c.id, c.outcome, c.decisionEvidenceReceiptId, c.challengedRecognisedStateId));
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "forbidden challenge or review transition succeeded");
        // Transient activeReviewId must always be 0 at rest between transactions.
        require(kernel.CORRECTIONS().activeReviewId() == 0, "activeReviewId leaked across transactions");

        // Package lineage: strictly one active package matching latest version, monotonic versions.
        uint256 activeId = packageRegistry.getActivePackageId(APP, REQUEST_WORKFLOW);
        require(activeId == packageHistory[packageHistory.length - 1], "active package pointer mismatch");
        for (uint256 i; i < packageHistory.length; ++i) {
            AVACoreRulePackageRegistry.RulePackage memory pkg = packageRegistry.getRulePackageById(packageHistory[i]);
            require(pkg.version == i + 1, "package version non-monotonic");
            require(pkg.active, "historical package record unexpectedly disabled");
            if (i > 0) require(packageHistory[i] > packageHistory[i - 1], "package ID non-monotonic");
        }

        // Terminal challenge resolution immutability + single review per accepted case.
        for (uint256 i; i < challengeIds.length; ++i) {
            uint256 id = challengeIds[i];
            AVAChallengeExtension.ChallengeRecord memory rec = challenges.getChallenge(id);
            if (resolvedDigest[id] != bytes32(0)) {
                require(_challengeDigest(rec) == resolvedDigest[id], "resolved challenge mutated");
                require(
                    rec.status == AVAChallengeExtension.ChallengeStatus.Resolved
                        || rec.status == AVAChallengeExtension.ChallengeStatus.RestorationAvailable
                        || rec.status == AVAChallengeExtension.ChallengeStatus.Closed,
                    "resolved challenge reverted status"
                );
            }
            uint256 caseId = challenges.correctionReviewCaseIdByChallenge(id);
            if (caseId != 0 && observedReviewByCase[caseId] != 0) {
                require(
                    kernel.CORRECTIONS().getCase(caseId).reviewId == observedReviewByCase[caseId],
                    "correction case review mutated"
                );
            }
        }
    }
}

contract ChallengeAndGovernanceInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    ChallengeAndGovernanceHandler private handler;

    function setUp() public {
        handler = new ChallengeAndGovernanceHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](9);
        selectors[0] = ChallengeAndGovernanceHandler.createTarget.selector;
        selectors[1] = ChallengeAndGovernanceHandler.fileChallenge.selector;
        selectors[2] = ChallengeAndGovernanceHandler.screenChallenge.selector;
        selectors[3] = ChallengeAndGovernanceHandler.resolveChallenge.selector;
        selectors[4] = ChallengeAndGovernanceHandler.closeChallenge.selector;
        selectors[5] = ChallengeAndGovernanceHandler.recordRestorationAvailability.selector;
        selectors[6] = ChallengeAndGovernanceHandler.applyRestoration.selector;
        selectors[7] = ChallengeAndGovernanceHandler.supersedePackage.selector;
        selectors[8] = ChallengeAndGovernanceHandler.reviewAcceptedCase.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantChallengeCorrectionAndPackageLineage() public view {
        handler.assertInvariants();
    }
}
