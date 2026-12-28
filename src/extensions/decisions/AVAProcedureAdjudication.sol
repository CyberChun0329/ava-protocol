// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "../../core/AVACapabilityKeys.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {IAVACorrectionReview, IAVAProcedureCorrectionReviewOrigin} from "../../core/interfaces/IAVACorrectionReview.sol";
import {IAVADecisionPolicy} from "../../core/interfaces/IAVADecisionPolicy.sol";
import {IAVAProcedurePolicy} from "../../core/interfaces/IAVAProcedurePolicy.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";
import {AVADecisionRegistry} from "./AVADecisionRegistry.sol";

/// @notice Append-only review of procedural Allocations, independent of live substantive support.
/// @dev Installed as PROCEDURE_REVIEW in the same historical package as its target request.
contract AVAProcedureAdjudication is RuleModuleIdentity, IAVAProcedureCorrectionReviewOrigin {
    struct Challenge {
        uint256 id;
        uint256 decisionId;
        uint256 requestId;
        address challenger;
        bytes32 challengerAuthorityId;
        uint256 evidenceId;
        bytes32 reasonHash;
        uint64 filedAt;
        uint256 resolutionId;
    }

    struct Resolution {
        uint256 id;
        uint256 challengeId;
        uint256 currentDecisionId;
        uint256 replacementDecisionId;
        IAVAProcedurePolicy.Outcome outcome;
        address resolver;
        bytes32 resolverAuthorityId;
        uint256 decisionEvidenceId;
        bytes32 replacementKey;
        bytes32 reasonHash;
        uint64 resolvedAt;
    }

    struct ResolutionInput {
        uint256 challengeId;
        uint256 expectedCurrentDecisionId;
        IAVAProcedurePolicy.Outcome outcome;
        bytes32 replacementKey;
        uint256 decisionEvidenceId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        IAVACorrectionReview.FindingInput finding;
    }

    struct StoredChallenge {
        // Packed writes in file depend on this slot/bit layout.
        uint48 decisionId;
        uint48 requestId;
        uint48 evidenceId;
        uint48 resolutionId;
        uint48 reviewCaseId;
        address challenger;
        uint64 filedAt;
        bytes32 challengerAuthorityId;
        bytes32 reasonHash;
    }

    struct StoredResolution {
        // Packed writes in _storeResolution depend on this slot/bit layout.
        uint48 challengeId;
        uint48 currentDecisionId;
        uint48 replacementDecisionId;
        uint48 decisionEvidenceId;
        uint48 correctionReviewId;
        address resolver;
        uint64 resolvedAt;
        IAVAProcedurePolicy.Outcome outcome;
        bytes32 resolverAuthorityId;
        bytes32 replacementKey;
        bytes32 reasonHash;
    }

    AVADecisionRegistry public immutable DECISION_REGISTRY;
    IAVAProcedurePolicy public immutable REVIEW_POLICY;
    bytes32 public immutable REVIEW_POLICY_IDENTITY;
    bytes32 private immutable MODULE_CONFIG_HASH;
    AVAGovernanceKernel private immutable KERNEL;
    AVAAuthorityMatrix private immutable AUTHORITY_MATRIX;
    IAVACorrectionReview private immutable CORRECTIONS;
    AVACoreRulePackageRegistry private immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry private immutable EVIDENCE_REGISTRY;
    mapping(uint256 => StoredChallenge) private challenges;
    mapping(uint256 => StoredResolution) private resolutions;
    mapping(bytes32 => bool) private filedIssues;
    uint256 public nextChallengeId = 1;
    uint256 public nextResolutionId = 1;
    event ProcedureChallengeFiled(uint256 indexed challengeId, uint256 indexed decisionId, address actor);
    event ProcedureChallengeResolved(
        uint256 indexed resolutionId, uint256 indexed challengeId, IAVAProcedurePolicy.Outcome outcome
    );

    constructor(AVADecisionRegistry registry, IAVAProcedurePolicy policy) {
        if (!AVACoreTypes.hasContractCode(address(registry)) || !AVACoreTypes.hasContractCode(address(policy))) {
            revert AVACoreTypes.EmptyValue();
        }
        DECISION_REGISTRY = registry;
        REVIEW_POLICY = policy;
        bytes32 reviewPolicyIdentity = policy.moduleIdentityHash();
        if (reviewPolicyIdentity == bytes32(0)) revert AVACoreTypes.InvalidState(0);
        REVIEW_POLICY_IDENTITY = reviewPolicyIdentity;
        MODULE_CONFIG_HASH = keccak256(abi.encode(address(registry), address(policy), reviewPolicyIdentity));
        AVAGovernanceKernel kernel = registry.GOVERNANCE_KERNEL();
        KERNEL = kernel;
        AUTHORITY_MATRIX = kernel.AUTHORITY_MATRIX();
        CORRECTIONS = IAVACorrectionReview(address(kernel.CORRECTIONS()));
        RULE_PACKAGE_REGISTRY = kernel.RULE_PACKAGE_REGISTRY();
        EVIDENCE_REGISTRY = kernel.EVIDENCE_REGISTRY();
    }

    function file(uint256 decisionId, uint256 evidenceId, bytes32 roleKey, bytes32 authorityId, bytes32 reasonHash)
        external
        returns (uint256 id)
    {
        AVADecisionRegistry.DecisionRecord memory target = DECISION_REGISTRY.getDecision(decisionId);
        AVADecisionRegistry.AtomicRequest memory request = DECISION_REGISTRY.getRequest(target.requestId);
        _bound(request.input.packageId);
        if (target.option.kind == IAVADecisionPolicy.Kind.Substantive || reasonHash == bytes32(0)) {
            revert AVACoreTypes.InvalidState(decisionId);
        }
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, request.input.appId, roleKey, AVACoreTypes.ACTION_FILE_PROCEDURE_CHALLENGE, authorityId
        );
        _decisionEvidence(evidenceId, request.input.packageId, authorityId);
        bytes32 issue;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, decisionId)
            mstore(add(ptr, 0x20), authorityId)
            mstore(add(ptr, 0x40), evidenceId)
            mstore(add(ptr, 0x60), reasonHash)
            issue := keccak256(ptr, 0x80)
        }
        if (filedIssues[issue]) revert AVACoreTypes.InvalidState(decisionId);
        filedIssues[issue] = true;
        if ((decisionId | target.requestId | evidenceId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(decisionId);
        }
        id = nextChallengeId++;
        // Canonical CORRECTIONS.registerCase does not read challenges[id].
        uint256 reviewCaseId = _registerCorrectionCase(id, evidenceId, authorityId, target, request);
        StoredChallenge storage challenge = challenges[id];
        uint256 slot0 = decisionId | (target.requestId << 48) | (evidenceId << 96) | (reviewCaseId << 192);
        uint256 slot1 = uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160);
        assembly ("memory-safe") {
            let s := challenge.slot
            sstore(s, slot0)
            sstore(add(s, 1), slot1)
        }
        challenge.challengerAuthorityId = authorityId;
        challenge.reasonHash = reasonHash;
        emit ProcedureChallengeFiled(id, decisionId, msg.sender);
    }

    function resolve(ResolutionInput calldata input) external returns (uint256 id) {
        uint256 challengeId = input.challengeId;
        StoredChallenge storage challenge = challenges[challengeId];
        uint256 decisionId = challenge.decisionId;
        if (decisionId == 0) revert AVACoreTypes.UnknownReference(challengeId);
        IAVAProcedurePolicy.Outcome outcome = input.outcome;
        if (
            challenge.resolutionId != 0 || input.reasonHash == bytes32(0)
                || outcome == IAVAProcedurePolicy.Outcome.None
                || outcome == IAVAProcedurePolicy.Outcome.ReviewedResidual
        ) revert AVACoreTypes.InvalidState(challengeId);
        uint256 challengeRequestId = challenge.requestId;
        uint256 challengeEvidenceId = challenge.evidenceId;
        AVADecisionRegistry.DecisionRecord memory target = DECISION_REGISTRY.getDecision(decisionId);
        AVADecisionRegistry.AtomicRequest memory request = DECISION_REGISTRY.getRequest(challengeRequestId);
        uint256 packageId = request.input.packageId;
        _bound(packageId);
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender,
            request.input.appId,
            input.roleKey,
            AVACoreTypes.ACTION_RESOLVE_PROCEDURE_CHALLENGE,
            input.authorityId
        );
        uint256 lastDecisionId = request.lastDecisionId;
        if (lastDecisionId != input.expectedCurrentDecisionId) revert AVACoreTypes.InvalidState(request.id);
        bool isWithdrawOrReplace =
            outcome == IAVAProcedurePolicy.Outcome.Withdrawn || outcome == IAVAProcedurePolicy.Outcome.Replaced;
        if (outcome == IAVAProcedurePolicy.Outcome.TargetChanged) {
            if (DECISION_REGISTRY.isProcedureCurrent(target.id) || input.decisionEvidenceId != 0) {
                revert AVACoreTypes.InvalidState(challengeId);
            }
        } else if (outcome == IAVAProcedurePolicy.Outcome.EvidenceUnavailable) {
            if (
                EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(challengeEvidenceId, packageId)
                    || input.decisionEvidenceId != 0
            ) {
                revert AVACoreTypes.InvalidState(challengeId);
            }
        } else {
            _decisionEvidence(input.decisionEvidenceId, packageId, input.authorityId);
            if (!DECISION_REGISTRY.isProcedureCurrent(target.id)) {
                revert AVACoreTypes.InvalidState(challengeId);
            }
        }
        if ((outcome == IAVAProcedurePolicy.Outcome.Replaced) != (input.replacementKey != bytes32(0))) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
        REVIEW_POLICY.validateProcedureReview(
            IAVAProcedurePolicy.Review({
                appId: request.input.appId,
                workflowKey: request.input.workflowKey,
                packageId: packageId,
                requestId: request.id,
                decisionId: target.id,
                challengeId: challengeId,
                currentDecisionId: lastDecisionId,
                originalActor: target.actor,
                challenger: challenge.challenger,
                resolver: msg.sender,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                decisionEvidenceId: input.decisionEvidenceId,
                outcome: outcome,
                replacementKey: input.replacementKey,
                reasonHash: input.reasonHash,
                evaluatedAt: uint64(block.timestamp)
            })
        );
        if (outcome == IAVAProcedurePolicy.Outcome.Affirmed || isWithdrawOrReplace) {
            CORRECTIONS.recordFinding(
                IAVACorrectionReview.FindingFormation({
                    caseId: challenge.reviewCaseId,
                    targetVersion: input.expectedCurrentDecisionId,
                    evidenceId: input.decisionEvidenceId,
                    roleKey: input.roleKey,
                    authorityId: input.authorityId,
                    verifier: msg.sender,
                    substantive: true,
                    finding: input.finding
                })
            );
        } else {
            AVAExtensionHelpers.requireEmptyFinding(input.finding, challenge.reviewCaseId);
        }
        id = _storeResolution(
            challenge,
            challengeId,
            lastDecisionId,
            msg.sender,
            outcome,
            input.authorityId,
            input.decisionEvidenceId,
            input.replacementKey,
            input.reasonHash,
            0,
            challengeId
        );
        if (isWithdrawOrReplace) {
            uint256 replacementId = DECISION_REGISTRY.applyProcedureReview(
                AVADecisionRegistry.ProcedureApplication({
                    decisionId: target.id,
                    expectedCurrentDecisionId: lastDecisionId,
                    resolutionId: id,
                    outcome: outcome,
                    replacementKey: input.replacementKey,
                    resolver: msg.sender,
                    roleKey: input.roleKey,
                    authorityId: input.authorityId,
                    reasonHash: input.reasonHash
                })
            );
            if (replacementId > type(uint48).max) revert AVACoreTypes.InvalidState(challengeId);
            if (replacementId != 0) resolutions[id].replacementDecisionId = uint48(replacementId);
        }
        emit ProcedureChallengeResolved(id, challengeId, outcome);
    }

    function GOVERNANCE_KERNEL() external view returns (AVAGovernanceKernel) {
        return KERNEL;
    }

    function correctionTargetVersion(uint256 challengeId) external view returns (uint256) {
        StoredChallenge storage challenge = _openChallenge(challengeId, challengeId);
        return DECISION_REGISTRY.getRequest(challenge.requestId).lastDecisionId;
    }

    function correctionTargetCurrent(uint256 challengeId) external view returns (bool) {
        StoredChallenge storage challenge = _openChallenge(challengeId, challengeId);
        return DECISION_REGISTRY.isProcedureCurrent(challenge.decisionId);
    }

    function applyCorrectionReview(uint256 reviewId) external {
        if (msg.sender != address(CORRECTIONS)) {
            revert AVACoreTypes.InvalidState(reviewId);
        }
        IAVACorrectionReview.Disposition memory review = CORRECTIONS.activeDisposition(reviewId);
        uint256 challengeId = review.originCaseId;
        StoredChallenge storage challenge = _openChallenge(challengeId, reviewId);
        uint256 decisionId = challenge.decisionId;
        AVADecisionRegistry.AtomicRequest memory request = DECISION_REGISTRY.getRequest(challenge.requestId);
        uint256 lastDecisionId = request.lastDecisionId;
        if (lastDecisionId != review.expectedTargetVersion) revert AVACoreTypes.InvalidState(reviewId);
        IAVAProcedurePolicy.Outcome outcome;
        if (review.outcome == IAVACorrectionReview.Outcome.Withdrawn) {
            outcome = IAVAProcedurePolicy.Outcome.Withdrawn;
        } else if (review.outcome == IAVACorrectionReview.Outcome.Affirmed) {
            if (!DECISION_REGISTRY.isProcedureCurrent(decisionId)) revert AVACoreTypes.InvalidState(reviewId);
            outcome = IAVAProcedurePolicy.Outcome.Affirmed;
        } else if (review.outcome == IAVACorrectionReview.Outcome.Residual) {
            outcome = IAVAProcedurePolicy.Outcome.ReviewedResidual;
        } else if (review.outcome == IAVACorrectionReview.Outcome.EvidenceUnavailable) {
            outcome = IAVAProcedurePolicy.Outcome.EvidenceUnavailable;
        } else if (review.outcome == IAVACorrectionReview.Outcome.TargetChanged) {
            outcome = IAVAProcedurePolicy.Outcome.TargetChanged;
        } else {
            revert AVACoreTypes.InvalidState(reviewId);
        }
        uint256 id = _storeResolution(
            challenge,
            challengeId,
            lastDecisionId,
            review.actor,
            outcome,
            review.authorityId,
            review.evidenceId,
            bytes32(0),
            review.reasonHash,
            reviewId,
            reviewId
        );
        if (outcome == IAVAProcedurePolicy.Outcome.Withdrawn) {
            DECISION_REGISTRY.applyCorrectionReviewWithdrawal(decisionId, reviewId);
        }
        emit ProcedureChallengeResolved(id, challengeId, outcome);
    }

    function _openChallenge(uint256 challengeId, uint256 revertId)
        private
        view
        returns (StoredChallenge storage challenge)
    {
        challenge = challenges[challengeId];
        if (challenge.decisionId == 0 || challenge.resolutionId != 0) revert AVACoreTypes.InvalidState(revertId);
    }

    function _storeResolution(
        StoredChallenge storage challenge,
        uint256 challengeId,
        uint256 currentDecisionId,
        address resolver,
        IAVAProcedurePolicy.Outcome outcome,
        bytes32 authorityId,
        uint256 decisionEvidenceId,
        bytes32 replacementKey,
        bytes32 reasonHash,
        uint256 correctionReviewId,
        uint256 revertId
    ) private returns (uint256 id) {
        id = nextResolutionId++;
        if ((id | challengeId | currentDecisionId | decisionEvidenceId | correctionReviewId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(revertId);
        }
        challenge.resolutionId = uint48(id);
        StoredResolution storage record = resolutions[id];
        uint256 slot0 =
            challengeId | (currentDecisionId << 48) | (decisionEvidenceId << 144) | (correctionReviewId << 192);
        uint256 slot1 = uint256(uint160(resolver)) | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint8(outcome)) << 224);
        assembly ("memory-safe") {
            let s := record.slot
            sstore(s, slot0)
            sstore(add(s, 1), slot1)
        }
        record.resolverAuthorityId = authorityId;
        if (replacementKey != bytes32(0)) record.replacementKey = replacementKey;
        record.reasonHash = reasonHash;
    }

    function _registerCorrectionCase(
        uint256 challengeId,
        uint256 evidenceId,
        bytes32 authorityId,
        AVADecisionRegistry.DecisionRecord memory target,
        AVADecisionRegistry.AtomicRequest memory request
    ) private returns (uint256 id) {
        IAVACorrectionReview.CaseInput memory input;
        input.kind = IAVACorrectionReview.TargetKind.Procedure;
        input.appId = request.input.appId;
        input.workflowKey = request.input.workflowKey;
        input.packageId = request.input.packageId;
        input.targetPackageId = request.input.packageId;
        input.originCaseId = challengeId;
        input.targetId = target.id;
        input.originalTargetVersion = request.lastDecisionId;
        input.filingEvidenceId = evidenceId;
        input.challengerSubjectId = authorityId;
        input.originalActor = target.actor;
        input.challenger = msg.sender;
        input.affectedActor = request.input.executor;
        id = CORRECTIONS.registerCase(input);
        if (id > type(uint48).max) revert AVACoreTypes.InvalidState(challengeId);
    }

    function correctionReviewCaseIdByChallenge(uint256) external view returns (uint256) {
        uint256 challengeId;
        assembly ("memory-safe") {
            challengeId := calldataload(4)
        }
        return challenges[challengeId].reviewCaseId;
    }

    function constitutionalReviewIdByResolution(uint256) external view returns (uint256) {
        uint256 resolutionId;
        assembly ("memory-safe") {
            resolutionId := calldataload(4)
        }
        return resolutions[resolutionId].correctionReviewId;
    }

    function getChallenge(uint256 id) external view returns (Challenge memory) {
        StoredChallenge storage c = challenges[id];
        if (c.decisionId == 0) revert AVACoreTypes.UnknownReference(id);
        return Challenge({
            id: id,
            decisionId: c.decisionId,
            requestId: c.requestId,
            challenger: c.challenger,
            challengerAuthorityId: c.challengerAuthorityId,
            evidenceId: c.evidenceId,
            reasonHash: c.reasonHash,
            filedAt: c.filedAt,
            resolutionId: c.resolutionId
        });
    }

    function getResolution(uint256 id) external view returns (Resolution memory) {
        StoredResolution storage r = resolutions[id];
        if (r.challengeId == 0) revert AVACoreTypes.UnknownReference(id);
        return Resolution({
            id: id,
            challengeId: r.challengeId,
            currentDecisionId: r.currentDecisionId,
            replacementDecisionId: r.replacementDecisionId,
            outcome: r.outcome,
            resolver: r.resolver,
            resolverAuthorityId: r.resolverAuthorityId,
            decisionEvidenceId: r.decisionEvidenceId,
            replacementKey: r.replacementKey,
            reasonHash: r.reasonHash,
            resolvedAt: r.resolvedAt
        });
    }

    function _bound(uint256 packageId) private view {
        if (
            RULE_PACKAGE_REGISTRY.getOptionalModule(packageId, AVACapabilityKeys.PROCEDURE_REVIEW) != address(this)
                || REVIEW_POLICY.moduleIdentityHash() != REVIEW_POLICY_IDENTITY
        ) {
            revert AVACoreTypes.InvalidState(packageId);
        }
    }

    function _decisionEvidence(uint256 evidenceId, uint256 packageId, bytes32 authorityId) private view {
        (,,, bytes32 subjectId,) =
            EVIDENCE_REGISTRY.requireUsableCorrectionEvidenceReferenceForPackage(evidenceId, packageId);
        if (subjectId != authorityId) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }
}
