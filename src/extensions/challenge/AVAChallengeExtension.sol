// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVAWorkflowPolicyRouter} from "../../core/AVAWorkflowPolicyRouter.sol";
import {IAVATransitionGuard} from "../../core/interfaces/IAVATransitionGuard.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {IAVACorrectionReview} from "../../core/interfaces/IAVACorrectionReview.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";
import {AVAChallengePolicyValidation} from "./AVAChallengePolicyValidation.sol";

contract AVAChallengeExtension is IAVATransitionGuard, RuleModuleIdentity {
    enum ChallengeStatus {
        None,
        ConcernFiled,
        AdmissibilityScreening,
        Resolved,
        RestorationAvailable,
        Closed
    }

    enum ChallengeOutcome {
        None,
        Upheld,
        RejectedGoodFaith,
        Negligent,
        MaliciousOrFabricated,
        Unavailable,
        TargetChangedNoReversal,
        ReviewAffirmed,
        ReviewResidual
    }

    enum ChallengeTransitionKind {
        None,
        Filing,
        Screening,
        Resolution,
        RestorationAvailability,
        Restoration,
        Closure
    }

    struct ChallengeFilingInput {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        uint256 challengeRecognisedStateId;
        uint256 challengedRecognisedStateId;
        bytes32 roleKey;
        bytes32 reasonHash;
        string reasonURI;
    }

    struct ChallengeResolutionInput {
        uint256 challengeId;
        bytes32 roleKey;
        bytes32 authorityId;
        ChallengeOutcome outcome;
        AVACoreTypes.RecognisedStateStatus correctionStatus;
        bytes32 reasonHash;
        string reasonURI;
        IAVACorrectionReview.FindingInput finding;
    }

    struct ChallengeRecord {
        uint256 id;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        uint256 targetPackageId;
        uint256 challengeGovernedObjectId;
        uint256 challengeRecognisedStateId;
        uint256 challengedRecognisedStateId;
        bytes32 challengerSubjectId;
        uint256 evidenceReceiptId;
        uint256 disclosurePolicyId;
        AVACoreTypes.RecognisedStateStatus targetStatusAtFiling;
        uint256 targetTransitionIdAtFiling;
        uint256 targetTransitionIdAfterResolution;
        uint256 challengeStateTransitionIdAtFiling;
        uint256 challengeStateTransitionIdAfterResolution;
        ChallengeStatus status;
        ChallengeOutcome outcome;
        uint256 lastTransitionId;
        address filedBy;
        uint64 filedAt;
        uint256 decisionEvidenceReceiptId;
    }

    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
    }

    struct StoredChallengeRecord {
        // getChallenge, getChallengeTransition, and packed writes in fileChallenge depend on this slot/bit layout.
        bytes32 challengerSubjectId;
        uint48 packageId;
        uint48 targetPackageId;
        uint48 challengeGovernedObjectId;
        uint48 challengeRecognisedStateId;
        uint48 challengedRecognisedStateId;
        AVACoreTypes.RecognisedStateStatus targetStatusAtFiling;
        uint48 evidenceReceiptId;
        uint48 disclosurePolicyId;
        uint48 targetTransitionIdAtFiling;
        uint48 challengeStateTransitionIdAtFiling;
        uint48 challengeStateTransitionIdAfterResolution;
        address filedBy;
        uint64 filedAt;
        uint48 decisionEvidenceReceiptId;
        uint48 targetTransitionIdAfterResolution;
        uint48 lastTransitionId;
        ChallengeStatus status;
        ChallengeOutcome outcome;
        uint64 reviewCaseId;
    }

    struct ChallengeTransitionRecord {
        uint256 id;
        uint256 challengeId;
        bytes32 appId;
        uint256 packageId;
        uint256 targetPackageId;
        uint256 challengeRecognisedStateId;
        uint256 challengedRecognisedStateId;
        ChallengeTransitionKind kind;
        ChallengeStatus fromStatus;
        ChallengeStatus toStatus;
        ChallengeOutcome outcome;
        uint256 challengeStateTransitionIdBefore;
        uint256 challengeStateTransitionIdAfter;
        uint256 targetTransitionIdBefore;
        uint256 targetTransitionIdAfter;
        uint256 evidenceReceiptId;
        bytes32 authorityId;
        bytes32 reasonHash;
        string reasonURI;
        address createdBy;
        uint64 createdAt;
        uint256 decisionEvidenceReceiptId;
    }

    struct StoredChallengeTransitionRecord {
        uint40 challengeId;
        uint40 challengeStateTransitionIdBefore;
        uint40 challengeStateTransitionIdAfter;
        uint40 targetTransitionIdBefore;
        uint40 targetTransitionIdAfter;
        uint40 decisionEvidenceReceiptId;
        uint16 flags;
        bytes32 authorityId;
        bytes32 reasonHash;
        string reasonURI;
        address createdBy;
        uint64 createdAt;
        ChallengeTransitionKind kind;
        ChallengeStatus fromStatus;
        ChallengeStatus toStatus;
        ChallengeOutcome outcome;
    }

    struct TransitionWriteInput {
        ChallengeTransitionKind kind;
        ChallengeStatus fromStatus;
        ChallengeStatus toStatus;
        ChallengeOutcome outcome;
        uint256 challengeStateTransitionIdBefore;
        uint256 challengeStateTransitionIdAfter;
        uint256 targetTransitionIdBefore;
        uint256 targetTransitionIdAfter;
        bytes32 authorityId;
        bytes32 reasonHash;
        string reasonURI;
        address actor;
    }

    struct StoredPolicyInput {
        bytes32 actionKey;
        bytes32 roleKey;
        bytes32 authorityId;
        ChallengeOutcome outcome;
        bytes32 reasonHash;
        address authorityActor;
    }

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVAWorkflowPolicyRouter public immutable POLICY_ROUTER;
    IAVACorrectionReview private immutable CORRECTIONS;
    bytes32 private immutable MODULE_CONFIG_HASH;

    mapping(uint256 => PackageScope) private packageScopes;
    mapping(uint256 => StoredChallengeRecord) private challenges;
    mapping(uint256 => StoredChallengeTransitionRecord) private transitions;
    mapping(uint256 => uint256) public openChallengeCountByRecognisedState;
    mapping(uint256 => uint256) public challengeIdByRecognisedState;
    mapping(bytes32 => bool) private filingKeyUsed;
    uint256 public nextChallengeId = 1;
    uint256 public nextTransitionId = 1;
    uint256 private constant LIFECYCLE_LOCK_SLOT = 1;
    uint16 private constant FLAG_AUTH_EQ_CHALLENGER = 1 << 0;
    uint16 private constant FLAG_DEFAULT_SCREENING_REASON = 1 << 1;
    uint16 private constant FLAG_SAME_AS_PREV_TRANSITION = 1 << 2;
    bytes32 private constant FILING_DECISION_DOMAIN = keccak256("ava.extension.challenge.filing-decision.v1");

    event ChallengeFiled(
        uint256 indexed challengeId,
        bytes32 indexed appId,
        uint256 indexed challengedRecognisedStateId,
        uint256 challengeRecognisedStateId,
        uint256 packageId,
        uint256 targetPackageId,
        bytes32 challengerSubjectId,
        uint256 evidenceReceiptId,
        address filedBy
    );
    event ChallengeTransitionRecorded(
        uint256 indexed transitionId,
        uint256 indexed challengeId,
        ChallengeTransitionKind indexed kind,
        ChallengeStatus fromStatus,
        ChallengeStatus toStatus,
        ChallengeOutcome outcome,
        uint256 targetTransitionIdAfter,
        bytes32 authorityId,
        address createdBy
    );

    constructor(
        AVAGovernanceKernel governanceKernel_,
        AVAAuthorityMatrix authorityMatrix_,
        AVAIdentityRegistry identityRegistry_,
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_
    ) {
        if (
            !AVACoreTypes.hasContractCode(address(governanceKernel_))
                || !AVACoreTypes.hasContractCode(address(authorityMatrix_))
                || !AVACoreTypes.hasContractCode(address(identityRegistry_))
                || !AVACoreTypes.hasContractCode(address(rulePackageRegistry_))
                || !AVACoreTypes.hasContractCode(address(evidenceRegistry_))
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (
            address(governanceKernel_.AUTHORITY_MATRIX()) != address(authorityMatrix_)
                || address(governanceKernel_.IDENTITY_REGISTRY()) != address(identityRegistry_)
                || address(governanceKernel_.RULE_PACKAGE_REGISTRY()) != address(rulePackageRegistry_)
                || address(governanceKernel_.EVIDENCE_REGISTRY()) != address(evidenceRegistry_)
        ) {
            revert AVACoreTypes.InvalidState(0);
        }
        GOVERNANCE_KERNEL = governanceKernel_;
        AUTHORITY_MATRIX = authorityMatrix_;
        IDENTITY_REGISTRY = identityRegistry_;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
        EVIDENCE_REGISTRY = evidenceRegistry_;
        POLICY_ROUTER = governanceKernel_.POLICY_ROUTER();
        CORRECTIONS = IAVACorrectionReview(address(governanceKernel_.CORRECTIONS()));
        MODULE_CONFIG_HASH = keccak256(
            abi.encode(
                address(governanceKernel_),
                address(authorityMatrix_),
                address(identityRegistry_),
                address(rulePackageRegistry_),
                address(evidenceRegistry_)
            )
        );
    }

    modifier nonReentrantLifecycle() {
        _enterLifecycle();
        _;
        _exitLifecycle();
    }

    function _enterLifecycle() private {
        uint256 entered;
        assembly ("memory-safe") {
            entered := tload(LIFECYCLE_LOCK_SLOT)
        }
        if (entered != 0) revert AVACoreTypes.InvalidState(0);
        assembly ("memory-safe") {
            tstore(LIFECYCLE_LOCK_SLOT, 1)
        }
    }

    function _exitLifecycle() private {
        assembly ("memory-safe") {
            tstore(LIFECYCLE_LOCK_SLOT, 0)
        }
    }

    function fileChallenge(ChallengeFilingInput calldata input)
        external
        nonReentrantLifecycle
        returns (uint256 challengeId)
    {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.packageId == 0
                || input.challengeRecognisedStateId == 0 || input.challengedRecognisedStateId == 0
                || input.roleKey == bytes32(0) || input.reasonHash == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        (
            AVAGovernanceKernel.RecognisedStateReference memory challengeState,
            AVAGovernanceKernel.GovernedObjectReference memory challengeObject,
            AVAGovernanceKernel.RecognisedStateReference memory target
        ) = _validateChallengeFiling(input);
        bytes32 filingKey =
            _filingKey(input.appId, input.challengedRecognisedStateId, target.lastTransitionId, msg.sender);
        if (filingKeyUsed[filingKey] || challengeIdByRecognisedState[challengeState.id] != 0) {
            revert AVACoreTypes.InvalidState(input.challengedRecognisedStateId);
        }
        filingKeyUsed[filingKey] = true;

        if (
            (input.packageId | target.packageId | challengeObject.id | challengeState.id
                | input.challengedRecognisedStateId | challengeState.evidenceReceiptId
                | challengeState.disclosurePolicyId | target.lastTransitionId) > type(uint48).max
        ) revert AVACoreTypes.InvalidState(input.challengedRecognisedStateId);
        challengeId = nextChallengeId++;
        PackageScope storage scope = packageScopes[input.packageId];
        if (scope.appId == bytes32(0)) {
            scope.appId = input.appId;
            scope.workflowKey = input.workflowKey;
        }
        StoredChallengeRecord storage stored = challenges[challengeId];
        stored.challengerSubjectId = challengeState.subjectId;
        uint256 slot1 = input.packageId | (target.packageId << 48) | (challengeObject.id << 96)
            | (challengeState.id << 144) | (input.challengedRecognisedStateId << 192)
            | (uint256(uint8(target.status)) << 240);
        uint256 slot2Base = challengeState.evidenceReceiptId | (challengeState.disclosurePolicyId << 48)
            | (target.lastTransitionId << 96);
        uint256 slot3 = uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160);
        uint256 slot4 = uint256(uint8(ChallengeStatus.ConcernFiled)) << 144;
        assembly ("memory-safe") {
            let s := stored.slot
            sstore(add(s, 1), slot1)
            sstore(add(s, 2), slot2Base)
            sstore(add(s, 3), slot3)
            sstore(add(s, 4), slot4)
        }
        challengeIdByRecognisedState[challengeState.id] = challengeId;
        openChallengeCountByRecognisedState[input.challengedRecognisedStateId]++;
        uint256 challengeStateTransitionId =
            _requestChallengeFilingTransition(challengeId, challengeState, target, input);
        uint48 packedChallengeTransitionId = _toU48(challengeStateTransitionId);
        uint256 slot2Full =
            slot2Base | (uint256(packedChallengeTransitionId) << 144) | (uint256(packedChallengeTransitionId) << 192);
        assembly ("memory-safe") {
            sstore(add(stored.slot, 2), slot2Full)
        }
        _recordTransition(
            challengeId,
            stored,
            TransitionWriteInput({
                kind: ChallengeTransitionKind.Filing,
                fromStatus: ChallengeStatus.None,
                toStatus: ChallengeStatus.ConcernFiled,
                outcome: ChallengeOutcome.None,
                challengeStateTransitionIdBefore: challengeState.lastTransitionId,
                challengeStateTransitionIdAfter: challengeStateTransitionId,
                targetTransitionIdBefore: target.lastTransitionId,
                targetTransitionIdAfter: target.lastTransitionId,
                authorityId: challengeState.subjectId,
                reasonHash: input.reasonHash,
                reasonURI: input.reasonURI,
                actor: msg.sender
            })
        );
        emit ChallengeFiled(
            challengeId,
            input.appId,
            input.challengedRecognisedStateId,
            input.challengeRecognisedStateId,
            input.packageId,
            target.packageId,
            challengeState.subjectId,
            challengeState.evidenceReceiptId,
            msg.sender
        );
    }

    function screenChallenge(uint256 challengeId, bytes32 roleKey, bytes32 authorityId)
        external
        nonReentrantLifecycle
        returns (uint256 transitionId)
    {
        StoredChallengeRecord storage challenge = _challengeStorage(challengeId);
        if (challenge.status != ChallengeStatus.ConcernFiled) revert AVACoreTypes.InvalidState(challengeId);
        uint256 packageId = challenge.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 appId = scope.appId;
        bytes32 workflowKey = scope.workflowKey;
        bytes32 challengerSubjectId = challenge.challengerSubjectId;
        IDENTITY_REGISTRY.requireActiveSubjectReference(challengerSubjectId, appId);
        _requireUsableEvidenceScope(
            challenge.evidenceReceiptId,
            appId,
            workflowKey,
            packageId,
            challengerSubjectId,
            challenge.disclosurePolicyId
        );
        (address authorityActor, AVAGovernanceKernel.RecognisedStateReference memory target) =
            _requireNonConflictedAuthority(
                challenge, appId, roleKey, AVACoreTypes.ACTION_SCREEN_CHALLENGE, authorityId
            );
        bytes32 screeningReasonHash = _screeningReasonHash(challengeId);
        _validateStoredChallengePolicies(
            challengeId,
            appId,
            workflowKey,
            challenge,
            target,
            StoredPolicyInput({
                actionKey: AVACoreTypes.ACTION_SCREEN_CHALLENGE,
                roleKey: roleKey,
                authorityId: authorityId,
                outcome: ChallengeOutcome.None,
                reasonHash: screeningReasonHash,
                authorityActor: authorityActor
            })
        );
        challenge.status = ChallengeStatus.AdmissibilityScreening;
        uint256 challengeTr = challenge.challengeStateTransitionIdAfterResolution;
        uint256 targetTr = target.lastTransitionId;
        transitionId = _recordTransition(
            challengeId,
            challenge,
            TransitionWriteInput({
                kind: ChallengeTransitionKind.Screening,
                fromStatus: ChallengeStatus.ConcernFiled,
                toStatus: ChallengeStatus.AdmissibilityScreening,
                outcome: ChallengeOutcome.None,
                challengeStateTransitionIdBefore: challengeTr,
                challengeStateTransitionIdAfter: challengeTr,
                targetTransitionIdBefore: targetTr,
                targetTransitionIdAfter: targetTr,
                authorityId: authorityId,
                reasonHash: screeningReasonHash,
                reasonURI: "",
                actor: authorityActor
            })
        );
        _registerCorrectionCase(challengeId, packageId, appId, workflowKey, challenge);
    }

    function resolveChallenge(ChallengeResolutionInput calldata input) external returns (uint256 transitionId) {
        return _resolveChallenge(input);
    }

    /// @notice Select evidence for this decision while keeping the original filing receipt.
    function resolveChallengeWithEvidence(ChallengeResolutionInput calldata input, uint256 decisionEvidenceReceiptId)
        external
        returns (uint256 transitionId)
    {
        decisionEvidenceReceiptId;
        return _resolveChallenge(input);
    }

    function _resolveChallenge(ChallengeResolutionInput calldata input)
        private
        nonReentrantLifecycle
        returns (uint256 transitionId)
    {
        StoredChallengeRecord storage challenge = _challengeStorage(input.challengeId);
        ChallengeStatus fromStatus = challenge.status;
        uint256 decisionEvidenceReceiptId;
        if (msg.sig == this.resolveChallengeWithEvidence.selector) {
            // Dynamic input occupies head word 0x04; explicit evidence ID sits at 0x24.
            assembly ("memory-safe") {
                decisionEvidenceReceiptId := calldataload(0x24)
            }
        } else if (input.outcome != ChallengeOutcome.Unavailable) {
            decisionEvidenceReceiptId = challenge.evidenceReceiptId;
        }
        bool nonMerits =
            input.outcome == ChallengeOutcome.Unavailable || input.outcome == ChallengeOutcome.TargetChangedNoReversal;
        if (
            (fromStatus != ChallengeStatus.AdmissibilityScreening
                    && !(nonMerits && fromStatus == ChallengeStatus.ConcernFiled))
                || input.outcome == ChallengeOutcome.None || input.outcome >= ChallengeOutcome.ReviewAffirmed
                || input.reasonHash == bytes32(0)
        ) {
            revert AVACoreTypes.InvalidState(input.challengeId);
        }
        uint256 packageId = challenge.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 appId = scope.appId;
        bytes32 workflowKey = scope.workflowKey;
        if (input.outcome == ChallengeOutcome.Unavailable) {
            if (
                decisionEvidenceReceiptId != 0
                    || EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(challenge.evidenceReceiptId, packageId)
            ) {
                revert AVACoreTypes.InvalidState(input.challengeId);
            }
        } else if (input.outcome == ChallengeOutcome.TargetChangedNoReversal) {
            _requireDecisionEvidence(packageId, appId, workflowKey, decisionEvidenceReceiptId);
        }
        (address authorityActor, AVAGovernanceKernel.RecognisedStateReference memory target) =
            _requireNonConflictedAuthority(
                challenge, appId, input.roleKey, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, input.authorityId
            );
        if (
            input.outcome == ChallengeOutcome.TargetChangedNoReversal
                ? target.lastTransitionId == challenge.targetTransitionIdAtFiling
                : (!nonMerits && target.lastTransitionId != challenge.targetTransitionIdAtFiling)
        ) revert AVACoreTypes.InvalidState(input.challengeId);
        // Policies that call getChallenge during validation must see the proposed evidence.
        if (decisionEvidenceReceiptId != 0) challenge.decisionEvidenceReceiptId = _toU48(decisionEvidenceReceiptId);
        bytes32 decisionHash = _validateStoredChallengePolicies(
            input.challengeId,
            appId,
            workflowKey,
            challenge,
            target,
            StoredPolicyInput({
                actionKey: AVACoreTypes.ACTION_RESOLVE_CHALLENGE,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                outcome: input.outcome,
                reasonHash: input.reasonHash,
                authorityActor: authorityActor
            })
        );
        if (nonMerits) {
            AVAExtensionHelpers.requireEmptyFinding(input.finding, challenge.reviewCaseId);
        } else {
            CORRECTIONS.recordFinding(
                IAVACorrectionReview.FindingFormation({
                    caseId: challenge.reviewCaseId,
                    targetVersion: target.lastTransitionId,
                    evidenceId: decisionEvidenceReceiptId,
                    roleKey: input.roleKey,
                    authorityId: input.authorityId,
                    verifier: authorityActor,
                    substantive: true,
                    finding: input.finding
                })
            );
        }
        uint256 transitionIdBefore = target.lastTransitionId;
        uint256 transitionIdAfter = transitionIdBefore;
        uint256 challengeLastTr = _stateLastTransitionId(challenge.challengeRecognisedStateId);
        challenge.challengeStateTransitionIdAfterResolution = _toU48(challengeLastTr);
        if (input.outcome == ChallengeOutcome.Upheld) {
            if (
                input.correctionStatus != AVACoreTypes.RecognisedStateStatus.Downgraded
                    && input.correctionStatus != AVACoreTypes.RecognisedStateStatus.Voided
            ) {
                revert AVACoreTypes.InvalidState(input.challengeId);
            }
            uint256 targetStateId = challenge.challengedRecognisedStateId;
            transitionIdAfter = _requestSourceBoundTransition(
                AVAGovernanceKernel.SourceBoundTransitionInput({
                    recognisedStateId: targetStateId,
                    expectedTransitionId: transitionIdBefore,
                    decisionPackageId: challenge.packageId,
                    sourceRecordId: input.challengeId,
                    decisionEvidenceReceiptId: decisionEvidenceReceiptId,
                    disclosureTargetId: targetStateId,
                    roleKey: input.roleKey,
                    authorityId: input.authorityId,
                    actionKey: AVACoreTypes.ACTION_RESOLVE_CHALLENGE,
                    decisionHash: decisionHash,
                    toStatus: input.correctionStatus,
                    kind: AVACoreTypes.TransitionKind.ChallengeCorrection,
                    reasonHash: input.reasonHash,
                    reasonURI: input.reasonURI
                })
            );
        } else if (input.correctionStatus != target.status) {
            revert AVACoreTypes.InvalidState(input.challengeId);
        }

        challenge.status = ChallengeStatus.Resolved;
        challenge.outcome = input.outcome;
        challenge.targetTransitionIdAfterResolution = _toU48(transitionIdAfter);
        transitionId = _recordTransition(
            input.challengeId,
            challenge,
            TransitionWriteInput({
                kind: ChallengeTransitionKind.Resolution,
                fromStatus: fromStatus,
                toStatus: ChallengeStatus.Resolved,
                outcome: input.outcome,
                challengeStateTransitionIdBefore: challengeLastTr,
                challengeStateTransitionIdAfter: challengeLastTr,
                targetTransitionIdBefore: transitionIdBefore,
                targetTransitionIdAfter: transitionIdAfter,
                authorityId: input.authorityId,
                reasonHash: input.reasonHash,
                reasonURI: input.reasonURI,
                actor: authorityActor
            })
        );
    }

    function _prepareRestoration(
        uint256 challengeId,
        ChallengeStatus expectedStatus,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 reasonHash
    )
        private
        view
        returns (
            StoredChallengeRecord storage challenge,
            address authorityActor,
            AVAGovernanceKernel.RecognisedStateReference memory target,
            bytes32 decisionHash,
            AVACoreTypes.RecognisedStateStatus restorationStatus,
            ChallengeOutcome outcome
        )
    {
        challenge = _challengeStorage(challengeId);
        outcome = challenge.outcome;
        if (challenge.status != expectedStatus || !_isRestorableOutcome(outcome) || reasonHash == bytes32(0)) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
        uint256 packageId = challenge.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 appId = scope.appId;
        bytes32 workflowKey = scope.workflowKey;
        _requireDecisionEvidence(packageId, appId, workflowKey, challenge.decisionEvidenceReceiptId);
        (authorityActor, target) =
            _requireNonConflictedAuthority(challenge, appId, roleKey, AVACoreTypes.ACTION_APPLY_RESTORATION, authorityId);
        decisionHash = _validateStoredChallengePolicies(
            challengeId,
            appId,
            workflowKey,
            challenge,
            target,
            StoredPolicyInput({
                actionKey: AVACoreTypes.ACTION_APPLY_RESTORATION,
                roleKey: roleKey,
                authorityId: authorityId,
                outcome: outcome,
                reasonHash: reasonHash,
                authorityActor: authorityActor
            })
        );
        if (target.lastTransitionId != challenge.targetTransitionIdAfterResolution) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
        restorationStatus = _restorationStatus(challenge.targetStatusAtFiling);
        _requireRestorationLineage(challengeId, challenge, target);
    }

    function recordRestorationAvailability(
        uint256 challengeId,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 reasonHash,
        string calldata reasonURI
    ) external nonReentrantLifecycle returns (uint256 transitionId) {
        (
            StoredChallengeRecord storage challenge,
            address authorityActor,
            AVAGovernanceKernel.RecognisedStateReference memory target,
            ,
            AVACoreTypes.RecognisedStateStatus restorationStatus,
            ChallengeOutcome outcome
        ) = _prepareRestoration(challengeId, ChallengeStatus.Resolved, roleKey, authorityId, reasonHash);
        if (target.status != restorationStatus) {
            // Check the subject and evidence before offering restoration. Applying it checks both again.
            IDENTITY_REGISTRY.requireActiveSubjectReference(target.subjectId, target.appId);
            EVIDENCE_REGISTRY.requireUsableEvidenceReferenceForPackage(target.evidenceReceiptId, target.packageId);
        }
        uint256 targetTransitionId = target.lastTransitionId;
        uint256 challengeTr = challenge.challengeStateTransitionIdAfterResolution;
        challenge.status = ChallengeStatus.RestorationAvailable;
        transitionId = _recordTransition(
            challengeId,
            challenge,
            TransitionWriteInput({
                kind: ChallengeTransitionKind.RestorationAvailability,
                fromStatus: ChallengeStatus.Resolved,
                toStatus: ChallengeStatus.RestorationAvailable,
                outcome: outcome,
                challengeStateTransitionIdBefore: challengeTr,
                challengeStateTransitionIdAfter: challengeTr,
                targetTransitionIdBefore: targetTransitionId,
                targetTransitionIdAfter: targetTransitionId,
                authorityId: authorityId,
                reasonHash: reasonHash,
                reasonURI: reasonURI,
                actor: authorityActor
            })
        );
    }

    function applyRestoration(
        uint256 challengeId,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 reasonHash,
        string calldata reasonURI
    ) external nonReentrantLifecycle returns (uint256 transitionId) {
        (
            StoredChallengeRecord storage challenge,
            address authorityActor,
            AVAGovernanceKernel.RecognisedStateReference memory target,
            bytes32 decisionHash,
            AVACoreTypes.RecognisedStateStatus restorationStatus,
            ChallengeOutcome outcome
        ) = _prepareRestoration(challengeId, ChallengeStatus.RestorationAvailable, roleKey, authorityId, reasonHash);
        uint256 restorationTransitionId = target.lastTransitionId;
        if (target.status != restorationStatus) {
            restorationTransitionId = _requestRestorationTransition(
                challengeId, challenge, target, roleKey, authorityId, decisionHash, restorationStatus, reasonHash, reasonURI
            );
        }
        uint256 challengeTr = challenge.challengeStateTransitionIdAfterResolution;
        challenge.status = ChallengeStatus.Closed;
        transitionId = _recordTransition(
            challengeId,
            challenge,
            TransitionWriteInput({
                kind: ChallengeTransitionKind.Restoration,
                fromStatus: ChallengeStatus.RestorationAvailable,
                toStatus: ChallengeStatus.Closed,
                outcome: outcome,
                challengeStateTransitionIdBefore: challengeTr,
                challengeStateTransitionIdAfter: challengeTr,
                targetTransitionIdBefore: target.lastTransitionId,
                targetTransitionIdAfter: restorationTransitionId,
                authorityId: authorityId,
                reasonHash: reasonHash,
                reasonURI: reasonURI,
                actor: authorityActor
            })
        );
        _decrementOpenChallenge(challengeId, challenge);
    }

    function closeChallenge(
        uint256 challengeId,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 reasonHash,
        string calldata reasonURI
    ) external nonReentrantLifecycle returns (uint256 transitionId) {
        StoredChallengeRecord storage challenge = _challengeStorage(challengeId);
        ChallengeStatus fromStatus = challenge.status;
        ChallengeOutcome outcome = challenge.outcome;
        bool preResolutionClose = fromStatus == ChallengeStatus.ConcernFiled;
        bool postResolutionClose =
            fromStatus == ChallengeStatus.Resolved || fromStatus == ChallengeStatus.RestorationAvailable;
        if ((!preResolutionClose && !postResolutionClose) || reasonHash == bytes32(0)) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
        PackageScope storage scope = packageScopes[challenge.packageId];
        bytes32 appId = scope.appId;
        bytes32 workflowKey = scope.workflowKey;
        (address authorityActor, AVAGovernanceKernel.RecognisedStateReference memory target) =
            _requireNonConflictedAuthority(challenge, appId, roleKey, AVACoreTypes.ACTION_CLOSE_CHALLENGE, authorityId);
        _validateStoredChallengePolicies(
            challengeId,
            appId,
            workflowKey,
            challenge,
            target,
            StoredPolicyInput({
                actionKey: AVACoreTypes.ACTION_CLOSE_CHALLENGE,
                roleKey: roleKey,
                authorityId: authorityId,
                outcome: outcome,
                reasonHash: reasonHash,
                authorityActor: authorityActor
            })
        );
        transitionId = _recordClosure(
            challengeId,
            challenge,
            fromStatus,
            target.lastTransitionId,
            authorityId,
            reasonHash,
            reasonURI,
            authorityActor
        );
        _decrementOpenChallenge(challengeId, challenge);
    }

    function correctionTargetVersion(uint256 challengeId) external view returns (uint256) {
        StoredChallengeRecord storage challenge = challenges[challengeId];
        if (challenge.status != ChallengeStatus.AdmissibilityScreening) revert AVACoreTypes.InvalidState(challengeId);
        return _stateLastTransitionId(challenge.challengedRecognisedStateId);
    }

    function applyCorrectionReview(uint256 reviewId) external nonReentrantLifecycle {
        if (msg.sender != address(CORRECTIONS)) {
            revert AVACoreTypes.InvalidState(reviewId);
        }
        IAVACorrectionReview.Disposition memory review = CORRECTIONS.activeDisposition(reviewId);
        StoredChallengeRecord storage challenge = challenges[review.originCaseId];
        // Core matched the pending case and its current transition before calling back.
        uint256 beforeId = _stateLastTransitionId(challenge.challengedRecognisedStateId);
        uint256 afterId = beforeId;
        ChallengeOutcome outcome;
        if (review.outcome == IAVACorrectionReview.Outcome.Withdrawn) {
            afterId = GOVERNANCE_KERNEL.applyAuthorisedCorrection(reviewId);
            outcome = ChallengeOutcome.Upheld;
        } else if (review.outcome == IAVACorrectionReview.Outcome.Affirmed) {
            outcome = ChallengeOutcome.ReviewAffirmed;
        } else if (review.outcome == IAVACorrectionReview.Outcome.Residual) {
            outcome = ChallengeOutcome.ReviewResidual;
        } else if (review.outcome == IAVACorrectionReview.Outcome.EvidenceUnavailable) {
            outcome = ChallengeOutcome.Unavailable;
        } else if (review.outcome == IAVACorrectionReview.Outcome.TargetChanged) {
            outcome = ChallengeOutcome.TargetChangedNoReversal;
        } else {
            revert AVACoreTypes.InvalidState(reviewId);
        }
        challenge.outcome = outcome;
        if (review.evidenceId != 0) challenge.decisionEvidenceReceiptId = _toU48(review.evidenceId);
        challenge.targetTransitionIdAfterResolution = _toU48(afterId);
        uint256 challengeHead = _stateLastTransitionId(challenge.challengeRecognisedStateId);
        challenge.challengeStateTransitionIdAfterResolution = _toU48(challengeHead);
        _recordTransition(
            review.originCaseId,
            challenge,
            TransitionWriteInput(
                ChallengeTransitionKind.Resolution,
                ChallengeStatus.AdmissibilityScreening,
                ChallengeStatus.Resolved,
                outcome,
                challengeHead,
                challengeHead,
                beforeId,
                afterId,
                review.authorityId,
                review.reasonHash,
                "",
                review.actor
            )
        );
        // A historical close policy cannot veto the independent disposition.
        _recordClosure(
            review.originCaseId,
            challenge,
            ChallengeStatus.Resolved,
            afterId,
            review.authorityId,
            review.reasonHash,
            "",
            review.actor
        );
        _decrementOpenChallenge(review.originCaseId, challenge);
    }

    function _registerCorrectionCase(
        uint256 challengeId,
        uint256 packageId,
        bytes32 appId,
        bytes32 workflowKey,
        StoredChallengeRecord storage challenge
    ) private {
        IAVACorrectionReview.CaseInput memory input;
        input.kind = IAVACorrectionReview.TargetKind.Source;
        input.appId = appId;
        input.workflowKey = workflowKey;
        input.packageId = packageId;
        input.targetPackageId = challenge.targetPackageId;
        input.sourceStateId = challenge.challengedRecognisedStateId;
        input.originCaseId = challengeId;
        input.targetId = challenge.challengedRecognisedStateId;
        input.originalTargetVersion = challenge.targetTransitionIdAtFiling;
        input.filingEvidenceId = challenge.evidenceReceiptId;
        input.challengerSubjectId = challenge.challengerSubjectId;
        input.challenger = challenge.filedBy;
        uint256 id = CORRECTIONS.registerCase(input);
        if (id > type(uint64).max) revert AVACoreTypes.InvalidState(challengeId);
        challenge.reviewCaseId = uint64(id);
    }

    function correctionReviewCaseIdByChallenge(uint256) external view returns (uint256) {
        uint256 challengeId;
        assembly ("memory-safe") {
            challengeId := calldataload(4)
        }
        return challenges[challengeId].reviewCaseId;
    }

    function getChallenge(uint256 id) external view returns (ChallengeRecord memory challenge) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            if iszero(1) { pop(challenge) }
            mstore(0x00, id)
            mstore(0x20, challenges.slot)
            let chSlot := keccak256(0x00, 0x40)
            let s3 := sload(add(chSlot, 3))
            let filedBy := and(s3, 0xffffffffffffffffffffffffffffffffffffffff)
            if iszero(filedBy) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            let s1 := sload(add(chSlot, 1))
            let m48 := 0xffffffffffff
            let packageId := and(s1, m48)
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            let s2 := sload(add(chSlot, 2))
            let s4 := sload(add(chSlot, 4))
            let out := mload(0x40)
            mstore(out, id)
            mstore(add(out, 0x20), sload(scopeSlot))
            mstore(add(out, 0x40), sload(add(scopeSlot, 1)))
            mstore(add(out, 0x60), packageId)
            mstore(add(out, 0x80), and(shr(48, s1), m48))
            mstore(add(out, 0xa0), and(shr(96, s1), m48))
            mstore(add(out, 0xc0), and(shr(144, s1), m48))
            mstore(add(out, 0xe0), and(shr(192, s1), m48))
            mstore(add(out, 0x100), sload(chSlot))
            mstore(add(out, 0x120), and(s2, m48))
            mstore(add(out, 0x140), and(shr(48, s2), m48))
            mstore(add(out, 0x160), and(shr(240, s1), 0xff))
            mstore(add(out, 0x180), and(shr(96, s2), m48))
            mstore(add(out, 0x1a0), and(shr(48, s4), m48))
            mstore(add(out, 0x1c0), and(shr(144, s2), m48))
            mstore(add(out, 0x1e0), and(shr(192, s2), m48))
            mstore(add(out, 0x200), and(shr(144, s4), 0xff))
            mstore(add(out, 0x220), and(shr(152, s4), 0xff))
            mstore(add(out, 0x240), and(shr(96, s4), m48))
            mstore(add(out, 0x260), filedBy)
            mstore(add(out, 0x280), and(shr(160, s3), 0xffffffffffffffff))
            mstore(add(out, 0x2a0), and(s4, m48))
            return(out, 0x2c0)
        }
    }

    function getChallengeTransition(uint256 id) external view returns (ChallengeTransitionRecord memory transition) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            if iszero(1) { pop(transition) }
            mstore(0x00, id)
            mstore(0x20, transitions.slot)
            let trSlot := keccak256(0x00, 0x40)
            let tr0 := sload(trSlot)
            let m40 := 0xffffffffff
            let challengeId := and(tr0, m40)
            if iszero(challengeId) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            mstore(0x00, challengeId)
            mstore(0x20, challenges.slot)
            let chSlot := keccak256(0x00, 0x40)
            let ch1 := sload(add(chSlot, 1))
            let m48 := 0xffffffffffff
            let packageId := and(ch1, m48)
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            let out := mload(0x40)
            let flags := shr(240, tr0)
            let authorityId
            let reasonHash
            switch iszero(and(flags, 4))
            case 0 {
                mstore(0x00, sub(id, 1))
                mstore(0x20, transitions.slot)
                let prevSlot := keccak256(0x00, 0x40)
                authorityId := sload(add(prevSlot, 1))
                reasonHash := sload(add(prevSlot, 2))
            }
            default {
                switch iszero(and(flags, 1))
                case 0 { authorityId := sload(chSlot) }
                default { authorityId := sload(add(trSlot, 1)) }
                switch iszero(and(flags, 2))
                case 0 {
                    // keccak256(abi.encode("challenge-screening", challengeId))
                    mstore(out, 0x40)
                    mstore(add(out, 0x20), challengeId)
                    mstore(add(out, 0x40), 19)
                    mstore(add(out, 0x60), 0x6368616c6c656e67652d73637265656e696e6700000000000000000000000000)
                    reasonHash := keccak256(out, 0x80)
                }
                default { reasonHash := sload(add(trSlot, 2)) }
            }
            let tr4 := sload(add(trSlot, 4))
            let base := add(out, 0x20)
            mstore(out, 0x20)
            mstore(base, id)
            mstore(add(base, 0x20), challengeId)
            mstore(add(base, 0x40), sload(scopeSlot))
            mstore(add(base, 0x60), packageId)
            mstore(add(base, 0x80), and(shr(48, ch1), m48))
            mstore(add(base, 0xa0), and(shr(144, ch1), m48))
            mstore(add(base, 0xc0), and(shr(192, ch1), m48))
            mstore(add(base, 0xe0), and(shr(224, tr4), 0xff))
            mstore(add(base, 0x100), and(shr(232, tr4), 0xff))
            mstore(add(base, 0x120), and(shr(240, tr4), 0xff))
            mstore(add(base, 0x140), and(shr(248, tr4), 0xff))
            mstore(add(base, 0x160), and(shr(40, tr0), m40))
            mstore(add(base, 0x180), and(shr(80, tr0), m40))
            mstore(add(base, 0x1a0), and(shr(120, tr0), m40))
            mstore(add(base, 0x1c0), and(shr(160, tr0), m40))
            mstore(add(base, 0x1e0), and(sload(add(chSlot, 2)), m48))
            mstore(add(base, 0x200), authorityId)
            mstore(add(base, 0x220), reasonHash)
            mstore(add(base, 0x240), 0x2c0)
            mstore(add(base, 0x260), and(tr4, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(base, 0x280), and(shr(160, tr4), 0xffffffffffffffff))
            mstore(add(base, 0x2a0), and(shr(200, tr0), m40))
            let strSlot := add(trSlot, 3)
            let strWord := sload(strSlot)
            let strPtr := add(base, 0x2c0)
            let totalSize := 0x300
            switch and(strWord, 1)
            case 0 {
                let strLen := shr(1, and(strWord, 0xff))
                mstore(strPtr, strLen)
                if strLen {
                    mstore(add(strPtr, 0x20), and(strWord, not(0xff)))
                    totalSize := 0x320
                }
            }
            default {
                let strLen := shr(1, strWord)
                mstore(strPtr, strLen)
                mstore(0x00, strSlot)
                let dataSlot := keccak256(0x00, 0x20)
                let paddedLen := and(add(strLen, 31), not(31))
                for { let i := 0 } lt(i, paddedLen) { i := add(i, 0x20) } {
                    mstore(add(add(strPtr, 0x20), i), sload(add(dataSlot, shr(5, i))))
                }
                totalSize := add(0x300, paddedLen)
            }
            return(out, totalSize)
        }
    }

    function validateTransition(
        uint256 packageId,
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind
    ) external view {
        if (msg.sender != address(GOVERNANCE_KERNEL)) {
            (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(recognisedStateId);
            if (((stateWord >> 120) & 0xffffffffff) != packageId) revert AVACoreTypes.InvalidState(recognisedStateId);
        }
        if (
            toStatus == AVACoreTypes.RecognisedStateStatus.Vested
                && (openChallengeCountByRecognisedState[recognisedStateId] != 0
                    || challengeIdByRecognisedState[recognisedStateId] != 0)
        ) {
            revert AVACoreTypes.InvalidState(recognisedStateId);
        }
    }

    function _validateChallengeFiling(ChallengeFilingInput calldata input)
        private
        view
        returns (
            AVAGovernanceKernel.RecognisedStateReference memory challengeState,
            AVAGovernanceKernel.GovernedObjectReference memory challengeObject,
            AVAGovernanceKernel.RecognisedStateReference memory target
        )
    {
        if (address(AVAChallengePolicyValidation).code.length == 0) {
            revert AVACoreTypes.InvalidState(input.challengeRecognisedStateId);
        }
        return AVAChallengePolicyValidation.validateFiling(
            GOVERNANCE_KERNEL,
            AUTHORITY_MATRIX,
            IDENTITY_REGISTRY,
            RULE_PACKAGE_REGISTRY,
            POLICY_ROUTER,
            input
        );
    }

    function _requestChallengeFilingTransition(
        uint256 challengeId,
        AVAGovernanceKernel.RecognisedStateReference memory challengeState,
        AVAGovernanceKernel.RecognisedStateReference memory target,
        ChallengeFilingInput calldata input
    ) private returns (uint256) {
        bytes32 domain = FILING_DECISION_DOMAIN;
        uint256 chStateId = challengeState.id;
        uint256 chLastTr = challengeState.lastTransitionId;
        uint256 tgtId = target.id;
        uint256 tgtLastTr = target.lastTransitionId;
        uint256 pkgId = input.packageId;
        uint256 tgtPkgId = target.packageId;
        bytes32 reasonHash = input.reasonHash;
        bytes32 decisionHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), challengeId)
            mstore(add(ptr, 0x40), chStateId)
            mstore(add(ptr, 0x60), chLastTr)
            mstore(add(ptr, 0x80), tgtId)
            mstore(add(ptr, 0xa0), tgtLastTr)
            mstore(add(ptr, 0xc0), pkgId)
            mstore(add(ptr, 0xe0), tgtPkgId)
            mstore(add(ptr, 0x100), reasonHash)
            decisionHash := keccak256(ptr, 0x120)
        }
        return _requestSourceBoundTransition(
            AVAGovernanceKernel.SourceBoundTransitionInput({
                recognisedStateId: chStateId,
                expectedTransitionId: chLastTr,
                decisionPackageId: pkgId,
                sourceRecordId: challengeId,
                decisionEvidenceReceiptId: challengeState.evidenceReceiptId,
                disclosureTargetId: tgtId,
                roleKey: input.roleKey,
                authorityId: challengeState.subjectId,
                actionKey: AVACoreTypes.ACTION_FILE_CHALLENGE,
                decisionHash: decisionHash,
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                kind: AVACoreTypes.TransitionKind.Generic,
                reasonHash: reasonHash,
                reasonURI: input.reasonURI
            })
        );
    }

    function _requestSourceBoundTransition(AVAGovernanceKernel.SourceBoundTransitionInput memory transitionInput)
        private
        returns (uint256)
    {
        return GOVERNANCE_KERNEL.requestSourceBoundTransition(transitionInput);
    }

    function _validateStoredChallengePolicies(
        uint256 challengeId,
        bytes32 appId,
        bytes32 workflowKey,
        StoredChallengeRecord storage challenge,
        AVAGovernanceKernel.RecognisedStateReference memory target,
        StoredPolicyInput memory input
    ) private view returns (bytes32) {
        if (address(AVAChallengePolicyValidation).code.length == 0) revert AVACoreTypes.InvalidState(challengeId);
        return AVAChallengePolicyValidation.validateStored(
            GOVERNANCE_KERNEL, POLICY_ROUTER, challengeId, appId, workflowKey, challenge, target, input
        );
    }

    function _requireDecisionEvidence(uint256 packageId, bytes32 appId, bytes32 workflowKey, uint256 evidenceId)
        private
        view
    {
        EVIDENCE_REGISTRY.requireCorrectionSupport(evidenceId, packageId, appId, workflowKey);
    }

    function _stateLastTransitionId(uint256 stateId) private view returns (uint256) {
        (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(stateId);
        return (stateWord >> 80) & 0xffffffffff;
    }

    function _requireUsableEvidenceScope(
        uint256 evidenceReceiptId,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 subjectId,
        uint256 disclosurePolicyId
    ) private view {
        (bytes32 evidenceAppId, bytes32 evidenceWorkflowKey,, bytes32 evidenceSubjectId, uint256 evidenceDisclosurePolicyId)
        = EVIDENCE_REGISTRY.requireUsableEvidenceReferenceForPackage(evidenceReceiptId, packageId);
        if (
            evidenceAppId != appId || evidenceWorkflowKey != workflowKey || evidenceSubjectId != subjectId
                || evidenceDisclosurePolicyId != disclosurePolicyId
        ) {
            revert AVACoreTypes.InvalidState(evidenceReceiptId);
        }
    }

    function _requireNonConflictedAuthority(
        StoredChallengeRecord storage challenge,
        bytes32 appId,
        bytes32 roleKey,
        bytes32 actionKey,
        bytes32 authorityId
    ) private view returns (address authorityActor, AVAGovernanceKernel.RecognisedStateReference memory target) {
        _requireAuthority(appId, roleKey, actionKey, authorityId);
        if (msg.sender == challenge.filedBy) revert AVACoreTypes.NotAuthorised(msg.sender, actionKey);
        target = GOVERNANCE_KERNEL.getRecognisedStateReference(challenge.challengedRecognisedStateId);
        AVAIdentityRegistry.SubjectContext memory targetSubject = IDENTITY_REGISTRY.getSubjectContext(target.subjectId);
        if (msg.sender == targetSubject.account) {
            revert AVACoreTypes.NotAuthorised(msg.sender, actionKey);
        }
        authorityActor = msg.sender;
    }

    function _requireAuthority(bytes32 appId, bytes32 roleKey, bytes32 actionKey, bytes32 authorityId) private view {
        AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, appId, roleKey, actionKey, authorityId);
    }

    function _recordTransition(
        uint256 challengeId,
        StoredChallengeRecord storage challenge,
        TransitionWriteInput memory input
    ) private returns (uint256 transitionId) {
        transitionId = nextTransitionId++;
        uint256 decisionEvidenceId = challenge.decisionEvidenceReceiptId;
        if (
            (challengeId | input.challengeStateTransitionIdBefore | input.challengeStateTransitionIdAfter
                | input.targetTransitionIdBefore | input.targetTransitionIdAfter | decisionEvidenceId)
                > type(uint40).max || transitionId > type(uint48).max
        ) revert AVACoreTypes.InvalidState(challengeId);
        uint16 flags;
        bool skipAuth;
        bool skipReason;
        if (input.kind == ChallengeTransitionKind.Closure) {
            uint256 prevId = challenge.lastTransitionId;
            if (prevId != 0 && transitionId == prevId + 1) {
                StoredChallengeTransitionRecord storage prev = transitions[prevId];
                if (
                    prev.flags == 0 && prev.authorityId == input.authorityId && prev.reasonHash == input.reasonHash
                ) {
                    flags = FLAG_SAME_AS_PREV_TRANSITION;
                    skipAuth = true;
                    skipReason = true;
                }
            }
        } else if (input.kind == ChallengeTransitionKind.Screening) {
            flags = FLAG_DEFAULT_SCREENING_REASON;
            skipReason = true;
        }
        if (!skipAuth && input.authorityId == challenge.challengerSubjectId) {
            flags |= FLAG_AUTH_EQ_CHALLENGER;
            skipAuth = true;
        }
        StoredChallengeTransitionRecord storage record = transitions[transitionId];
        uint256 slot0 = challengeId | (input.challengeStateTransitionIdBefore << 40)
            | (input.challengeStateTransitionIdAfter << 80) | (input.targetTransitionIdBefore << 120)
            | (input.targetTransitionIdAfter << 160) | (decisionEvidenceId << 200) | (uint256(flags) << 240);
        uint256 slot4 = uint256(uint160(input.actor)) | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint8(input.kind)) << 224) | (uint256(uint8(input.fromStatus)) << 232)
            | (uint256(uint8(input.toStatus)) << 240) | (uint256(uint8(input.outcome)) << 248);
        bytes32 authId = input.authorityId;
        bytes32 rHash = input.reasonHash;
        assembly ("memory-safe") {
            let trSlot := record.slot
            sstore(trSlot, slot0)
            if iszero(skipAuth) { sstore(add(trSlot, 1), authId) }
            if iszero(skipReason) { sstore(add(trSlot, 2), rHash) }
            sstore(add(trSlot, 4), slot4)
        }
        if (bytes(input.reasonURI).length != 0) record.reasonURI = input.reasonURI;
        challenge.lastTransitionId = uint48(transitionId);
        emit ChallengeTransitionRecorded(
            transitionId,
            challengeId,
            input.kind,
            input.fromStatus,
            input.toStatus,
            input.outcome,
            input.targetTransitionIdAfter,
            input.authorityId,
            input.actor
        );
    }

    function _recordClosure(
        uint256 challengeId,
        StoredChallengeRecord storage challenge,
        ChallengeStatus fromStatus,
        uint256 targetTransitionId,
        bytes32 authorityId,
        bytes32 reasonHash,
        string memory reasonURI,
        address authorityActor
    ) private returns (uint256 transitionId) {
        challenge.status = ChallengeStatus.Closed;
        uint256 challengeTr = challenge.challengeStateTransitionIdAfterResolution;
        transitionId = _recordTransition(
            challengeId,
            challenge,
            TransitionWriteInput({
                kind: ChallengeTransitionKind.Closure,
                fromStatus: fromStatus,
                toStatus: ChallengeStatus.Closed,
                outcome: challenge.outcome,
                challengeStateTransitionIdBefore: challengeTr,
                challengeStateTransitionIdAfter: challengeTr,
                targetTransitionIdBefore: targetTransitionId,
                targetTransitionIdAfter: targetTransitionId,
                authorityId: authorityId,
                reasonHash: reasonHash,
                reasonURI: reasonURI,
                actor: authorityActor
            })
        );
    }

    function _requestRestorationTransition(
        uint256 challengeId,
        StoredChallengeRecord storage challenge,
        AVAGovernanceKernel.RecognisedStateReference memory target,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 decisionHash,
        AVACoreTypes.RecognisedStateStatus restorationStatus,
        bytes32 reasonHash,
        string calldata reasonURI
    ) private returns (uint256) {
        return _requestSourceBoundTransition(
            AVAGovernanceKernel.SourceBoundTransitionInput({
                recognisedStateId: challenge.challengedRecognisedStateId,
                expectedTransitionId: target.lastTransitionId,
                decisionPackageId: challenge.packageId,
                sourceRecordId: challengeId,
                decisionEvidenceReceiptId: challenge.decisionEvidenceReceiptId,
                disclosureTargetId: challenge.challengedRecognisedStateId,
                roleKey: roleKey,
                authorityId: authorityId,
                actionKey: AVACoreTypes.ACTION_APPLY_RESTORATION,
                decisionHash: decisionHash,
                toStatus: restorationStatus,
                kind: AVACoreTypes.TransitionKind.Restoration,
                reasonHash: reasonHash,
                reasonURI: reasonURI
            })
        );
    }

    function _decrementOpenChallenge(uint256 challengeId, StoredChallengeRecord storage challenge) private {
        uint256 targetStateId = challenge.challengedRecognisedStateId;
        uint256 openCount = openChallengeCountByRecognisedState[targetStateId];
        if (openCount == 0) revert AVACoreTypes.InvalidState(challengeId);
        unchecked {
            openChallengeCountByRecognisedState[targetStateId] = openCount - 1;
        }
    }

    function _challengeStorage(uint256 id) private view returns (StoredChallengeRecord storage challenge) {
        challenge = challenges[id];
        if (challenge.filedBy == address(0)) revert AVACoreTypes.UnknownReference(id);
    }

    function _isRestorableOutcome(ChallengeOutcome outcome) private pure returns (bool) {
        return outcome == ChallengeOutcome.Upheld || outcome == ChallengeOutcome.RejectedGoodFaith
            || outcome == ChallengeOutcome.MaliciousOrFabricated;
    }

    function _restorationStatus(AVACoreTypes.RecognisedStateStatus targetStatusAtFiling)
        private
        pure
        returns (AVACoreTypes.RecognisedStateStatus)
    {
        if (targetStatusAtFiling == AVACoreTypes.RecognisedStateStatus.Challengeable) {
            return AVACoreTypes.RecognisedStateStatus.Challengeable;
        }
        if (
            targetStatusAtFiling == AVACoreTypes.RecognisedStateStatus.Vested
                || targetStatusAtFiling == AVACoreTypes.RecognisedStateStatus.Restored
        ) {
            return AVACoreTypes.RecognisedStateStatus.Restored;
        }
        revert AVACoreTypes.InvalidState(uint256(targetStatusAtFiling));
    }

    function _requireRestorationLineage(
        uint256 challengeId,
        StoredChallengeRecord storage challenge,
        AVAGovernanceKernel.RecognisedStateReference memory target
    ) private view {
        if (challenge.outcome == ChallengeOutcome.Upheld) {
            if (
                target.status != AVACoreTypes.RecognisedStateStatus.Downgraded
                    && target.status != AVACoreTypes.RecognisedStateStatus.Voided
            ) {
                revert AVACoreTypes.InvalidState(challengeId);
            }
            return;
        }
        if (
            target.lastTransitionId != challenge.targetTransitionIdAtFiling
                || target.status != challenge.targetStatusAtFiling
        ) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }

    function _screeningReasonHash(uint256 challengeId) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 0x40)
            mstore(add(ptr, 0x20), challengeId)
            mstore(add(ptr, 0x40), 19)
            mstore(add(ptr, 0x60), 0x6368616c6c656e67652d73637265656e696e6700000000000000000000000000)
            h := keccak256(ptr, 0x80)
        }
    }

    function _toU48(uint256 value) private pure returns (uint48) {
        if (value > type(uint48).max) revert AVACoreTypes.InvalidState(value);
        return uint48(value);
    }

    function _filingKey(bytes32 appId, uint256 recognisedStateId, uint256 transitionId, address challengerAccount)
        private
        pure
        returns (bytes32 h)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 0x20), recognisedStateId)
            mstore(add(ptr, 0x40), transitionId)
            mstore(add(ptr, 0x60), challengerAccount)
            h := keccak256(ptr, 0x80)
        }
    }
}
