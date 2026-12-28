// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAAuthorityMatrix} from "./AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVACoreCallHelpers} from "./AVACoreCallHelpers.sol";
import {AVACapabilityKeys} from "./AVACapabilityKeys.sol";
import {AVAGovernanceKernel} from "./AVAGovernanceKernel.sol";
import {AVACoreRulePackageRegistry} from "./AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";
import {IRuleModuleIdentity} from "../interfaces/IRuleModuleIdentity.sol";
import {
    IAVACorrectionReview,
    IAVACorrectionReviewOrigin,
    IAVAProcedureCorrectionReviewOrigin
} from "./interfaces/IAVACorrectionReview.sol";

interface IAVAAllocationWithdrawalOrigin {
    function withdrawalResolutionIdByRequest(uint256 requestId) external view returns (uint256);
}

/// @notice Separately authorised Core review path for accepted correction cases.
/// @dev Historical domain policies cannot veto this review path.
contract AVACorrectionRegistry is IAVACorrectionReview {
    // Slot order coupled to assembly sload reads (scopeSlot / scopeSlot + 1) in getCase.
    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
    }

    struct StoredCaseRecord {
        // Packed writes in registerCase depend on this slot/bit layout.
        address origin;
        uint64 acceptedAt;
        TargetKind kind;
        uint64 packageId;
        uint64 targetPackageId;
        uint64 sourceStateId;
        uint64 originCaseId;
        uint64 targetId;
        uint64 originalTargetVersion;
        uint64 filingEvidenceId;
        uint64 reviewId;
        bytes32 challengerSubjectId;
        address originalActor;
        address challenger;
        address affectedActor;
    }

    struct StoredReviewRecord {
        // Packed writes in review depend on this slot/bit layout.
        address actor;
        uint64 reviewedAt;
        Outcome outcome;
        bool sameAuthorityAsFinding;
        uint64 caseId;
        uint64 expectedTargetVersion;
        uint64 evidenceId;
        uint64 findingExistingId;
        address asset;
        uint64 findingSupersedesId;
        address recipient;
        uint256 amount;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        bytes32 reviewHash;
    }

    // Packed slot/bit layout coupled to _recordFinding, getReview, and _returnFinding.
    struct StoredRecognisedFinding {
        uint64 caseId;
        uint64 targetVersion;
        uint64 evidenceId;
        uint64 supersedesFindingId;
        bytes32 claimHash;
        bytes32 useScopeHash;
        bytes32 burdenHash;
        bytes32 verifierAuthorityId;
        address verifier;
        uint64 formedAt;
        bool independentReview;
    }

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    mapping(uint256 => StoredCaseRecord) private cases;
    mapping(uint256 => PackageScope) private packageScopes;
    mapping(uint256 => StoredReviewRecord) private reviews;
    mapping(bytes32 => uint256) public caseIdByOrigin;
    uint256 public nextCaseId = 1;
    uint256 public nextReviewId = 1;
    uint256 private constant ACTIVE_REVIEW_ID_SLOT = 1;
    mapping(uint256 => StoredRecognisedFinding) private findings;
    mapping(uint256 => uint256) public findingIdByCase;
    mapping(uint256 => uint256) public supersededByFindingId;
    uint256 public nextFindingId = 1;
    mapping(bytes32 => mapping(address => bytes32)) public requestOriginCodeHash;
    mapping(bytes32 => mapping(address => bool)) public requestOriginDisabled;

    event CaseAccepted(uint256 indexed caseId, address indexed origin, uint256 indexed originCaseId, TargetKind kind);
    event CaseReviewed(uint256 indexed reviewId, uint256 indexed caseId, Outcome outcome, address actor);
    event FindingRecognised(uint256 indexed findingId, uint256 indexed caseId, bytes32 claimHash, bytes32 useScopeHash);
    event FindingReferenced(uint256 indexed findingId, uint256 indexed caseId);
    event RequestOriginBound(bytes32 indexed appId, address indexed origin, bytes32 codeHash);
    event RequestOriginEnabled(bytes32 indexed appId, address indexed origin, bool enabled);

    constructor(AVAGovernanceKernel host) {
        GOVERNANCE_KERNEL = host;
    }

    function activeReviewId() external view returns (uint256 id) {
        return _activeReviewId();
    }

    function _activeReviewId() private view returns (uint256 id) {
        assembly ("memory-safe") {
            id := tload(ACTIVE_REVIEW_ID_SLOT)
        }
    }

    function _setActiveReviewId(uint256 id) private {
        assembly ("memory-safe") {
            tstore(ACTIVE_REVIEW_ID_SLOT, id)
        }
    }

    /// @notice Pins an application's request-origin contract by code hash.
    function bindRequestOrigin(bytes32 appId, address origin) external {
        _requireApplicationAdmin(appId);
        bytes32 codeHash = _requireValidRequestOrigin(origin);
        bytes32 pinned = requestOriginCodeHash[appId][origin];
        if (pinned != bytes32(0) && pinned != codeHash) revert AVACoreTypes.InvalidState(0);
        requestOriginCodeHash[appId][origin] = codeHash;
        emit RequestOriginBound(appId, origin, codeHash);
    }

    /// @notice Enables or disables future request intake and ordinary findings for a bound origin.
    function setRequestOriginEnabled(bytes32 appId, address origin, bool enabled) external {
        _requireApplicationAdmin(appId);
        bytes32 pinned = requestOriginCodeHash[appId][origin];
        if (pinned == bytes32(0) || (enabled && _requireValidRequestOrigin(origin) != pinned)) {
            revert AVACoreTypes.InvalidState(0);
        }
        requestOriginDisabled[appId][origin] = !enabled;
        emit RequestOriginEnabled(appId, origin, enabled);
    }

    function _requireApplicationAdmin(bytes32 appId) private view {
        GOVERNANCE_KERNEL.AUTHORITY_MATRIX().APPLICATION_REGISTRY().requireApplicationAdmin(msg.sender, appId);
    }

    function _requireValidRequestOrigin(address origin) private view returns (bytes32) {
        if (
            !AVACoreTypes.hasContractCode(origin)
                || IAVACorrectionReviewOrigin(origin).GOVERNANCE_KERNEL() != address(GOVERNANCE_KERNEL)
        ) revert AVACoreTypes.InvalidState(0);
        return origin.codehash;
    }

    function _isEnabledRequestOrigin(bytes32 appId, address origin) private view returns (bool) {
        bytes32 pinned = requestOriginCodeHash[appId][origin];
        return !requestOriginDisabled[appId][origin] && pinned != bytes32(0) && pinned == origin.codehash;
    }

    function _requireSourceOriginIdentity(uint256 targetPackageId, address origin, uint256 revertId) private view {
        bytes32 expected = GOVERNANCE_KERNEL.sourceBoundTransitionRequesterIdentityByPackage(targetPackageId);
        if (expected == bytes32(0) || IRuleModuleIdentity(origin).moduleIdentityHash() != expected) {
            revert AVACoreTypes.InvalidState(revertId);
        }
    }

    /// @notice Records a substantive finding after the origin's adjudication checks.
    function recordFinding(FindingFormation calldata input) external returns (uint256) {
        // Unscreened procedural exits may have no accepted review case yet.
        if (!input.substantive) {
            _requireEmptyFinding(input.finding, input.caseId);
            return 0;
        }
        StoredCaseRecord storage item = _case(input.caseId);
        if (
            msg.sender != item.origin || _activeReviewId() != 0
                || input.targetVersion != _requirePending(input.caseId, item)
        ) {
            revert AVACoreTypes.InvalidState(input.caseId);
        }
        if (item.kind == TargetKind.Allocation || item.kind == TargetKind.Effect) {
            if (!_isEnabledRequestOrigin(packageScopes[item.packageId].appId, msg.sender)) {
                revert AVACoreTypes.NotAuthorised(msg.sender, _formationAction(item.kind));
            }
        } else if (item.kind == TargetKind.Source) {
            _requireSourceOriginIdentity(item.targetPackageId, msg.sender, input.caseId);
        } else {
            if (
                GOVERNANCE_KERNEL.RULE_PACKAGE_REGISTRY().getModule(item.packageId, AVACapabilityKeys.PROCEDURE_REVIEW)
                    != msg.sender
            ) {
                revert AVACoreTypes.InvalidState(input.caseId);
            }
        }
        return _recordFinding(input.caseId, item, input, GOVERNANCE_KERNEL.EVIDENCE_REGISTRY());
    }

    function getFinding(uint256 id) external view returns (RecognisedFinding memory) {
        if (findings[id].caseId == 0) revert AVACoreTypes.UnknownReference(id);
        _returnFinding(id);
    }

    /// @notice Current reuse eligibility under the same evidence rules as an existing finding reference.
    function requireUsableFindingReference(uint256 id) external view returns (RecognisedFinding memory) {
        StoredRecognisedFinding storage finding = findings[id];
        if (finding.caseId == 0) revert AVACoreTypes.UnknownReference(id);
        if (supersededByFindingId[id] != 0) revert AVACoreTypes.InvalidState(id);
        _requireFindingEvidence(
            finding.caseId,
            cases[finding.caseId],
            finding.evidenceId,
            finding.verifierAuthorityId,
            finding.independentReview,
            false,
            AVAEvidenceRegistry(address(0))
        );
        _returnFinding(id);
    }

    function _recordFinding(
        uint256 caseId,
        StoredCaseRecord storage item,
        FindingFormation memory input,
        AVAEvidenceRegistry evidenceRegistry
    )
        private
        returns (uint256 id)
    {
        bool independent = msg.sig == this.review.selector;
        FindingInput memory accepted = input.finding;
        if (
            findingIdByCase[caseId] != 0 || accepted.claimHash == bytes32(0) || accepted.useScopeHash == bytes32(0)
                || accepted.burdenHash == bytes32(0)
        ) {
            revert AVACoreTypes.InvalidState(caseId);
        }
        if (!independent) {
            GOVERNANCE_KERNEL.AUTHORITY_MATRIX()
                .requireAuthorisedSubject(
                    input.verifier, packageScopes[item.packageId].appId, input.roleKey, _formationAction(item.kind), input.authorityId
                );
            evidenceRegistry = _requireFindingEvidence(
                caseId, item, input.evidenceId, input.authorityId, false, true, evidenceRegistry
            );
        }
        if (accepted.existingFindingId != 0) {
            id = accepted.existingFindingId;
            StoredRecognisedFinding storage prior = findings[id];
            _requireSameFindingTarget(item, id, prior);
            if (
                accepted.supersedesFindingId != 0 || supersededByFindingId[id] != 0
                    || accepted.claimHash != prior.claimHash || accepted.useScopeHash != prior.useScopeHash
                    || accepted.burdenHash != prior.burdenHash
            ) revert AVACoreTypes.InvalidState(id);
            _requireFindingEvidence(
                prior.caseId,
                cases[prior.caseId],
                prior.evidenceId,
                prior.verifierAuthorityId,
                prior.independentReview,
                false,
                evidenceRegistry
            );
        } else {
            uint256 previous = accepted.supersedesFindingId;
            if (previous != 0) {
                StoredRecognisedFinding storage previousFinding = findings[previous];
                _requireSameFindingTarget(item, previous, previousFinding);
                if (
                    supersededByFindingId[previous] != 0 || previousFinding.useScopeHash != accepted.useScopeHash
                        || (!independent && previousFinding.independentReview)
                ) {
                    revert AVACoreTypes.InvalidState(previous);
                }
            }
            if ((caseId | input.targetVersion | input.evidenceId | previous) > type(uint64).max) {
                revert AVACoreTypes.InvalidState(caseId);
            }
            id = nextFindingId++;
            StoredRecognisedFinding storage rec = findings[id];
            uint256 fSlot0 = caseId | (input.targetVersion << 64) | (input.evidenceId << 128) | (previous << 192);
            uint256 fSlot5 = uint256(uint160(input.verifier)) | (uint256(uint64(block.timestamp)) << 160)
                | (independent ? (uint256(1) << 224) : 0);
            assembly ("memory-safe") {
                let s := rec.slot
                sstore(s, fSlot0)
                sstore(add(s, 5), fSlot5)
            }
            rec.claimHash = accepted.claimHash;
            rec.useScopeHash = accepted.useScopeHash;
            rec.burdenHash = accepted.burdenHash;
            rec.verifierAuthorityId = input.authorityId;
            if (previous != 0) supersededByFindingId[previous] = id;
            emit FindingRecognised(id, caseId, accepted.claimHash, accepted.useScopeHash);
        }
        findingIdByCase[caseId] = id;
        emit FindingReferenced(id, caseId);
    }

    function _requireEmptyFinding(FindingInput calldata input, uint256 caseId) private pure {
        if (
            input.existingFindingId != 0 || input.supersedesFindingId != 0 || input.claimHash != bytes32(0)
                || input.useScopeHash != bytes32(0) || input.burdenHash != bytes32(0)
        ) {
            revert AVACoreTypes.InvalidState(caseId);
        }
    }

    function _requireSameFindingTarget(
        StoredCaseRecord storage item,
        uint256 priorId,
        StoredRecognisedFinding storage prior
    ) private view {
        if (prior.caseId == 0) revert AVACoreTypes.InvalidState(0);
        StoredCaseRecord storage original = cases[prior.caseId];
        if (
            item.origin != original.origin || item.packageId != original.packageId || item.kind != original.kind
                || item.targetId != original.targetId || item.sourceStateId != original.sourceStateId
        ) revert AVACoreTypes.InvalidState(priorId);
    }

    function _requireFindingEvidence(
        uint256 caseId,
        StoredCaseRecord storage item,
        uint256 id,
        bytes32 authorityId,
        bool independent,
        bool authorityVerified,
        AVAEvidenceRegistry evidenceRegistry
    ) private view returns (AVAEvidenceRegistry) {
        if (address(evidenceRegistry) == address(0)) evidenceRegistry = GOVERNANCE_KERNEL.EVIDENCE_REGISTRY();
        uint256 packageId = item.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bool checkAuthority = independent;
        if (independent) {
            _requireEvidence(evidenceRegistry, caseId, item, id, authorityId);
        } else {
            checkAuthority =
                evidenceRegistry.requireCorrectionSupport(id, packageId, scope.appId, scope.workflowKey) != authorityId;
        }
        if (checkAuthority && !authorityVerified) {
            GOVERNANCE_KERNEL.IDENTITY_REGISTRY().requireActiveSubjectReference(authorityId, scope.appId);
        }
        return evidenceRegistry;
    }

    function _formationAction(TargetKind kind) private pure returns (bytes32) {
        if (kind == TargetKind.Source) return AVACoreTypes.ACTION_RESOLVE_CHALLENGE;
        if (kind == TargetKind.Procedure) return AVACoreTypes.ACTION_RESOLVE_PROCEDURE_CHALLENGE;
        return AVACoreTypes.ACTION_RESOLVE_REQUEST_CHALLENGE;
    }

    function registerCase(CaseInput calldata input) external returns (uint256 id) {
        if (
            _activeReviewId() != 0 || input.originCaseId == 0 || input.targetId == 0 || input.filingEvidenceId == 0
                || input.challenger == address(0) || input.challengerSubjectId == bytes32(0)
        ) {
            revert AVACoreTypes.InvalidState(input.originCaseId);
        }
        if (IAVACorrectionReviewOrigin(msg.sender).GOVERNANCE_KERNEL() != address(GOVERNANCE_KERNEL)) {
            revert AVACoreTypes.InvalidState(input.originCaseId);
        }
        AVACoreRulePackageRegistry packageRegistry = GOVERNANCE_KERNEL.RULE_PACKAGE_REGISTRY();
        AVACoreRulePackageRegistry.VerifiedPackageContext memory rule;
        address procedureReviewModule;
        if (input.kind == TargetKind.Procedure) {
            bytes32[] memory keys = new bytes32[](1);
            keys[0] = AVACapabilityKeys.PROCEDURE_REVIEW;
            address[] memory modules;
            (rule, modules) = packageRegistry.getVerifiedModulesCompact(input.packageId, keys);
            procedureReviewModule = modules[0];
        } else {
            rule = packageRegistry.getVerifiedPackageContext(input.packageId);
        }
        if (rule.appId != input.appId || rule.workflowKey != input.workflowKey) {
            revert AVACoreTypes.InvalidState(input.packageId);
        }
        address originalActor = input.originalActor;
        address affectedActor = input.affectedActor;
        if (input.kind == TargetKind.Source) {
            AVAGovernanceKernel.RecognisedStateReference memory state =
                GOVERNANCE_KERNEL.getRecognisedStateReference(input.targetId);
            if (
                GOVERNANCE_KERNEL.sourceBoundTransitionRequesterByPackage(state.packageId) != msg.sender
                    || state.packageId != input.targetPackageId || state.appId != input.appId
                    || state.id != input.sourceStateId
            ) revert AVACoreTypes.InvalidState(input.targetId);
            _requireSourceOriginIdentity(state.packageId, msg.sender, input.targetId);
            AVACoreTypes.RecognisedStateTransitionRecord memory occurrence =
                GOVERNANCE_KERNEL.getRecognisedStateTransition(input.originalTargetVersion);
            if (occurrence.recognisedStateId != state.id) {
                revert AVACoreTypes.InvalidState(input.originalTargetVersion);
            }
            originalActor = occurrence.createdBy;
            affectedActor = GOVERNANCE_KERNEL.IDENTITY_REGISTRY().getSubjectContext(state.subjectId).account;
        } else if (input.kind == TargetKind.Procedure) {
            if (procedureReviewModule != msg.sender) revert AVACoreTypes.InvalidState(input.packageId);
        } else if (!_isEnabledRequestOrigin(input.appId, msg.sender)) {
            revert AVACoreTypes.InvalidState(input.originCaseId);
        }
        bytes32 key;
        uint8 kindVal = uint8(input.kind);
        uint256 originCaseId = input.originCaseId;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, caller())
            mstore(add(ptr, 32), and(kindVal, 0xff))
            mstore(add(ptr, 64), originCaseId)
            key := keccak256(ptr, 96)
        }
        uint256 existingCaseId = caseIdByOrigin[key];
        if (existingCaseId != 0) revert AVACoreTypes.InvalidState(existingCaseId);
        if (
            (input.packageId | input.targetPackageId | input.sourceStateId | input.originCaseId
                | input.targetId | input.originalTargetVersion | input.filingEvidenceId) > type(uint64).max
        ) revert AVACoreTypes.InvalidState(input.originCaseId);
        PackageScope storage scope = packageScopes[input.packageId];
        if (scope.appId == bytes32(0)) {
            scope.appId = input.appId;
            scope.workflowKey = input.workflowKey;
        }
        id = nextCaseId++;
        StoredCaseRecord storage stored = cases[id];
        uint256 cSlot0 = uint256(uint160(msg.sender))
            | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint8(input.kind)) << 224);
        uint256 cSlot1 = uint256(uint64(input.packageId))
            | (uint256(uint64(input.targetPackageId)) << 64)
            | (uint256(uint64(input.sourceStateId)) << 128)
            | (uint256(uint64(input.originCaseId)) << 192);
        uint256 cSlot2 = uint256(uint64(input.targetId))
            | (uint256(uint64(input.originalTargetVersion)) << 64)
            | (uint256(uint64(input.filingEvidenceId)) << 128);
        assembly ("memory-safe") {
            let s := stored.slot
            sstore(s, cSlot0)
            sstore(add(s, 1), cSlot1)
            sstore(add(s, 2), cSlot2)
        }
        stored.challengerSubjectId = input.challengerSubjectId;
        if (originalActor != address(0)) stored.originalActor = originalActor;
        stored.challenger = input.challenger;
        if (affectedActor != address(0)) stored.affectedActor = affectedActor;
        caseIdByOrigin[key] = id;
        emit CaseAccepted(id, msg.sender, input.originCaseId, input.kind);
    }

    function canRegisterEvidence(uint256 id, address actor, bytes32 roleKey, bytes32 authorityId)
        external
        view
        returns (bytes32, bytes32, uint256)
    {
        StoredCaseRecord storage item = _case(id);
        _requirePending(id, item);
        _requireReviewer(GOVERNANCE_KERNEL.AUTHORITY_MATRIX(), item, actor, roleKey, authorityId);
        uint256 packageId = item.packageId;
        PackageScope storage scope = packageScopes[packageId];
        return (scope.appId, scope.workflowKey, packageId);
    }

    function review(ReviewInput calldata input) external returns (uint256 id) {
        uint256 caseId = input.caseId;
        if (_activeReviewId() != 0) revert AVACoreTypes.InvalidState(caseId);
        StoredCaseRecord storage item = _case(caseId);
        uint256 targetVersion = _requirePending(caseId, item);
        AVAAuthorityMatrix authority = GOVERNANCE_KERNEL.AUTHORITY_MATRIX();
        _requireReviewer(authority, item, msg.sender, input.roleKey, input.authorityId);
        if (
            input.reasonHash == bytes32(0) || input.outcome == Outcome.None || input.expectedTargetVersion != targetVersion
        ) {
            revert AVACoreTypes.InvalidState(caseId);
        }
        AVAEvidenceRegistry evidenceRegistry;
        if (input.outcome == Outcome.TargetChanged) {
            // Withdrawal retains a procedural head or post-withdrawal allocation head while retiring pending control.
            // Realised effects are immutable and cannot close neutrally as TargetChanged.
            if (
                input.evidenceId != 0 || item.kind == TargetKind.Effect
                    || (item.kind == TargetKind.Allocation
                        && IAVAAllocationWithdrawalOrigin(item.origin)
                            .withdrawalResolutionIdByRequest(item.targetId) == 0)
                    || (item.kind != TargetKind.Allocation && targetVersion == item.originalTargetVersion
                        && !(item.kind == TargetKind.Procedure
                            && !IAVAProcedureCorrectionReviewOrigin(item.origin)
                                .correctionTargetCurrent(item.originCaseId)))
            ) {
                revert AVACoreTypes.InvalidState(caseId);
            }
        } else if (input.outcome == Outcome.EvidenceUnavailable) {
            if (input.evidenceId != 0) revert AVACoreTypes.InvalidState(caseId);
            evidenceRegistry = GOVERNANCE_KERNEL.EVIDENCE_REGISTRY();
            if (
                _isSubjectActive(item.challengerSubjectId)
                    && _isEvidenceActive(evidenceRegistry, item.filingEvidenceId)
                    && evidenceRegistry.isEvidenceAvailableForPackage(item.filingEvidenceId, item.packageId)
            ) {
                revert AVACoreTypes.InvalidState(caseId);
            }
        } else {
            evidenceRegistry = GOVERNANCE_KERNEL.EVIDENCE_REGISTRY();
            _requireEvidence(evidenceRegistry, caseId, item, input.evidenceId, input.authorityId);
            if (
                (input.outcome == Outcome.Withdrawn || input.outcome == Outcome.Affirmed)
                    && (item.kind == TargetKind.Source || item.kind == TargetKind.Procedure)
                    && targetVersion != item.originalTargetVersion
            ) revert AVACoreTypes.InvalidState(caseId);
        }
        if (input.outcome == Outcome.Withdrawn && item.kind == TargetKind.Effect) {
            revert AVACoreTypes.InvalidState(caseId);
        }
        if (input.outcome == Outcome.Compensate) {
            if (
                item.kind != TargetKind.Effect || !AVACoreTypes.hasContractCode(input.asset)
                    || input.recipient == address(0) || input.amount == 0
            ) revert AVACoreTypes.InvalidState(caseId);
            (bool allowed,) = authority.permissionState(
                packageScopes[item.packageId].appId, input.roleKey, AVACoreTypes.ACTION_AUTHORISE_REQUEST_REMEDY
            );
            if (!allowed) revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_AUTHORISE_REQUEST_REMEDY);
        } else if (input.asset != address(0) || input.recipient != address(0) || input.amount != 0) {
            revert AVACoreTypes.InvalidState(caseId);
        }
        // Neutral outcomes close the case without accepting a merits finding.
        bool substantive = input.outcome != Outcome.EvidenceUnavailable && input.outcome != Outcome.TargetChanged;
        bool sameAuthAsFinding;
        if (substantive) {
            uint256 findingId = _recordFinding(
                caseId,
                item,
                FindingFormation({
                    caseId: caseId,
                    targetVersion: targetVersion,
                    evidenceId: input.evidenceId,
                    roleKey: input.roleKey,
                    authorityId: input.authorityId,
                    verifier: msg.sender,
                    substantive: true,
                    finding: input.finding
                }),
                evidenceRegistry
            );
            sameAuthAsFinding =
                input.finding.existingFindingId == 0 || findings[findingId].verifierAuthorityId == input.authorityId;
        } else {
            _requireEmptyFinding(input.finding, caseId);
        }
        id = nextReviewId++;
        if (
            (id | caseId | input.expectedTargetVersion | input.evidenceId | input.finding.existingFindingId
                | input.finding.supersedesFindingId) > type(uint64).max
        ) revert AVACoreTypes.InvalidState(caseId);
        bytes32 reviewHash = keccak256(abi.encode(block.chainid, address(this), id, input, msg.sender));
        StoredReviewRecord storage reviewRec = reviews[id];
        uint256 rSlot0 = uint256(uint160(msg.sender))
            | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint8(input.outcome)) << 224)
            | (sameAuthAsFinding ? (uint256(1) << 232) : 0);
        uint256 rSlot1 = uint256(uint64(caseId))
            | (uint256(uint64(input.expectedTargetVersion)) << 64)
            | (substantive
                ? ((uint256(uint64(input.evidenceId)) << 128) | (uint256(uint64(input.finding.existingFindingId)) << 192))
                : 0);
        uint256 rSlot2 = (input.outcome == Outcome.Compensate ? uint256(uint160(input.asset)) : 0)
            | (substantive ? (uint256(uint64(input.finding.supersedesFindingId)) << 160) : 0);
        assembly ("memory-safe") {
            let s := reviewRec.slot
            sstore(s, rSlot0)
            sstore(add(s, 1), rSlot1)
            if rSlot2 { sstore(add(s, 2), rSlot2) }
        }
        reviewRec.roleKey = input.roleKey;
        if (!sameAuthAsFinding) reviewRec.authorityId = input.authorityId;
        reviewRec.reasonHash = input.reasonHash;
        if (input.outcome == Outcome.Compensate) {
            reviewRec.recipient = input.recipient;
            reviewRec.amount = input.amount;
        }
        reviewRec.reviewHash = reviewHash;
        item.reviewId = uint64(id);
        _setActiveReviewId(id);
        IAVACorrectionReviewOrigin(item.origin).applyCorrectionReview(id);
        _setActiveReviewId(0);
        emit CaseReviewed(id, caseId, input.outcome, msg.sender);
    }

    function _activeReview(uint256 id, address expectedOrigin, uint256 revertId)
        private
        view
        returns (StoredReviewRecord storage record, StoredCaseRecord storage item)
    {
        if (id == 0 || _activeReviewId() != id) revert AVACoreTypes.InvalidState(revertId);
        record = reviews[id];
        item = cases[record.caseId];
        if (item.origin != expectedOrigin) revert AVACoreTypes.InvalidState(revertId);
    }

    function sourceRepair(uint256 id, address origin) external view returns (SourceRepair memory repair) {
        if (msg.sender != address(GOVERNANCE_KERNEL)) revert AVACoreTypes.InvalidState(id);
        (StoredReviewRecord storage record, StoredCaseRecord storage item) = _activeReview(id, origin, id);
        if (item.kind != TargetKind.Source || record.outcome != Outcome.Withdrawn) {
            revert AVACoreTypes.InvalidState(id);
        }
        uint256 stateId = item.targetId;
        uint256 expectedTransitionId = record.expectedTargetVersion;
        uint256 decisionPackageId = item.packageId;
        uint256 evidenceId = record.evidenceId;
        bytes32 authorityId = _reviewAuthorityId(record);
        address actor = record.actor;
        bytes32 reasonHash = record.reasonHash;
        assembly ("memory-safe") {
            if iszero(1) { pop(repair) }
            let out := mload(0x40)
            mstore(out, stateId)
            mstore(add(out, 0x20), expectedTransitionId)
            mstore(add(out, 0x40), decisionPackageId)
            mstore(add(out, 0x60), evidenceId)
            mstore(add(out, 0x80), authorityId)
            mstore(add(out, 0xa0), actor)
            mstore(add(out, 0xc0), reasonHash)
            return(out, 0xe0)
        }
    }

    function activeDisposition(uint256 id) external view returns (Disposition memory) {
        (StoredReviewRecord storage record, StoredCaseRecord storage item) = _activeReview(id, msg.sender, id);
        uint256 caseId = record.caseId;
        uint256 originCaseId = item.originCaseId;
        uint256 expectedTargetVersion = record.expectedTargetVersion;
        Outcome outcome = record.outcome;
        uint256 evidenceId = record.evidenceId;
        bytes32 authorityId = _reviewAuthorityId(record);
        address actor = record.actor;
        bytes32 reasonHash = record.reasonHash;
        assembly ("memory-safe") {
            let out := mload(0x40)
            mstore(out, caseId)
            mstore(add(out, 0x20), originCaseId)
            mstore(add(out, 0x40), expectedTargetVersion)
            mstore(add(out, 0x60), outcome)
            mstore(add(out, 0x80), evidenceId)
            mstore(add(out, 0xa0), authorityId)
            mstore(add(out, 0xc0), actor)
            mstore(add(out, 0xe0), reasonHash)
            return(out, 0x100)
        }
    }

    /// @notice Verifies active withdrawal review proof for a procedure decision.
    function requireActiveProcedureWithdrawal(
        uint256 reviewId,
        address origin,
        uint256 decisionId,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId
    ) external view {
        (StoredReviewRecord storage record, StoredCaseRecord storage item) = _activeReview(reviewId, origin, decisionId);
        PackageScope storage scope = packageScopes[item.packageId];
        if (
            item.kind != TargetKind.Procedure || item.targetId != decisionId
                || record.outcome != Outcome.Withdrawn || record.expectedTargetVersion != decisionId
                || scope.appId != appId || scope.workflowKey != workflowKey || item.targetPackageId != packageId
        ) revert AVACoreTypes.InvalidState(decisionId);
    }

    function activeReviewTerms(uint256 id) external view returns (ReviewTerms memory) {
        (StoredReviewRecord storage record, StoredCaseRecord storage item) = _activeReview(id, msg.sender, id);
        uint256 originCaseId = item.originCaseId;
        uint256 expectedTargetVersion = record.expectedTargetVersion;
        Outcome outcome = record.outcome;
        uint256 evidenceId = record.evidenceId;
        bytes32 roleKey = record.roleKey;
        bytes32 authorityId = _reviewAuthorityId(record);
        address actor = record.actor;
        bytes32 reasonHash = record.reasonHash;
        address asset = record.asset;
        address recipient = record.recipient;
        uint256 amount = record.amount;
        bytes32 reviewHash = record.reviewHash;
        assembly ("memory-safe") {
            let out := mload(0x40)
            mstore(out, originCaseId)
            mstore(add(out, 0x20), expectedTargetVersion)
            mstore(add(out, 0x40), outcome)
            mstore(add(out, 0x60), evidenceId)
            mstore(add(out, 0x80), roleKey)
            mstore(add(out, 0xa0), authorityId)
            mstore(add(out, 0xc0), actor)
            mstore(add(out, 0xe0), reasonHash)
            mstore(add(out, 0x100), asset)
            mstore(add(out, 0x120), recipient)
            mstore(add(out, 0x140), amount)
            mstore(add(out, 0x160), reviewHash)
            return(out, 0x180)
        }
    }

    function getCase(uint256 id) external view returns (CaseRecord memory) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, id)
            mstore(0x20, cases.slot)
            let slot := keccak256(0x00, 0x40)
            let s0 := sload(slot)
            let originAddr := and(s0, 0xffffffffffffffffffffffffffffffffffffffff)
            if iszero(originAddr) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            let s1 := sload(add(slot, 1))
            let s2 := sload(add(slot, 2))
            let packageId := and(s1, 0xffffffffffffffff)
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            let out := mload(0x40)
            mstore(out, id)
            mstore(add(out, 0x20), originAddr)
            mstore(add(out, 0x40), and(shr(224, s0), 0xff))
            mstore(add(out, 0x60), sload(scopeSlot))
            mstore(add(out, 0x80), sload(add(scopeSlot, 1)))
            mstore(add(out, 0xa0), packageId)
            mstore(add(out, 0xc0), and(shr(64, s1), 0xffffffffffffffff))
            mstore(add(out, 0xe0), and(shr(128, s1), 0xffffffffffffffff))
            mstore(add(out, 0x100), shr(192, s1))
            mstore(add(out, 0x120), and(s2, 0xffffffffffffffff))
            mstore(add(out, 0x140), and(shr(64, s2), 0xffffffffffffffff))
            mstore(add(out, 0x160), and(shr(128, s2), 0xffffffffffffffff))
            mstore(add(out, 0x180), sload(add(slot, 3)))
            mstore(add(out, 0x1a0), and(sload(add(slot, 4)), 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x1c0), and(sload(add(slot, 5)), 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x1e0), and(sload(add(slot, 6)), 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x200), and(shr(160, s0), 0xffffffffffffffff))
            mstore(add(out, 0x220), shr(192, s2))
            return(out, 0x240)
        }
    }

    function getReview(uint256 id) external view returns (ReviewRecord memory) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, id)
            mstore(0x20, reviews.slot)
            let slot := keccak256(0x00, 0x40)
            let s0 := sload(slot)
            let actor := and(s0, 0xffffffffffffffffffffffffffffffffffffffff)
            if iszero(actor) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            let s1 := sload(add(slot, 1))
            let s2 := sload(add(slot, 2))
            let caseId := and(s1, 0xffffffffffffffff)
            let outcome := and(shr(224, s0), 0xff)
            let sameAuth := and(shr(232, s0), 0xff)
            let authorityId
            let claimHash
            let useScopeHash
            let burdenHash
            // Outcome.EvidenceUnavailable = 5, Outcome.TargetChanged = 6
            switch or(eq(outcome, 5), eq(outcome, 6))
            case 0 {
                mstore(0x00, caseId)
                mstore(0x20, findingIdByCase.slot)
                let fId := sload(keccak256(0x00, 0x40))
                mstore(0x00, fId)
                mstore(0x20, findings.slot)
                let fSlot := keccak256(0x00, 0x40)
                claimHash := sload(add(fSlot, 1))
                useScopeHash := sload(add(fSlot, 2))
                burdenHash := sload(add(fSlot, 3))
                switch sameAuth
                case 0 { authorityId := sload(add(slot, 6)) }
                default { authorityId := sload(add(fSlot, 4)) }
            }
            default { authorityId := sload(add(slot, 6)) }
            let out := mload(0x40)
            mstore(out, id)
            mstore(add(out, 0x20), caseId)
            mstore(add(out, 0x40), and(shr(64, s1), 0xffffffffffffffff))
            mstore(add(out, 0x60), outcome)
            mstore(add(out, 0x80), and(shr(128, s1), 0xffffffffffffffff))
            mstore(add(out, 0xa0), sload(add(slot, 5)))
            mstore(add(out, 0xc0), authorityId)
            mstore(add(out, 0xe0), sload(add(slot, 7)))
            mstore(add(out, 0x100), and(s2, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x120), and(sload(add(slot, 3)), 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x140), sload(add(slot, 4)))
            mstore(add(out, 0x160), shr(192, s1))
            mstore(add(out, 0x180), and(shr(160, s2), 0xffffffffffffffff))
            mstore(add(out, 0x1a0), claimHash)
            mstore(add(out, 0x1c0), useScopeHash)
            mstore(add(out, 0x1e0), burdenHash)
            mstore(add(out, 0x200), actor)
            mstore(add(out, 0x220), and(shr(160, s0), 0xffffffffffffffff))
            mstore(add(out, 0x240), sload(add(slot, 8)))
            return(out, 0x260)
        }
    }

    function _reviewAuthorityId(StoredReviewRecord storage record) private view returns (bytes32) {
        return record.sameAuthorityAsFinding
            ? findings[findingIdByCase[record.caseId]].verifierAuthorityId
            : record.authorityId;
    }

    function _returnFinding(uint256 id) private view {
        bytes32 reviewAction = AVACoreTypes.ACTION_REVIEW_CORRECTION;
        bytes32 sourceAction = AVACoreTypes.ACTION_RESOLVE_CHALLENGE;
        bytes32 procAction = AVACoreTypes.ACTION_RESOLVE_PROCEDURE_CHALLENGE;
        bytes32 reqAction = AVACoreTypes.ACTION_RESOLVE_REQUEST_CHALLENGE;
        assembly ("memory-safe") {
            mstore(0x00, id)
            mstore(0x20, findings.slot)
            let slot := keccak256(0x00, 0x40)
            let s0 := sload(slot)
            let s5 := sload(add(slot, 5))
            let caseId := and(s0, 0xffffffffffffffff)
            let independent := and(shr(224, s5), 0xff)
            let action := reviewAction
            if iszero(independent) {
                mstore(0x00, caseId)
                mstore(0x20, cases.slot)
                let kind := and(shr(224, sload(keccak256(0x00, 0x40))), 0xff)
                switch kind
                case 0 { action := sourceAction }
                case 3 { action := procAction }
                default { action := reqAction }
            }
            let out := mload(0x40)
            mstore(out, id)
            mstore(add(out, 0x20), caseId)
            mstore(add(out, 0x40), and(shr(64, s0), 0xffffffffffffffff))
            mstore(add(out, 0x60), sload(add(slot, 1)))
            mstore(add(out, 0x80), sload(add(slot, 2)))
            mstore(add(out, 0xa0), sload(add(slot, 3)))
            mstore(add(out, 0xc0), and(shr(128, s0), 0xffffffffffffffff))
            mstore(add(out, 0xe0), sload(add(slot, 4)))
            mstore(add(out, 0x100), and(s5, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x120), action)
            mstore(add(out, 0x140), shr(192, s0))
            mstore(add(out, 0x160), independent)
            mstore(add(out, 0x180), and(shr(160, s5), 0xffffffffffffffff))
            return(out, 0x1a0)
        }
    }

    function _case(uint256 id) private view returns (StoredCaseRecord storage item) {
        item = cases[id];
        if (item.origin == address(0)) revert AVACoreTypes.UnknownReference(id);
    }

    function _requirePending(uint256 caseId, StoredCaseRecord storage item) private view returns (uint256) {
        if (item.reviewId != 0) revert AVACoreTypes.InvalidState(caseId);
        // The originating record checks that ordinary adjudication has not already won the race.
        return IAVACorrectionReviewOrigin(item.origin).correctionTargetVersion(item.originCaseId);
    }

    function _requireReviewer(
        AVAAuthorityMatrix authority,
        StoredCaseRecord storage item,
        address actor,
        bytes32 roleKey,
        bytes32 authorityId
    ) private view {
        authority.requireAuthorisedSubject(
            actor, packageScopes[item.packageId].appId, roleKey, AVACoreTypes.ACTION_REVIEW_CORRECTION, authorityId
        );
        if (actor == item.originalActor || actor == item.challenger || actor == item.affectedActor) {
            revert AVACoreTypes.NotAuthorised(actor, AVACoreTypes.ACTION_REVIEW_CORRECTION);
        }
    }

    function _isSubjectActive(bytes32 subjectId) private view returns (bool) {
        return AVACoreCallHelpers.isSubjectActive(GOVERNANCE_KERNEL.IDENTITY_REGISTRY(), subjectId);
    }

    function _fetchEvidenceContext(AVAEvidenceRegistry registry, uint256 id)
        private
        view
        returns (
            bytes32 evAppId,
            bytes32 evWorkflowKey,
            uint256 evPackageId,
            bytes32 evSubjectId,
            AVACoreTypes.EvidenceStatus evStatus,
            bool isReview
        )
    {
        (evAppId, evWorkflowKey, evPackageId,, evSubjectId,, evStatus,, isReview) =
            AVACoreCallHelpers.getEvidenceValidationContext(registry, id, false);
    }

    function _isEvidenceActive(AVAEvidenceRegistry evidenceRegistry, uint256 id) private view returns (bool) {
        (,,,, AVACoreTypes.EvidenceStatus status,) = _fetchEvidenceContext(evidenceRegistry, id);
        return status == AVACoreTypes.EvidenceStatus.Active;
    }

    function _requireEvidence(
        AVAEvidenceRegistry registry,
        uint256 caseId,
        StoredCaseRecord storage item,
        uint256 id,
        bytes32 authorityId
    ) private view {
        (
            bytes32 evAppId,
            bytes32 evWorkflowKey,
            uint256 evPackageId,
            bytes32 evSubjectId,
            AVACoreTypes.EvidenceStatus evStatus,
            bool isReview
        ) = _fetchEvidenceContext(registry, id);
        uint256 packageId = item.packageId;
        PackageScope storage scope = packageScopes[packageId];
        if (
            evStatus != AVACoreTypes.EvidenceStatus.Active || !isReview || evSubjectId != authorityId
                || evAppId != scope.appId || evWorkflowKey != scope.workflowKey || evPackageId != packageId
                || registry.reviewEvidenceRegistryById(id) != address(this)
                || registry.reviewEvidenceCaseIdById(id) != caseId
        ) revert AVACoreTypes.InvalidState(id);
    }
}
