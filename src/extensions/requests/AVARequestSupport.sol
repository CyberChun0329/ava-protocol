// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAWorkflowPolicyRouter} from "../../core/AVAWorkflowPolicyRouter.sol";
import {IAVAApplicationModule} from "../../interfaces/IAVAApplicationModule.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVARecognitionDependencies} from "../../core/AVARecognitionDependencies.sol";
import {IAVAExtensionPolicyModule} from "../shared/IAVAExtensionPolicyModule.sol";
import {AVAEvidenceUseHelper} from "../shared/AVAEvidenceUseHelper.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";
import {IAVADecisionExecutionPolicy, IAVADecisionRegistry} from "../decisions/IAVADecisionRegistry.sol";
import {IAVAResolvedDecisionRegistry} from "../decisions/IAVAResolvedDecisionRegistry.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {AVAExecutionApproval, IAVAExecutionApprovalPolicy} from "./IAVAExecutionApprovalPolicy.sol";
import {IAVACorrectionReview} from "../../core/interfaces/IAVACorrectionReview.sol";
import {IAVAAllocationPolicyModule, IAVAAntiAbusePolicyModule} from "../../core/interfaces/IAVACoreRuleModules.sol";

interface IAVASupportResolvedDecisionRegistry {
    function validateSupportResolvedExecutionDecision(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.Witness[] calldata witness,
        IAVARequestPolicy.DecisionContext calldata decision
    ) external view;
}

interface IAVARequestCorrectionTarget {
    struct Target {
        uint256 requestId;
        uint256 packageId;
        uint256 head;
        uint256 withdrawalId;
        uint256 filingEvidenceId;
        bytes32 challengerSubjectId;
        address allocator;
        address filedBy;
        uint8 kind;
        uint8 outcome;
        bool consumed;
        bool completed;
        bytes32 effectHash;
    }
}

/// @notice Store the witnesses a request cites and check whether they remain eligible.
/// @dev The request policy decides whether those witnesses jointly support this use.
contract AVARequestSupport {
    address public immutable REQUEST_ALLOCATION;
    address private immutable EXECUTION_HELPER;
    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAAuthorityMatrix private immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry private immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry private immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry private immutable EVIDENCE_REGISTRY;
    AVAWorkflowPolicyRouter private immutable POLICY_ROUTER;
    AVARecognitionDependencies private immutable DEPENDENCIES;
    uint256 private constant WIT_USE_CTX = 1 << 128;
    uint256 private constant WIT_USE_W0 = 1 << 129;
    uint256 private constant WIT_BUR_CTX = 1 << 130;
    uint256 private constant WIT_BUR_W0 = 1 << 131;
    uint256 private constant WIT_CLAIM_W0 = 1 << 132;
    uint8 private constant OUTCOME_REJECTED = 1;
    uint8 private constant OUTCOME_WITHDRAWN = 2;
    uint8 private constant OUTCOME_RESIDUAL = 3;
    uint8 private constant OUTCOME_COMPENSATE = 4;
    uint8 private constant OUTCOME_EVIDENCE_UNAVAILABLE = 5;
    uint8 private constant OUTCOME_ALREADY_WITHDRAWN = 6;
    uint8 private constant OUTCOME_REVIEWED_RESIDUAL = 7;

    struct StoredWitnessInput {
        uint256 packedIds;
        IAVARequestPolicy.RecognitionScope scope;
    }

    mapping(uint256 => StoredWitnessInput[]) private witnesses;

    struct HostComponents {
        AVAAuthorityMatrix authority;
        AVAIdentityRegistry identity;
        AVACoreRulePackageRegistry packages;
        AVAEvidenceRegistry evidence;
        AVAWorkflowPolicyRouter router;
    }

    constructor(AVAGovernanceKernel kernel, address executionHelper, HostComponents memory host) {
        REQUEST_ALLOCATION = msg.sender;
        GOVERNANCE_KERNEL = kernel;
        EXECUTION_HELPER = executionHelper;
        AUTHORITY_MATRIX = host.authority;
        IDENTITY_REGISTRY = host.identity;
        RULE_PACKAGE_REGISTRY = host.packages;
        EVIDENCE_REGISTRY = host.evidence;
        POLICY_ROUTER = host.router;
        DEPENDENCIES = kernel.DEPENDENCIES();
    }

    struct ResolutionTerms {
        uint256 challengeId;
        uint256 expectedHead;
        uint256 evidenceId;
        uint8 outcome;
        bytes32 reasonHash;
        address asset;
        address recipient;
        uint256 amount;
        address actor;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 decisionHash;
        bytes32 contextHash;
        uint256 sourceObjectId;
        bytes32 sourceSubjectId;
        AVACoreTypes.RecognisedStateStatus sourceStatus;
    }

    function _verifiedModules(uint256 packageId, bytes32 appId, bytes32 workflowKey, bytes32[] memory keys)
        private
        view
        returns (address[] memory modules)
    {
        AVACoreRulePackageRegistry.VerifiedPackageContext memory pkgCtx;
        (pkgCtx, modules) = RULE_PACKAGE_REGISTRY.getVerifiedModulesCompact(packageId, keys);
        if (pkgCtx.appId != appId || pkgCtx.workflowKey != workflowKey) {
            revert AVACoreTypes.InvalidState(packageId);
        }
    }

    function _fetchAndValidateEvidence(
        address evPolicy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        uint256 evidenceId
    ) private view returns (bytes32 evSubjectId, uint256 evDisclosureId) {
        bool allowCorrection = msg.sig == this.validateResolutionTerms.selector
            || msg.sig == this.validateFiling.selector
            || msg.sig == this.validateRecovery.selector;
        return AVAEvidenceUseHelper.fetchAndValidateActiveEvidence(
            EVIDENCE_REGISTRY, evPolicy, appId, workflowKey, packageId, evidenceId, allowCorrection
        );
    }

    /// @dev Callers must enforce `AUTHORITY_MATRIX.requireAuthorisedSubject` on `expectedAuthorityId`.
    function _activeCorrectionEvidence(
        IAVARequestPolicy.RequestContext memory context,
        address evPolicy,
        uint256 evidenceId,
        bytes32 expectedAuthorityId
    ) private view returns (uint256 evDisclosureId) {
        bytes32 evSubjectId;
        (evSubjectId, evDisclosureId) =
            _fetchAndValidateEvidence(evPolicy, context.appId, context.workflowKey, context.packageId, evidenceId);
        if (evSubjectId != expectedAuthorityId) {
            if (msg.sig != this.validateResolutionTerms.selector) {
                revert AVACoreTypes.SubjectMismatch(expectedAuthorityId, evSubjectId);
            }
            IDENTITY_REGISTRY.requireActiveSubjectReference(evSubjectId, context.appId);
        }
    }

    function validateResolutionTerms(ResolutionTerms calldata input, IAVARequestCorrectionTarget.Target calldata target)
        external
        view
    {
        _requireOwner(input.challengeId);
        if (
            target.outcome != 0 || input.reasonHash == bytes32(0) || input.expectedHead != target.head
                || input.actor == target.filedBy || input.actor == target.allocator
        ) {
            revert AVACoreTypes.InvalidState(input.challengeId);
        }
        uint256 disclosureId;
        if (input.outcome == OUTCOME_EVIDENCE_UNAVAILABLE) {
            if (
                input.evidenceId != 0
                    || EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(target.filingEvidenceId, target.packageId)
            ) {
                revert AVACoreTypes.InvalidState(input.challengeId);
            }
        }
        (IAVARequestPolicy.RequestContext memory context, uint256 exactTransitionId) =
            _contextWithTransition(target.requestId);
        if (input.actor == context.executor) revert AVACoreTypes.InvalidState(input.challengeId);
        address[] memory mods = _loadCorrectionModules(context);
        if (
            input.outcome != OUTCOME_EVIDENCE_UNAVAILABLE
                && (input.outcome != OUTCOME_ALREADY_WITHDRAWN || input.evidenceId != 0)
        ) {
            disclosureId = _activeCorrectionEvidence(context, mods[3], input.evidenceId, input.authorityId);
        }
        _validateRemedy(target, input.outcome, input.asset, input.recipient, input.amount, input.challengeId);
        if (input.outcome == OUTCOME_REJECTED) {
            if (target.withdrawalId != 0) revert AVACoreTypes.InvalidState(input.challengeId);
        } else if (input.outcome == OUTCOME_WITHDRAWN) {
            if (target.kind != 0 || target.consumed || target.withdrawalId != 0) {
                revert AVACoreTypes.InvalidState(input.challengeId);
            }
        } else if (input.outcome == OUTCOME_RESIDUAL) {
            if (!target.consumed) revert AVACoreTypes.InvalidState(input.challengeId);
        } else if (input.outcome == OUTCOME_ALREADY_WITHDRAWN) {
            if (target.withdrawalId == 0) revert AVACoreTypes.InvalidState(input.challengeId);
        } else if (input.outcome != OUTCOME_EVIDENCE_UNAVAILABLE && input.outcome != OUTCOME_COMPENSATE) {
            revert AVACoreTypes.InvalidState(input.challengeId);
        }
        CorrectionScope memory scope = _buildCorrectionScope(
            context, mods, input.sourceObjectId, input.sourceSubjectId, input.sourceStatus, disclosureId
        );
        scope.extScopeKey = bytes32(uint256(target.kind));
        scope.extRemedyAmount = input.amount;
        scope.extContextHash = input.contextHash;
        scope.primaryTransition = _primaryTransition(context, exactTransitionId);
        uint256 passes = input.outcome == OUTCOME_COMPENSATE ? 2 : 1;
        for (uint256 pass; pass < passes;) {
            bytes32 actionKey = pass == 0
                ? AVACoreTypes.ACTION_RESOLVE_REQUEST_CHALLENGE
                : AVACoreTypes.ACTION_AUTHORISE_REQUEST_REMEDY;
            bytes32 payloadHash = input.decisionHash;
            if (pass == 1) {
                address asset = input.asset;
                address recipient = input.recipient;
                uint256 amount = input.amount;
                assembly ("memory-safe") {
                    let ptr := mload(0x40)
                    mstore(ptr, actionKey)
                    mstore(add(ptr, 0x20), payloadHash)
                    mstore(add(ptr, 0x40), asset)
                    mstore(add(ptr, 0x60), recipient)
                    mstore(add(ptr, 0x80), amount)
                    payloadHash := keccak256(ptr, 0xa0)
                }
            }
            scope.extCapability = pass == 0 ? AVACapabilityKeys.RESTORATION : AVACapabilityKeys.VALUE_EXECUTION;
            _validateCorrection(
                scope,
                CorrectionInput({
                    actionKey: actionKey,
                    roleKey: input.roleKey,
                    authorityId: input.authorityId,
                    evidenceId: input.evidenceId,
                    decisionHash: payloadHash,
                    challengeId: input.challengeId,
                    outcomeKey: bytes32(uint256(input.outcome)),
                    validateDisclosure: false,
                    actor: input.actor
                })
            );
            unchecked {
                ++pass;
            }
        }
    }

    function validateCoreReviewTerms(
        IAVACorrectionReview.ReviewTerms calldata review,
        IAVARequestCorrectionTarget.Target calldata target
    ) external view returns (uint8 outcome) {
        _requireOwner(review.originCaseId);
        if (target.outcome != 0 || review.expectedTargetVersion != target.head) {
            revert AVACoreTypes.InvalidState(review.originCaseId);
        }
        if (review.outcome == IAVACorrectionReview.Outcome.Affirmed) {
            if (target.withdrawalId != 0) revert AVACoreTypes.InvalidState(review.originCaseId);
            outcome = OUTCOME_REJECTED;
        } else if (review.outcome == IAVACorrectionReview.Outcome.Withdrawn) {
            if (target.kind != 0 || target.consumed || target.withdrawalId != 0) {
                revert AVACoreTypes.InvalidState(review.originCaseId);
            }
            outcome = OUTCOME_WITHDRAWN;
        } else if (review.outcome == IAVACorrectionReview.Outcome.Residual) {
            outcome = OUTCOME_REVIEWED_RESIDUAL;
        } else if (review.outcome == IAVACorrectionReview.Outcome.Compensate) {
            outcome = OUTCOME_COMPENSATE;
        } else if (review.outcome == IAVACorrectionReview.Outcome.EvidenceUnavailable) {
            outcome = OUTCOME_EVIDENCE_UNAVAILABLE;
        } else if (review.outcome == IAVACorrectionReview.Outcome.TargetChanged) {
            if (target.withdrawalId == 0) revert AVACoreTypes.InvalidState(review.originCaseId);
            outcome = OUTCOME_ALREADY_WITHDRAWN;
        } else {
            revert AVACoreTypes.InvalidState(review.originCaseId);
        }
        _validateRemedy(target, outcome, review.asset, review.recipient, review.amount, review.originCaseId);
    }

    function _validateRemedy(
        IAVARequestCorrectionTarget.Target calldata target,
        uint8 outcome,
        address asset,
        address recipient,
        uint256 amount,
        uint256 id
    ) private view {
        if (outcome == OUTCOME_COMPENSATE) {
            if (
                !target.completed || !target.consumed || target.effectHash == bytes32(0)
                    || !AVACoreTypes.hasContractCode(asset) || recipient == address(0)
                    || recipient == REQUEST_ALLOCATION || amount == 0
            ) revert AVACoreTypes.InvalidState(id);
        } else if (asset != address(0) || recipient != address(0) || amount != 0) {
            revert AVACoreTypes.InvalidState(id);
        }
    }

    function bind(
        IAVARequestPolicy.RequestContext calldata context,
        uint256 primaryTransitionId,
        IAVARequestPolicy.WitnessInput[] calldata input
    ) external returns (bytes32) {
        primaryTransitionId;
        return _bindEntry(context, input);
    }

    function bindAndValidate(
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.WitnessInput[] calldata input
    ) external returns (bytes32 witnessHash) {
        return _bindEntry(context, input);
    }

    function _bindEntry(
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.WitnessInput[] calldata input
    ) private returns (bytes32 witnessHash) {
        witnessHash = _storeScopedWitnesses(context, input);
        if (msg.sig == this.bindAndValidate.selector) {
            _validateSupportContext(context.requestId, context, 0);
        }
    }

    function _requireBindGuards(IAVARequestPolicy.RequestContext calldata context) private view {
        _requireOwner(context.requestId);
        if (
            context.exactCommitment || context.requestAllocation != REQUEST_ALLOCATION || context.requestId == 0
                || context.executor == address(0) || witnesses[context.requestId].length != 0
                || (context.packageId | context.primaryRecognisedStateId) > type(uint64).max
        ) revert AVACoreTypes.InvalidState(context.requestId);
    }

    function _storeScopedWitnesses(
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.WitnessInput[] calldata input
    ) private returns (bytes32 witnessHash) {
        _requireBindGuards(context);
        uint256 len = input.length;
        if (len == 0 || len > 16) revert AVACoreTypes.EmptyValue();
        StoredWitnessInput[] storage storedWitnesses = witnesses[context.requestId];
        uint256 baseSlot;
        assembly ("memory-safe") {
            mstore(0x00, storedWitnesses.slot)
            baseSlot := keccak256(0x00, 0x20)
        }
        bytes32 ctxResp = context.responseClass;
        bytes32 ctxBurd = context.burdenHash;
        bytes32 w0Claim;
        bytes32 w0Use;
        bytes32 w0Burd;
        for (uint256 i; i < len;) {
            IAVARequestPolicy.WitnessInput calldata w = input[i];
            if ((w.recognisedStateId | w.transitionId) > type(uint64).max) {
                revert AVACoreTypes.InvalidState(context.requestId);
            }
            uint256 slot;
            unchecked {
                slot = baseSlot + (i << 2);
            }
            uint256 packed = w.recognisedStateId | (w.transitionId << 64);
            bytes32 claim = w.scope.claimHash;
            bytes32 useH = w.scope.useHash;
            bytes32 burd = w.scope.burdenHash;
            if (i == 0) {
                w0Claim = claim;
                w0Use = useH;
                w0Burd = burd;
                assembly ("memory-safe") {
                    sstore(add(slot, 1), claim)
                }
            } else if (claim == w0Claim) {
                packed |= WIT_CLAIM_W0;
            } else {
                assembly ("memory-safe") {
                    sstore(add(slot, 1), claim)
                }
            }
            if (useH == ctxResp) {
                packed |= WIT_USE_CTX;
            } else if (i != 0 && useH == w0Use) {
                packed |= WIT_USE_W0;
            } else {
                assembly ("memory-safe") {
                    sstore(add(slot, 2), useH)
                }
            }
            if (burd == ctxBurd) {
                packed |= WIT_BUR_CTX;
            } else if (i != 0 && burd == w0Burd) {
                packed |= WIT_BUR_W0;
            } else {
                assembly ("memory-safe") {
                    sstore(add(slot, 3), burd)
                }
            }
            assembly ("memory-safe") {
                sstore(slot, packed)
            }
            unchecked {
                ++i;
            }
        }
        assembly ("memory-safe") {
            sstore(storedWitnesses.slot, len)
        }
        address alloc = REQUEST_ALLOCATION;
        uint256 requestId = context.requestId;
        bytes32 commitment = context.commitment;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let dataBytes := mul(len, 0xa0)
            mstore(ptr, chainid())
            mstore(add(ptr, 0x20), alloc)
            mstore(add(ptr, 0x40), requestId)
            mstore(add(ptr, 0x60), commitment)
            mstore(add(ptr, 0x80), 0xa0)
            mstore(add(ptr, 0xa0), len)
            calldatacopy(add(ptr, 0xc0), input.offset, dataBytes)
            witnessHash := keccak256(ptr, add(0xc0, dataBytes))
        }
    }

    function getWitness(uint256 id) external view returns (IAVARequestPolicy.WitnessInput[] memory out) {
        (IAVARequestPolicy.RequestContext memory context, uint256 exactTransitionId) = _contextWithTransition(id);
        if (context.exactCommitment) {
            out = new IAVARequestPolicy.WitnessInput[](1);
            out[0] = _exactWitness(context, exactTransitionId);
            return out;
        }
        StoredWitnessInput[] storage stored = witnesses[id];
        uint256 len = stored.length;
        out = new IAVARequestPolicy.WitnessInput[](len);
        bytes32 w0Claim;
        bytes32 w0Use;
        bytes32 w0Burd;
        for (uint256 i; i < len;) {
            IAVARequestPolicy.WitnessInput memory item =
                _unpackStoredWitness(stored[i], context, w0Claim, w0Use, w0Burd);
            if (i == 0) {
                w0Claim = item.scope.claimHash;
                w0Use = item.scope.useHash;
                w0Burd = item.scope.burdenHash;
            }
            out[i] = item;
            unchecked {
                ++i;
            }
        }
    }

    function _unpackStoredWitness(
        StoredWitnessInput storage sw,
        IAVARequestPolicy.RequestContext memory context,
        bytes32 w0Claim,
        bytes32 w0Use,
        bytes32 w0Burd
    ) private view returns (IAVARequestPolicy.WitnessInput memory) {
        uint256 packed = sw.packedIds;
        bytes32 claim = (packed & WIT_CLAIM_W0) != 0 ? w0Claim : sw.scope.claimHash;
        bytes32 useH = (packed & WIT_USE_CTX) != 0
            ? context.responseClass
            : ((packed & WIT_USE_W0) != 0 ? w0Use : sw.scope.useHash);
        bytes32 burd = (packed & WIT_BUR_CTX) != 0
            ? context.burdenHash
            : ((packed & WIT_BUR_W0) != 0 ? w0Burd : sw.scope.burdenHash);
        return IAVARequestPolicy.WitnessInput(
            uint64(packed), uint64(packed >> 64), IAVARequestPolicy.RecognitionScope(claim, useH, burd)
        );
    }

    function _exactWitness(IAVARequestPolicy.RequestContext memory context, uint256 transitionId)
        private
        pure
        returns (IAVARequestPolicy.WitnessInput memory)
    {
        return IAVARequestPolicy.WitnessInput(
            context.primaryRecognisedStateId,
            transitionId,
            IAVARequestPolicy.RecognitionScope(context.commitment, context.responseClass, context.burdenHash)
        );
    }

    function requestContext(uint256 id) external view returns (IAVARequestPolicy.RequestContext memory) {
        (IAVARequestPolicy.RequestContext memory context,) = _contextWithTransition(id);
        return context;
    }

    function occurrenceChanged(uint256 id) external view returns (bool) {
        StoredWitnessInput[] storage input = witnesses[id];
        uint256 len = input.length;
        if (len <= 1) {
            uint256 stateId;
            uint256 expectedTransitionId;
            if (len == 0) {
                IAVARequestPolicy.RequestContext memory context;
                (context, expectedTransitionId) = _contextWithTransition(id);
                stateId = context.primaryRecognisedStateId;
            } else {
                uint256 packed = input[0].packedIds;
                stateId = uint64(packed);
                expectedTransitionId = uint64(packed >> 64);
            }
            (uint256 stateWord, bytes32 singleAppId,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(stateId);
            return ((stateWord >> 80) & 0xffffffffff) != expectedTransitionId
                || !DEPENDENCIES.dependenciesCurrentForVerifiedObject(stateWord & 0xffffffffff, singleAppId);
        }
        uint256[] memory stateIds = new uint256[](len);
        uint256[] memory expectedTransitions = new uint256[](len);
        for (uint256 i; i < len;) {
            uint256 packed = input[i].packedIds;
            stateIds[i] = uint64(packed);
            expectedTransitions[i] = uint64(packed >> 64);
            unchecked {
                ++i;
            }
        }
        uint256[] memory tuples = GOVERNANCE_KERNEL.stateDependencyTupleBatch(stateIds);
        bytes32 appId = bytes32(tuples[1]);
        for (uint256 i; i < len;) {
            uint256 base;
            unchecked {
                base = i * 3;
            }
            uint256 stateWord = tuples[base];
            if (((stateWord >> 80) & 0xffffffffff) != expectedTransitions[i]) return true;
            stateIds[i] = stateWord & 0xffffffffff;
            unchecked {
                ++i;
            }
        }
        bool[] memory current = DEPENDENCIES.dependenciesCurrentBatchForVerifiedApp(stateIds, appId);
        for (uint256 i; i < len;) {
            if (!current[i]) return true;
            unchecked {
                ++i;
            }
        }
        return false;
    }

    function resolve(uint256 id)
        public
        view
        returns (IAVARequestPolicy.RequestContext memory context, IAVARequestPolicy.Witness[] memory resolved)
    {
        uint256 exactTransitionId;
        (context, exactTransitionId) = _contextWithTransition(id);
        address receivingEvPolicy =
            RULE_PACKAGE_REGISTRY.getModule(context.packageId, AVACapabilityKeys.EVIDENCE_POLICY);
        (resolved,) = _resolveWitnesses(id, context, exactTransitionId, receivingEvPolicy);
    }

    function _resolveWitnesses(
        uint256 id,
        IAVARequestPolicy.RequestContext memory context,
        uint256 exactTransitionId,
        address receivingEvPolicy
    ) private view returns (IAVARequestPolicy.Witness[] memory resolved, uint256 primaryIndex) {
        StoredWitnessInput[] storage input = witnesses[id];
        uint256 length = context.exactCommitment ? 1 : input.length;
        resolved = new IAVARequestPolicy.Witness[](length);
        uint256[] memory dependencyObjects;
        if (length > 1) {
            dependencyObjects = new uint256[](length);
        }
        uint256 previousId;
        bool primaryFound;
        bool allSamePackage = true;
        bytes32 verifiedSubjectId;
        bytes32 w0Claim;
        bytes32 w0Use;
        bytes32 w0Burd;
        for (uint256 i; i < length;) {
            IAVARequestPolicy.WitnessInput memory item;
            if (context.exactCommitment) {
                item = _exactWitness(context, exactTransitionId);
            } else {
                item = _unpackStoredWitness(input[i], context, w0Claim, w0Use, w0Burd);
                if (i == 0) {
                    w0Claim = item.scope.claimHash;
                    w0Use = item.scope.useHash;
                    w0Burd = item.scope.burdenHash;
                }
            }
            if (item.recognisedStateId <= previousId) revert AVACoreTypes.InvalidState(item.recognisedStateId);
            previousId = item.recognisedStateId;
            AVAGovernanceKernel.RecognisedStateReference memory state =
                GOVERNANCE_KERNEL.getRecognisedStateReference(item.recognisedStateId);
            if (
                state.appId != context.appId || state.workflowKey != context.workflowKey
                    || state.stage != AVACoreTypes.Stage.Verification
                    || (state.status != AVACoreTypes.RecognisedStateStatus.Vested
                        && state.status != AVACoreTypes.RecognisedStateStatus.Restored)
                    || state.lastTransitionId != item.transitionId
            ) revert AVACoreTypes.InvalidState(state.id);
            if (i == 0 || state.subjectId != verifiedSubjectId) {
                IDENTITY_REGISTRY.requireActiveSubjectReference(state.subjectId, context.appId);
                verifiedSubjectId = state.subjectId;
            }
            if (state.packageId != context.packageId) {
                allSamePackage = false;
            }
            (
                AVAGovernanceKernel.GovernedObjectReference memory objectRecord,
                bytes32 objectCommitment,
                bytes32 metadataHash
            ) = GOVERNANCE_KERNEL.getGovernedObjectCommitmentReference(state.governedObjectId);
            if (length > 1) {
                dependencyObjects[i] = state.governedObjectId;
            }
            if (context.exactCommitment) {
                if (objectCommitment != context.commitment) {
                    revert AVACoreTypes.InvalidState(state.id);
                }
            } else if (
                item.scope.claimHash == bytes32(0) || item.scope.useHash == bytes32(0)
                    || item.scope.burdenHash == bytes32(0)
                    || metadataHash != AVAExtensionHelpers.recognitionScopeHash(item.scope)
            ) {
                revert AVACoreTypes.InvalidState(state.id);
            }
            if (state.id == context.primaryRecognisedStateId) {
                if (context.exactCommitment && state.packageId != context.packageId) {
                    revert AVACoreTypes.InvalidState(state.id);
                }
                primaryFound = true;
                primaryIndex = i;
            }
            resolved[i] = IAVARequestPolicy.Witness(
                state.id,
                item.transitionId,
                state.governedObjectId,
                state.packageId,
                objectRecord.objectTypeKey,
                state.subjectId,
                state.evidenceReceiptId,
                item.scope
            );
            unchecked {
                ++i;
            }
        }
        if (!primaryFound) {
            bytes4 invalidSel = AVACoreTypes.InvalidState.selector;
            assembly ("memory-safe") {
                mstore(0x00, invalidSel)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
        }
        if (length == 1) {
            DEPENDENCIES.requireCurrentForVerifiedObject(resolved[0].governedObjectId, context.appId);
        } else {
            DEPENDENCIES.requireAllCurrentForVerifiedApp(dependencyObjects, context.appId);
        }
        if (allSamePackage && receivingEvPolicy != address(0) && length <= 6) {
            for (uint256 i; i < length;) {
                _fetchAndValidateEvidence(
                    receivingEvPolicy,
                    context.appId,
                    context.workflowKey,
                    context.packageId,
                    resolved[i].evidenceReceiptId
                );
                unchecked {
                    ++i;
                }
            }
        } else if (length == 1) {
            (bytes32 evAppId, bytes32 evWorkflowKey,,,) = EVIDENCE_REGISTRY.requireUsableEvidenceReferenceForPackage(
                resolved[0].evidenceReceiptId, resolved[0].packageId
            );
            _requireEvidenceScope(
                evAppId, evWorkflowKey, context.appId, context.workflowKey, resolved[0].evidenceReceiptId
            );
        } else {
            uint256[] memory evidenceIds = new uint256[](length);
            uint256[] memory evidencePackageIds = new uint256[](length);
            for (uint256 i; i < length;) {
                evidenceIds[i] = resolved[i].evidenceReceiptId;
                evidencePackageIds[i] = resolved[i].packageId;
                unchecked {
                    ++i;
                }
            }
            (bytes32[] memory evAppIds, bytes32[] memory evWorkflowKeys,,,) =
                EVIDENCE_REGISTRY.requireUsableEvidenceReferencesForPackages(evidenceIds, evidencePackageIds);
            for (uint256 i; i < length;) {
                _requireEvidenceScope(
                    evAppIds[i], evWorkflowKeys[i], context.appId, context.workflowKey, evidenceIds[i]
                );
                unchecked {
                    ++i;
                }
            }
        }
    }

    function _requireEvidenceScope(
        bytes32 evAppId,
        bytes32 evWorkflowKey,
        bytes32 expectedAppId,
        bytes32 expectedWorkflowKey,
        uint256 evidenceId
    ) private pure {
        if (evAppId != expectedAppId || evWorkflowKey != expectedWorkflowKey) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
    }

    // Memory field order coupled to assembly calldata encoding in _validateCorrection.
    struct CorrectionInput {
        bytes32 actionKey;
        bytes32 roleKey;
        bytes32 authorityId;
        uint256 evidenceId;
        bytes32 decisionHash;
        uint256 challengeId;
        bytes32 outcomeKey;
        bool validateDisclosure;
        address actor;
    }

    function validateSupport(uint256 id) external view {
        (IAVARequestPolicy.RequestContext memory context, uint256 exactTransitionId) = _contextWithTransition(id);
        _validateSupportContext(id, context, exactTransitionId);
    }

    function _validateSupportContext(
        uint256 id,
        IAVARequestPolicy.RequestContext memory context,
        uint256 exactTransitionId
    ) private view {
        bytes32[] memory keys = new bytes32[](2);
        keys[0] = AVACapabilityKeys.ALLOCATION;
        keys[1] = AVACapabilityKeys.EVIDENCE_POLICY;
        address[] memory modules = _verifiedModules(context.packageId, context.appId, context.workflowKey, keys);
        (IAVARequestPolicy.Witness[] memory resolved,) = _resolveWitnesses(id, context, exactTransitionId, modules[1]);
        IAVARequestPolicy(modules[0]).validateResponseSupport(context, resolved);
    }

    function validateDecision(uint256 id, IAVARequestPolicy.DecisionContext calldata decision) external view {
        _validateDecisionEntry(id, decision);
    }

    function validateDecisionFromBridge(
        uint256 id,
        IAVARequestPolicy.DecisionContext calldata decision,
        address
    ) external view {
        _validateDecisionEntry(id, decision);
    }

    /// @notice Only execution can use the approval policy bound to the request's package.
    function validateExecution(uint256 id, IAVARequestPolicy.DecisionContext calldata decision) external view {
        _validateDecisionEntry(id, decision);
    }

    function _validateDecisionEntry(uint256 id, IAVARequestPolicy.DecisionContext memory decision) private view {
        _requireOwner(id);
        bool execution = msg.sig == this.validateExecution.selector;
        (IAVARequestPolicy.RequestContext memory context, uint256 exactTransitionId) = _contextWithTransition(id);
        bytes32[] memory keys = new bytes32[](execution ? 5 : 4);
        keys[0] = AVACapabilityKeys.APPLICATION;
        keys[1] = AVACapabilityKeys.ANTI_ABUSE;
        keys[2] = AVACapabilityKeys.ALLOCATION;
        keys[3] = AVACapabilityKeys.EVIDENCE_POLICY;
        if (execution) keys[4] = AVAExecutionApproval.CAPABILITY;
        address[] memory modules = _verifiedModules(context.packageId, context.appId, context.workflowKey, keys);
        address knownRegistry;
        if (msg.sig == this.validateDecisionFromBridge.selector) {
            address bridgeCaller;
            // ABI head-offset coupling: validateDecisionFromBridge(uint256 id,
            // DecisionContext decision, address bridgeCaller) has id at 0x04, static
            // 4-word (0x80 B) decision at 0x24..0xa3, and bridgeCaller at 0xa4.
            assembly ("memory-safe") {
                bridgeCaller := and(calldataload(0xa4), 0xffffffffffffffffffffffffffffffffffffffff)
            }
            if (bridgeCaller != address(0)) {
                knownRegistry = IAVADecisionExecutionPolicy(modules[2]).DECISION_REGISTRY();
                if (knownRegistry != bridgeCaller) {
                    revert AVACoreTypes.NotAuthorised(bridgeCaller, AVACoreTypes.ACTION_RECORD_ALLOCATION);
                }
            }
        }
        (IAVARequestPolicy.Witness[] memory resolved, uint256 primaryIndex) =
            _resolveWitnesses(id, context, exactTransitionId, modules[3]);
        IAVARequestPolicy policy = IAVARequestPolicy(modules[2]);
        (address directRegistry, bool combined) =
            _decisionValidationMode(modules[2], knownRegistry, context.exactCommitment);
        if (directRegistry == address(0) && !combined) {
            policy.validateResponseSupport(context, resolved);
        }
        bool requireCurrentAllocator = true;
        if (execution && modules[4] != address(0)) {
            IAVAExecutionApprovalPolicy(modules[4]).validateExecutionApproval(context, decision);
            requireCurrentAllocator = false;
        }
        _validateAllocation(context, resolved[primaryIndex], decision, modules, requireCurrentAllocator);
        if (directRegistry != address(0)) {
            IAVASupportResolvedDecisionRegistry(directRegistry)
                .validateSupportResolvedExecutionDecision(context, resolved, decision);
        } else {
            policy.validateRequestAllocation(context, resolved, decision);
        }
    }

    function _decisionValidationMode(address policy, address knownRegistry, bool exactCommitment)
        private
        view
        returns (address directRegistry, bool combined)
    {
        bytes4 directSel = bytes4(keccak256("SUPPORT_DIRECT_VALIDATION()"));
        bytes32 directExp = bytes32(IAVASupportResolvedDecisionRegistry.validateSupportResolvedExecutionDecision.selector);
        bytes4 regSel = IAVADecisionExecutionPolicy.DECISION_REGISTRY.selector;
        bytes4 allocSel = IAVADecisionRegistry.REQUEST_ALLOCATION.selector;
        bytes4 regCbSel = bytes4(keccak256("SUPPORT_RESOLVED_DECISION_CALLBACK()"));
        bytes4 combSel = bytes4(keccak256("COMBINED_DECISION_VALIDATION()"));
        bytes32 combExp = exactCommitment
            ? bytes32(IAVARequestPolicy.validateRequestAllocation.selector)
            : bytes32(IAVAResolvedDecisionRegistry.validateResolvedExecutionDecision.selector);
        address expectedAlloc = REQUEST_ALLOCATION;
        assembly ("memory-safe") {
            if iszero(exactCommitment) {
                mstore(0x00, directSel)
                let ok := staticcall(gas(), policy, 0x00, 0x04, 0x00, 0x20)
                if and(and(ok, eq(returndatasize(), 0x20)), eq(mload(0x00), directExp)) {
                    let reg := knownRegistry
                    if iszero(reg) {
                        mstore(0x00, regSel)
                        let ok2 := staticcall(gas(), policy, 0x00, 0x04, 0x00, 0x20)
                        if and(ok2, eq(returndatasize(), 0x20)) {
                            reg := and(mload(0x00), 0xffffffffffffffffffffffffffffffffffffffff)
                        }
                    }
                    if reg {
                        mstore(0x00, allocSel)
                        let ok3 := staticcall(gas(), reg, 0x00, 0x04, 0x00, 0x20)
                        if and(
                            and(ok3, eq(returndatasize(), 0x20)),
                            eq(and(mload(0x00), 0xffffffffffffffffffffffffffffffffffffffff), expectedAlloc)
                        ) {
                            mstore(0x00, regCbSel)
                            let ok3b := staticcall(gas(), reg, 0x00, 0x04, 0x00, 0x20)
                            if and(and(ok3b, eq(returndatasize(), 0x20)), eq(mload(0x00), directExp)) {
                                directRegistry := reg
                            }
                        }
                    }
                }
            }
            if iszero(directRegistry) {
                mstore(0x00, combSel)
                let ok4 := staticcall(gas(), policy, 0x00, 0x04, 0x00, 0x20)
                combined := and(and(ok4, eq(returndatasize(), 0x20)), eq(mload(0x00), combExp))
            }
        }
    }

    /// @dev Keep the source identities from the original records. Apply the receiving package's response policy.
    function _validateAllocation(
        IAVARequestPolicy.RequestContext memory context,
        IAVARequestPolicy.Witness memory source,
        IAVARequestPolicy.DecisionContext memory decision,
        address[] memory modules,
        bool requireCurrentAllocator
    ) private view {
        if (
            decision.roleKey == bytes32(0) || decision.authorityId == bytes32(0) || decision.actor == address(0)
                || decision.evaluatedAt != block.timestamp || context.responseClass == bytes32(0)
        ) revert AVACoreTypes.EmptyValue();
        // Witness resolution already checked the primary subject, object and evidence in this call.
        if (requireCurrentAllocator) {
            AUTHORITY_MATRIX.requireAuthorisedSubject(
                decision.actor,
                context.appId,
                decision.roleKey,
                AVACoreTypes.ACTION_RECORD_ALLOCATION,
                decision.authorityId
            );
        }
        bytes4 dsSel = IAVAApplicationModule.validateDownstreamRecord.selector;
        bytes4 antiSel = IAVAAntiAbusePolicyModule.validateAntiAbuse.selector;
        bytes4 allocSel = IAVAAllocationPolicyModule.validateAllocation.selector;
        bytes32 actionKey = AVACoreTypes.ACTION_RECORD_ALLOCATION;
        assembly ("memory-safe") {
            function callOrRevert(target, p, len) {
                if iszero(staticcall(gas(), target, p, len, 0, 0)) {
                    let rsize := returndatasize()
                    returndatacopy(p, 0, rsize)
                    revert(p, rsize)
                }
            }
            let ptr := mload(0x40)
            let appId := mload(add(context, 0x40))
            let wf := mload(add(context, 0x60))
            let pkgId := mload(add(context, 0x80))
            let respClass := mload(add(context, 0xe0))
            let roleKey := mload(decision)
            let authId := mload(add(decision, 0x20))
            let actor := mload(add(decision, 0x40))
            let stateId := mload(source)
            let subjId := mload(add(source, 0xa0))

            // 1. application.validateDownstreamRecord (0x1a4)
            mstore(ptr, dsSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0x24), wf)
            mstore(add(ptr, 0x44), pkgId)
            mstore(add(ptr, 0x64), actionKey)
            mstore(add(ptr, 0x84), roleKey)
            mstore(add(ptr, 0xa4), stateId)
            mstore(add(ptr, 0xc4), mload(add(source, 0x40))) // governedObjectId
            mstore(add(ptr, 0xe4), mload(add(source, 0x80))) // objectTypeKey
            mstore(add(ptr, 0x104), subjId)
            mstore(add(ptr, 0x124), mload(add(source, 0xc0))) // evidenceReceiptId
            mstore(add(ptr, 0x144), respClass)
            mstore(add(ptr, 0x164), authId)
            mstore(add(ptr, 0x184), actor)
            callOrRevert(mload(add(modules, 0x20)), ptr, 0x1a4)

            // 2. Optional antiAbuse.validateAntiAbuse (0x164) in non-overlapping buffer
            let antiMod := mload(add(modules, 0x40))
            if antiMod {
                let anti := add(ptr, 0x1e0)
                mstore(anti, antiSel)
                mstore(add(anti, 0x04), appId)
                mstore(add(anti, 0x24), wf)
                mstore(add(anti, 0x44), pkgId)
                mstore(add(anti, 0x64), actionKey)
                mstore(add(anti, 0x84), roleKey)
                mstore(add(anti, 0xa4), stateId)
                mstore(add(anti, 0xc4), respClass)
                mstore(add(anti, 0xe4), authId)
                mstore(add(anti, 0x104), subjId)
                mstore(add(anti, 0x124), authId)
                mstore(add(anti, 0x144), actor)
                callOrRevert(antiMod, anti, 0x164)
            }

            // 3. allocation.validateAllocation (0x1c4): reuses DownstreamRecordContext + units=1
            mstore(ptr, allocSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0x1a4), 1)
            callOrRevert(mload(add(modules, 0x60)), ptr, 0x1c4)
        }
    }

    // Calldata field order coupled to assembly hashing in _filingDecisionHash.
    struct FilingValidationInput {
        uint256 requestId;
        uint256 challengeId;
        uint8 target;
        uint256 evidenceId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        bytes32 witnessHash;
        uint256 pinnedTransitionId;
        address actor;
    }

    /// @dev Review of a past decision can continue after expiry or loss of support.
    function validateFiling(FilingValidationInput calldata input)
        external
        view
        returns (uint256 sourceTransitionId, AVACoreTypes.RecognisedStateStatus sourceStatus)
    {
        _requireOwner(input.requestId);
        (CorrectionScope memory scope,, uint256 lastTransitionId) =
            _loadSubjectCorrectionScope(input.requestId, input.evidenceId, input.authorityId);
        bytes32 fileAction = AVACoreTypes.ACTION_FILE_REQUEST_CHALLENGE;
        bytes32 decisionHash = _filingDecisionHash(fileAction, input, lastTransitionId);
        _validateCorrection(
            scope,
            CorrectionInput({
                actionKey: fileAction,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                evidenceId: input.evidenceId,
                decisionHash: decisionHash,
                challengeId: input.challengeId,
                outcomeKey: bytes32(0),
                validateDisclosure: true,
                actor: input.actor
            })
        );
        return (lastTransitionId, scope.status);
    }

    function _filingDecisionHash(bytes32 fileAction, FilingValidationInput calldata input, uint256 lastTransitionId)
        private
        view
        returns (bytes32 h)
    {
        address alloc = REQUEST_ALLOCATION;
        uint256 challengeId = input.challengeId;
        uint256 requestId = input.requestId;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, fileAction)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), alloc)
            mstore(add(ptr, 0x60), challengeId)
            mstore(add(ptr, 0x80), requestId)
            calldatacopy(add(ptr, 0xa0), add(input, 0x40), 0xe0)
            mstore(add(ptr, 0x180), lastTransitionId)
            h := keccak256(ptr, 0x1a0)
        }
    }

    function validateRecovery(uint256 id, CorrectionInput calldata input) external view {
        if (
            msg.sender != EXECUTION_HELPER
                || input.actionKey != AVACoreTypes.ACTION_AUTHORISE_REQUEST_RECOVERY
        ) {
            revert AVACoreTypes.InvalidState(id);
        }
        (CorrectionScope memory scope, uint256 exactTransitionId,) =
            _loadSubjectCorrectionScope(id, input.evidenceId, input.authorityId);
        scope.extCapability = AVACapabilityKeys.RESTORATION;
        scope.extScopeKey = bytes32(input.challengeId);
        scope.extContextHash = scope.context.commitment;
        scope.primaryTransition = _primaryTransition(scope.context, exactTransitionId);
        _validateCorrection(scope, input);
    }

    function _loadSubjectCorrectionScope(uint256 id, uint256 evidenceId, bytes32 authorityId)
        private
        view
        returns (CorrectionScope memory scope, uint256 exactTransitionId, uint256 lastTransitionId)
    {
        IAVARequestPolicy.RequestContext memory context;
        (context, exactTransitionId) = _contextWithTransition(id);
        address[] memory mods = _loadCorrectionModules(context);
        uint256 disclosureId = _activeCorrectionEvidence(context, mods[3], evidenceId, authorityId);
        AVAGovernanceKernel.RecognisedStateReference memory source =
            GOVERNANCE_KERNEL.getRecognisedStateReference(context.primaryRecognisedStateId);
        lastTransitionId = source.lastTransitionId;
        scope = _buildCorrectionScope(
            context, mods, source.governedObjectId, source.subjectId, source.status, disclosureId
        );
    }

    // Memory field order coupled to assembly calldata encoding in _validateCorrection.
    struct CorrectionScope {
        IAVARequestPolicy.RequestContext context;
        address[] mods;
        uint256 governedObjectId;
        bytes32 subjectId;
        AVACoreTypes.RecognisedStateStatus status;
        bytes32 objectTypeKey;
        uint256 disclosureId;
        bytes32 extCapability;
        bytes32 extScopeKey;
        uint256 extRemedyAmount;
        bytes32 extContextHash;
        uint256 primaryTransition;
    }

    function _loadCorrectionModules(IAVARequestPolicy.RequestContext memory context)
        private
        view
        returns (address[] memory)
    {
        bytes32[] memory keys = new bytes32[](4);
        keys[0] = AVACapabilityKeys.APPLICATION;
        keys[1] = AVACapabilityKeys.RESTORATION;
        keys[2] = AVACapabilityKeys.VALUE_EXECUTION;
        keys[3] = AVACapabilityKeys.EVIDENCE_POLICY;
        return _verifiedModules(context.packageId, context.appId, context.workflowKey, keys);
    }

    function _buildCorrectionScope(
        IAVARequestPolicy.RequestContext memory context,
        address[] memory modules,
        uint256 governedObjectId,
        bytes32 subjectId,
        AVACoreTypes.RecognisedStateStatus status,
        uint256 disclosureId
    ) private view returns (CorrectionScope memory scope) {
        scope.context = context;
        scope.mods = modules;
        scope.governedObjectId = governedObjectId;
        scope.subjectId = subjectId;
        scope.status = status;
        scope.objectTypeKey = GOVERNANCE_KERNEL.getGovernedObjectReference(governedObjectId).objectTypeKey;
        scope.disclosureId = disclosureId;
    }

    function _validateCorrection(CorrectionScope memory scope, CorrectionInput memory input) private view {
        IAVARequestPolicy.RequestContext memory context = scope.context;
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            input.actor, context.appId, input.roleKey, input.actionKey, input.authorityId
        );
        address[] memory mods = scope.mods;
        bytes32 extCapability = scope.extCapability;
        address extMod;
        if (extCapability != bytes32(0)) {
            extMod = extCapability == AVACapabilityKeys.RESTORATION ? mods[1] : mods[2];
        }
        address router = address(POLICY_ROUTER);
        bytes4 dsSel = IAVAApplicationModule.validateDownstreamRecord.selector;
        bytes4 routerSel = AVAWorkflowPolicyRouter.validateChallengePolicies.selector;
        bytes4 extSel = IAVAExtensionPolicyModule.validateExtensionRecord.selector;
        bytes4 unknownSel = AVACoreTypes.UnknownReference.selector;
        bytes32 sourceTypeKey = AVAExtensionHelpers.REQUEST_COMMITMENT_DOMAIN;
        assembly ("memory-safe") {
            function callOrRevert(target, p, len) {
                if iszero(staticcall(gas(), target, p, len, 0, 0)) {
                    let rsize := returndatasize()
                    returndatacopy(p, 0, rsize)
                    revert(p, rsize)
                }
            }
            let ptr := mload(0x40)
            let appId := mload(add(context, 0x40))
            let pkgId := mload(add(context, 0x80))
            let stateId := mload(add(context, 0xa0))
            let authId := mload(add(input, 0x40))
            let evidenceId := mload(add(input, 0x60))
            let decHash := mload(add(input, 0x80))
            let chId := mload(add(input, 0xa0))
            let actor := mload(add(input, 0x100))
            let subjId := mload(add(scope, 0x60))
            let objType := mload(add(scope, 0xa0))
            let discId := mload(add(scope, 0xc0))

            // Common prefix at +0x24..+0x84 across DownstreamRecord and ChallengePolicyInput
            mstore(add(ptr, 0x24), mload(add(context, 0x60))) // workflowKey
            mstore(add(ptr, 0x44), pkgId)
            mstore(add(ptr, 0x64), mload(input)) // actionKey
            mstore(add(ptr, 0x84), mload(add(input, 0x20))) // roleKey

            // 1. application.validateDownstreamRecord (0x1a4)
            mstore(ptr, dsSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0xa4), stateId)
            mstore(add(ptr, 0xc4), mload(add(scope, 0x40))) // governedObjectId
            mstore(add(ptr, 0xe4), objType)
            mstore(add(ptr, 0x104), subjId)
            mstore(add(ptr, 0x124), evidenceId)
            mstore(add(ptr, 0x144), mload(add(context, 0xe0))) // responseClass
            mstore(add(ptr, 0x164), authId)
            mstore(add(ptr, 0x184), actor)
            callOrRevert(mload(add(mods, 0x20)), ptr, 0x1a4)

            // 2. POLICY_ROUTER.validateChallengePolicies (0x284): preserves msg.sender == POLICY_ROUTER
            mstore(ptr, routerSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0xa4), 2) // Stage.Verification
            mstore(add(ptr, 0xc4), objType)
            mstore(add(ptr, 0xe4), chId)
            mstore(add(ptr, 0x104), stateId)
            mstore(add(ptr, 0x124), authId) // actorSubjectId
            mstore(add(ptr, 0x144), subjId) // targetSubjectId
            mstore(add(ptr, 0x164), mload(add(input, 0xc0))) // outcomeKey
            mstore(add(ptr, 0x184), mload(add(scope, 0x80))) // targetStatus
            mstore(add(ptr, 0x1a4), evidenceId)
            mstore(add(ptr, 0x1c4), discId)
            mstore(add(ptr, 0x1e4), authId) // authorityId
            mstore(add(ptr, 0x204), decHash)
            mstore(add(ptr, 0x224), actor)
            mstore(add(ptr, 0x244), mload(add(input, 0xe0))) // validateDisclosure
            mstore(add(ptr, 0x264), 1) // validateAuthority = true
            callOrRevert(router, ptr, 0x284)

            // 3. Optional extensionPolicy.validateExtensionRecord (0x284): reuses 0x24, 0x44
            if extCapability {
                if iszero(extMod) {
                    mstore(ptr, unknownSel)
                    mstore(add(ptr, 0x04), pkgId)
                    revert(ptr, 0x24)
                }
                mstore(ptr, extSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0x64), extCapability)
                mstore(add(ptr, 0x84), mload(input)) // actionKey
                mstore(add(ptr, 0xa4), mload(add(context, 0xe0))) // responseClass
                mstore(add(ptr, 0xc4), mload(add(scope, 0x100))) // extScopeKey
                mstore(add(ptr, 0xe4), sourceTypeKey)
                mstore(add(ptr, 0x104), stateId)
                mstore(add(ptr, 0x124), mload(add(scope, 0x160))) // primaryTransition
                mstore(add(ptr, 0x144), subjId)
                mstore(add(ptr, 0x164), evidenceId)
                mstore(add(ptr, 0x184), discId)
                mstore(add(ptr, 0x1a4), chId)
                mstore(add(ptr, 0x1c4), mload(add(scope, 0x120))) // extRemedyAmount
                mstore(add(ptr, 0x1e4), mload(add(context, 0x140))) // validUntil
                mstore(add(ptr, 0x204), decHash)
                mstore(add(ptr, 0x224), mload(add(scope, 0x140))) // extContextHash
                mstore(add(ptr, 0x244), authId)
                mstore(add(ptr, 0x264), actor)
                callOrRevert(extMod, ptr, 0x284)
            }
        }
    }

    function _primaryTransition(IAVARequestPolicy.RequestContext memory context, uint256 exactTransitionId)
        private
        view
        returns (uint256 primaryTransition)
    {
        if (context.exactCommitment) return exactTransitionId;
        StoredWitnessInput[] storage witness = witnesses[context.requestId];
        uint256 len = witness.length;
        for (uint256 i; i < len;) {
            uint256 packed = witness[i].packedIds;
            if (uint64(packed) == context.primaryRecognisedStateId) {
                return uint64(packed >> 64);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _requireOwner(uint256 id) private view {
        if (msg.sender != REQUEST_ALLOCATION) revert AVACoreTypes.InvalidState(id);
    }

    function _contextWithTransition(uint256 id)
        private
        view
        returns (IAVARequestPolicy.RequestContext memory context, uint256 exactTransitionId)
    {
        address alloc = REQUEST_ALLOCATION;
        bytes4 getReqSel = bytes4(keccak256("getRequest(uint256)"));
        uint256 primaryStateId;
        address executor;
        bytes32 responseClass;
        bytes32 parametersHash;
        bytes32 burdenHash;
        uint64 validUntil;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, getReqSel)
            mstore(add(ptr, 0x04), id)
            let ok := staticcall(gas(), alloc, ptr, 0x24, ptr, 0x3a0)
            let rsize := returndatasize()
            if iszero(ok) {
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if iszero(eq(rsize, 0x3a0)) { revert(0, 0) }
            primaryStateId := mload(add(ptr, 0x20))
            executor := and(mload(add(ptr, 0x40)), 0xffffffffffffffffffffffffffffffffffffffff)
            responseClass := mload(add(ptr, 0x60))
            parametersHash := mload(add(ptr, 0x80))
            burdenHash := mload(add(ptr, 0xa0))
            validUntil := and(mload(add(ptr, 0xc0)), 0xffffffffffffffff)
            exactTransitionId := mload(add(ptr, 0xe0))
            appId := mload(add(ptr, 0x120))
            workflowKey := mload(add(ptr, 0x140))
            packageId := mload(add(ptr, 0x160))
        }
        bytes32 commitment = AVAExtensionHelpers.requestCommitment(
            alloc, appId, executor, responseClass, parametersHash, burdenHash, validUntil
        );
        context = IAVARequestPolicy.RequestContext({
            requestAllocation: alloc,
            requestId: id,
            appId: appId,
            workflowKey: workflowKey,
            packageId: packageId,
            primaryRecognisedStateId: primaryStateId,
            executor: executor,
            responseClass: responseClass,
            parametersHash: parametersHash,
            burdenHash: burdenHash,
            validUntil: validUntil,
            commitment: commitment,
            exactCommitment: witnesses[id].length == 0
        });
    }
}
