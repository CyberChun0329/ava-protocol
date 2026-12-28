// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {
    IAVAAllocationPolicyModule,
    IAVAEvidencePolicyModule,
    IAVAVerificationModule
} from "../../core/interfaces/IAVACoreRuleModules.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {IAVATransitionGuard} from "../../core/interfaces/IAVATransitionGuard.sol";
import {IAVAApplicationModule} from "../../interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {AVAEvidenceUseHelper} from "../shared/AVAEvidenceUseHelper.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";
import {AVACrossKernelAnchor} from "./AVACrossKernelAnchor.sol";

interface IAVACrossKernelRequestSupportOwner {
    function SUPPORT() external view returns (address);
}

/// @notice Admits foreign recognition proofs and checks them when the receiving workflow relies on the evidence.
/// @dev The anchor checks current proof validity. Historical evidence and recognised-state records remain available.
contract AVACrossKernelEvidencePolicy is
    IAVAEvidencePolicyModule,
    IAVAVerificationModule,
    IAVARequestPolicy,
    IAVAAllocationPolicyModule,
    IAVATransitionGuard,
    RuleModuleIdentity
{
    struct ForeignEvidenceProof {
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        bytes32 sourceAppId;
        uint256 sourceRecognisedStateId;
        uint256 sourceTransitionId;
        uint256 sourceObjectId;
        AVACoreTypes.RecognisedStateStatus sourceStatus;
        bytes32 sourceStateCommitment;
        bytes32 sourceRulePackageHash;
        bytes32 finalityRuleHash;
        bytes32 leafHash;
        uint256 anchorId;
        uint64 expiresAt;
        uint64 attestedAt;
        address attestedBy;
    }

    struct ForeignScope {
        bytes32 sourceAppId;
        bytes32 sourceRulePackageHash;
    }

    struct LargeForeignIds {
        uint256 sourceRecognisedStateId;
        uint256 sourceTransitionId;
        uint256 sourceObjectId;
    }

    struct StoredForeignEvidenceProof {
        // Packed writes in _storeProof depend on this slot/bit layout.
        // Slot 0 (32B): 8 + 8 + 8 + 8 (hot live-check path; sourceRecognisedStateId == 0 selects largeForeignIds)
        uint64 anchorId;
        uint64 expiresAt;
        uint64 sourceRecognisedStateId;
        uint64 sourceTransitionId;
        // Slot 1 (32B)
        bytes32 sourceStateCommitment;
        // Slot 2 (32B): 20 + 8 + 4
        address attestedBy;
        uint64 attestedAt;
        uint32 foreignScopeId;
        // Slot 3 (9B): 8 + 1
        uint64 sourceObjectId;
        AVACoreTypes.RecognisedStateStatus sourceStatus;
    }

    bytes32 public constant FOREIGN_EVIDENCE_DOMAIN = keccak256("ava.extension.crosskernel.evidence-commitment.v1");
    bytes32 public constant DEFAULT_FOREIGN_EVIDENCE_TYPE = keccak256("ava.evidence.crosskernel.recognition.v1");

    error UnsupportedEvidenceType(bytes32 evidenceTypeHash);
    error NoActiveForeignSource(bytes32 localAppId);
    error ForeignProofAlreadyRegistered(bytes32 localAppId, bytes32 evidenceCommitment);
    error ForeignProofNotRegistered(bytes32 localAppId, bytes32 evidenceCommitment);
    error ForeignEvidenceCommitmentMismatch(bytes32 expectedCommitment, bytes32 suppliedCommitment);
    error ForeignEvidenceNotLive(uint256 evidenceId, AVACrossKernelAnchor.ProofFailureReason reason);
    error RefreshAnchorNotNewer(uint256 currentAnchorId, uint256 suppliedAnchorId);
    error RefreshDoesNotExtendExpiry(uint64 currentExpiresAt, uint64 suppliedExpiresAt);
    error InnerModuleIdentityMismatch(address module);
    error InvalidRequestPolicyContext(uint256 requestId);

    AVACrossKernelAnchor public immutable CROSS_KERNEL_ANCHOR;
    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    bytes32 public immutable FOREIGN_EVIDENCE_TYPE;
    bool public immutable ONLY_FOREIGN_EVIDENCE;

    address public immutable INNER_EVIDENCE_POLICY;
    bytes32 public immutable INNER_EVIDENCE_POLICY_IDENTITY;
    address public immutable INNER_VERIFICATION_MODULE;
    bytes32 public immutable INNER_VERIFICATION_MODULE_IDENTITY;
    address public immutable INNER_REQUEST_POLICY;
    bytes32 public immutable INNER_REQUEST_POLICY_IDENTITY;
    /// @dev Nonzero when validateRequestAllocation subsumes validateResponseSupport (either standalone or via opted-in inner policy).
    bytes4 public immutable COMBINED_DECISION_VALIDATION;
    bytes32 private immutable MODULE_CONFIG_HASH;

    mapping(bytes32 => mapping(bytes32 => StoredForeignEvidenceProof)) private proofs;
    mapping(bytes32 => uint32) private foreignScopeIdByKey;
    mapping(uint32 => ForeignScope) private foreignScopeById;
    mapping(bytes32 => mapping(bytes32 => LargeForeignIds)) private largeForeignIds;
    uint32 private nextForeignScopeId = 1;

    event ForeignEvidenceProofRegistered(
        bytes32 indexed localAppId,
        bytes32 indexed evidenceCommitment,
        uint256 indexed anchorId,
        uint256 sourceChainId,
        address sourceKernel,
        uint256 sourceRecognisedStateId,
        uint256 sourceTransitionId,
        uint64 expiresAt,
        address attestedBy
    );
    event ForeignEvidenceProofRefreshed(
        bytes32 indexed localAppId,
        bytes32 indexed evidenceCommitment,
        uint256 indexed newAnchorId,
        uint256 previousAnchorId,
        uint64 newExpiresAt,
        address refreshedBy
    );

    /// @dev Decision-backed workflows (`AVARecognisedDecisionPolicy` / `AVAResolvedDecisionPolicy`) require direct
    ///      `ALLOCATION` binding for `DECISION_REGISTRY()` bridge verification and resolved callbacks, so they cannot
    ///      be wrapped as `innerRequestPolicy_`; bind this contract as `EVIDENCE_POLICY` instead, which enforces live
    ///      foreign proofs on all request witnesses.
    constructor(
        AVACrossKernelAnchor crossKernelAnchor_,
        bytes32 foreignEvidenceTypeHash_,
        bool onlyForeignEvidence_,
        address innerEvidencePolicy_,
        address innerVerificationModule_,
        address innerRequestPolicy_
    ) {
        if (!AVACoreTypes.hasContractCode(address(crossKernelAnchor_))) revert AVACoreTypes.EmptyValue();

        bytes32 innerEvIdentity = _pinOptionalIdentity(innerEvidencePolicy_);
        bytes32 innerVerIdentity = _pinOptionalIdentity(innerVerificationModule_);
        bytes32 innerReqIdentity = _pinOptionalIdentity(innerRequestPolicy_);
        bytes4 combinedValidation = IAVARequestPolicy.validateRequestAllocation.selector;
        if (innerRequestPolicy_ != address(0)) {
            bytes4 decisionRegSel = bytes4(keccak256("DECISION_REGISTRY()"));
            bytes4 combSel = bytes4(keccak256("COMBINED_DECISION_VALIDATION()"));
            bytes32 combExp = bytes32(combinedValidation);
            bool isDecisionPolicy;
            bool innerCombined;
            assembly ("memory-safe") {
                mstore(0x00, decisionRegSel)
                let ok := staticcall(50000, innerRequestPolicy_, 0x00, 0x04, 0x00, 0x20)
                isDecisionPolicy := and(and(ok, eq(returndatasize(), 0x20)), iszero(iszero(mload(0x00))))
                if iszero(isDecisionPolicy) {
                    mstore(0x00, combSel)
                    let ok2 := staticcall(50000, innerRequestPolicy_, 0x00, 0x04, 0x00, 0x20)
                    innerCombined := and(and(ok2, eq(returndatasize(), 0x20)), eq(mload(0x00), combExp))
                }
            }
            if (isDecisionPolicy) revert InvalidRequestPolicyContext(0);
            if (!innerCombined) combinedValidation = bytes4(0);
        }

        AVAGovernanceKernel kernel = crossKernelAnchor_.GOVERNANCE_KERNEL();
        AVAEvidenceRegistry evidenceRegistry = kernel.EVIDENCE_REGISTRY();
        bytes32 foreignType =
            foreignEvidenceTypeHash_ == bytes32(0) ? DEFAULT_FOREIGN_EVIDENCE_TYPE : foreignEvidenceTypeHash_;

        CROSS_KERNEL_ANCHOR = crossKernelAnchor_;
        GOVERNANCE_KERNEL = kernel;
        EVIDENCE_REGISTRY = evidenceRegistry;
        FOREIGN_EVIDENCE_TYPE = foreignType;
        ONLY_FOREIGN_EVIDENCE = onlyForeignEvidence_;

        INNER_EVIDENCE_POLICY = innerEvidencePolicy_;
        INNER_EVIDENCE_POLICY_IDENTITY = innerEvIdentity;
        INNER_VERIFICATION_MODULE = innerVerificationModule_;
        INNER_VERIFICATION_MODULE_IDENTITY = innerVerIdentity;
        INNER_REQUEST_POLICY = innerRequestPolicy_;
        INNER_REQUEST_POLICY_IDENTITY = innerReqIdentity;
        COMBINED_DECISION_VALIDATION = combinedValidation;
        MODULE_CONFIG_HASH = keccak256(
            abi.encode(
                address(crossKernelAnchor_),
                address(kernel),
                address(evidenceRegistry),
                foreignType,
                onlyForeignEvidence_,
                innerEvidencePolicy_,
                innerEvIdentity,
                innerVerificationModule_,
                innerVerIdentity,
                innerRequestPolicy_,
                innerReqIdentity
            )
        );
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }

    /// @notice Binds the evidence commitment to the local application, finality rule and foreign recognition leaf.
    /// @dev Refreshing a proof may change the anchor and expiry while preserving this commitment.
    function computeForeignEvidenceCommitment(
        bytes32 localAppId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf calldata leaf,
        bytes32 finalityRuleHash
    ) public pure returns (bytes32) {
        bytes32 domain = FOREIGN_EVIDENCE_DOMAIN;
        uint256 sourceChainId = leaf.sourceChainId;
        address sourceKernel = leaf.sourceKernel;
        bytes32 sourceAppId = leaf.sourceAppId;
        uint256 sourceRecognisedStateId = leaf.sourceRecognisedStateId;
        uint256 sourceTransitionId = leaf.sourceTransitionId;
        uint256 sourceObjectId = leaf.sourceObjectId;
        uint8 sourceStatus = uint8(leaf.sourceStatus);
        bytes32 sourceStateCommitment = leaf.sourceStateCommitment;
        bytes32 sourceRulePackageHash = leaf.sourceRulePackageHash;
        bytes32 h;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), localAppId)
            mstore(add(ptr, 0x40), sourceChainId)
            mstore(add(ptr, 0x60), and(sourceKernel, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x80), sourceAppId)
            mstore(add(ptr, 0xa0), sourceRecognisedStateId)
            mstore(add(ptr, 0xc0), sourceTransitionId)
            mstore(add(ptr, 0xe0), sourceObjectId)
            mstore(add(ptr, 0x100), and(sourceStatus, 0xff))
            mstore(add(ptr, 0x120), sourceStateCommitment)
            mstore(add(ptr, 0x140), sourceRulePackageHash)
            mstore(add(ptr, 0x160), finalityRuleHash)
            h := keccak256(ptr, 0x180)
        }
        return h;
    }

    /// @notice Verifies a foreign leaf through the anchor and stores its proof under the local application and evidence commitment.
    function registerForeignEvidenceProof(
        bytes32 localAppId,
        uint256 anchorId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf calldata leaf,
        bytes32[] calldata proof,
        uint64 freshnessWindowSeconds
    ) public returns (bytes32 evidenceCommitment) {
        uint64 expiresAt;
        (evidenceCommitment, expiresAt) =
            _verifyAndComputeCommitment(localAppId, anchorId, leaf, proof, freshnessWindowSeconds);
        StoredForeignEvidenceProof storage p = proofs[localAppId][evidenceCommitment];
        if (p.anchorId != 0) {
            revert ForeignProofAlreadyRegistered(localAppId, evidenceCommitment);
        }
        _storeProof(p, localAppId, evidenceCommitment, anchorId, leaf, expiresAt);
    }

    /// @notice Refreshes a proof on the same or a newer eligible anchor under the same evidence commitment.
    /// @dev The update must extend a live proof's expiry. The evidence receipt retains its original ID.
    function refreshForeignEvidenceProof(
        bytes32 localAppId,
        uint256 newAnchorId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf calldata leaf,
        bytes32[] calldata proof,
        uint64 freshnessWindowSeconds
    ) external returns (bytes32 evidenceCommitment, uint64 newExpiresAt) {
        uint64 expiresAt;
        (evidenceCommitment, expiresAt) =
            _verifyAndComputeCommitment(localAppId, newAnchorId, leaf, proof, freshnessWindowSeconds);
        StoredForeignEvidenceProof storage p = proofs[localAppId][evidenceCommitment];
        if (p.anchorId == 0) {
            revert ForeignProofNotRegistered(localAppId, evidenceCommitment);
        }
        _tryRefreshProof(p, localAppId, evidenceCommitment, newAnchorId, expiresAt, true);
        newExpiresAt = expiresAt;
    }

    /// @notice Verifies a foreign recognition proof and registers signed evidence for its commitment in one transaction.
    /// @dev Reuses a stored proof or refreshes it if the supplied anchor and expiry pass the refresh checks.
    function registerSignedForeignEvidence(
        AVAEvidenceRegistry.EvidenceRegistrationInput calldata input,
        address signer,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata signature,
        uint256 anchorId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf calldata leaf,
        bytes32[] calldata proof,
        uint64 freshnessWindowSeconds
    ) external returns (uint256 evidenceId, bytes32 evidenceCommitment) {
        if (input.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            revert UnsupportedEvidenceType(input.evidenceTypeHash);
        }
        bytes32 localAppId = input.appId;
        uint64 expiresAt;
        (evidenceCommitment, expiresAt) =
            _verifyAndComputeCommitment(localAppId, anchorId, leaf, proof, freshnessWindowSeconds);
        if (input.commitment != evidenceCommitment) {
            revert ForeignEvidenceCommitmentMismatch(evidenceCommitment, input.commitment);
        }
        StoredForeignEvidenceProof storage p = proofs[localAppId][evidenceCommitment];
        if (p.anchorId == 0) {
            _storeProof(p, localAppId, evidenceCommitment, anchorId, leaf, expiresAt);
        } else {
            _tryRefreshProof(p, localAppId, evidenceCommitment, anchorId, expiresAt, false);
        }
        evidenceId = EVIDENCE_REGISTRY.registerSignedEvidence(input, signer, deadline, nonce, signature);
    }

    function getForeignEvidenceProof(bytes32 localAppId, bytes32 evidenceCommitment)
        external
        view
        returns (ForeignEvidenceProof memory)
    {
        StoredForeignEvidenceProof storage p = proofs[localAppId][evidenceCommitment];
        uint256 anchorId = p.anchorId;
        if (anchorId == 0) {
            ForeignEvidenceProof memory empty;
            return empty;
        }
        AVACrossKernelAnchor.AnchorRecord memory anchor = CROSS_KERNEL_ANCHOR.getAnchor(anchorId);
        uint256 sourceChainId = anchor.sourceChainId;
        address sourceKernel = anchor.sourceKernel;
        ForeignScope storage scope = foreignScopeById[p.foreignScopeId];
        bytes32 sourceAppId = scope.sourceAppId;
        bytes32 sourceRulePackageHash = scope.sourceRulePackageHash;
        uint256 sourceRecognisedStateId = p.sourceRecognisedStateId;
        uint256 sourceTransitionId;
        uint256 sourceObjectId;
        if (sourceRecognisedStateId == 0) {
            LargeForeignIds storage large = largeForeignIds[localAppId][evidenceCommitment];
            sourceRecognisedStateId = large.sourceRecognisedStateId;
            sourceTransitionId = large.sourceTransitionId;
            sourceObjectId = large.sourceObjectId;
        } else {
            sourceTransitionId = p.sourceTransitionId;
            sourceObjectId = p.sourceObjectId;
        }
        AVACoreTypes.RecognisedStateStatus sourceStatus = p.sourceStatus;
        bytes32 sourceStateCommitment = p.sourceStateCommitment;
        bytes32 leafHash = CROSS_KERNEL_ANCHOR.computeLeafHash(
            AVACrossKernelAnchor.ForeignRecognitionLeaf({
                sourceChainId: sourceChainId,
                sourceKernel: sourceKernel,
                sourceAppId: sourceAppId,
                sourceRecognisedStateId: sourceRecognisedStateId,
                sourceTransitionId: sourceTransitionId,
                sourceObjectId: sourceObjectId,
                sourceStatus: sourceStatus,
                sourceStateCommitment: sourceStateCommitment,
                sourceRulePackageHash: sourceRulePackageHash
            })
        );
        return ForeignEvidenceProof({
            localAppId: localAppId,
            sourceChainId: sourceChainId,
            sourceKernel: sourceKernel,
            sourceAppId: sourceAppId,
            sourceRecognisedStateId: sourceRecognisedStateId,
            sourceTransitionId: sourceTransitionId,
            sourceObjectId: sourceObjectId,
            sourceStatus: sourceStatus,
            sourceStateCommitment: sourceStateCommitment,
            sourceRulePackageHash: sourceRulePackageHash,
            finalityRuleHash: anchor.finalityRuleHash,
            leafHash: leafHash,
            anchorId: anchorId,
            expiresAt: p.expiresAt,
            attestedAt: p.attestedAt,
            attestedBy: p.attestedBy
        });
    }

    /// @notice Reports whether the registered foreign evidence receipt can be used now.
    function isForeignEvidenceLive(uint256 evidenceId)
        external
        view
        returns (bool live, AVACrossKernelAnchor.ProofFailureReason reason)
    {
        AVAEvidenceRegistry.EvidenceReference memory ev = EVIDENCE_REGISTRY.getEvidenceReference(evidenceId);
        if (ev.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            revert UnsupportedEvidenceType(ev.evidenceTypeHash);
        }
        if (ev.status != AVACoreTypes.EvidenceStatus.Active) {
            return (false, AVACrossKernelAnchor.ProofFailureReason.AnchorInactive);
        }
        StoredForeignEvidenceProof storage p = proofs[ev.appId][ev.commitment];
        uint256 anchorId = p.anchorId;
        if (anchorId == 0) {
            return (false, AVACrossKernelAnchor.ProofFailureReason.AnchorNotFound);
        }
        return _evaluateStoredProof(p, ev.appId, ev.commitment, anchorId, p.expiresAt);
    }

    /// @notice Requires an active evidence receipt backed by a live foreign proof.
    function requireForeignEvidenceLive(uint256 evidenceId) public view {
        AVAEvidenceRegistry.EvidenceReference memory ev = EVIDENCE_REGISTRY.getEvidenceReference(evidenceId);
        if (ev.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            revert UnsupportedEvidenceType(ev.evidenceTypeHash);
        }
        if (ev.status != AVACoreTypes.EvidenceStatus.Active) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        _requireProofLive(ev.appId, evidenceId, ev.commitment, false);
    }

    /// @inheritdoc IAVAEvidencePolicyModule
    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata context) external view override {
        if (INNER_EVIDENCE_POLICY != address(0)) {
            _requirePinnedIdentity(INNER_EVIDENCE_POLICY, INNER_EVIDENCE_POLICY_IDENTITY);
            IAVAEvidencePolicyModule(INNER_EVIDENCE_POLICY).validateEvidence(context);
        }
        if (ONLY_FOREIGN_EVIDENCE && context.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            revert UnsupportedEvidenceType(context.evidenceTypeHash);
        }
        if (context.evidenceTypeHash == FOREIGN_EVIDENCE_TYPE) {
            if (!CROSS_KERNEL_ANCHOR.hasActiveSourceForApp(context.appId)) {
                revert NoActiveForeignSource(context.appId);
            }
        }
    }

    /// @inheritdoc IAVAEvidencePolicyModule
    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata context) external view override {
        if (INNER_EVIDENCE_POLICY != address(0)) {
            _requirePinnedIdentity(INNER_EVIDENCE_POLICY, INNER_EVIDENCE_POLICY_IDENTITY);
            IAVAEvidencePolicyModule(INNER_EVIDENCE_POLICY).validateEvidenceUse(context);
        }
        if (ONLY_FOREIGN_EVIDENCE && context.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            revert UnsupportedEvidenceType(context.evidenceTypeHash);
        }
        if (context.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            return;
        }

        AVAEvidenceRegistry.EvidenceReference memory ev = EVIDENCE_REGISTRY.getEvidenceReference(context.evidenceId);
        if (ev.appId != context.appId || ev.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            revert AVACoreTypes.InvalidState(context.evidenceId);
        }

        bool isCorrectionPath = context.actionKey == AVACoreTypes.ACTION_RESOLVE_CHALLENGE;
        if (isCorrectionPath) {
            // Challenge resolution needs a registered proof for this commitment. Live reliance also checks its current validity.
            if (proofs[context.appId][ev.commitment].anchorId == 0) {
                revert ForeignProofNotRegistered(context.appId, ev.commitment);
            }
            return;
        }

        bool signalUnavailable = context.actionKey == AVAEvidenceUseHelper.ACTION_REQUIRE_USABLE_EVIDENCE;
        if (ev.status != AVACoreTypes.EvidenceStatus.Active) {
            if (signalUnavailable) revert AVACoreTypes.EvidenceUnavailable(context.evidenceId);
            revert AVACoreTypes.InvalidState(context.evidenceId);
        }
        _requireProofLive(context.appId, context.evidenceId, ev.commitment, signalUnavailable);
    }

    /// @inheritdoc IAVAVerificationModule
    function validateVerification(IAVAApplicationModule.RecognisedStateFormationContext calldata context)
        external
        view
        override
    {
        AVAGovernanceKernel.GovernedObjectReference memory obj =
            GOVERNANCE_KERNEL.getGovernedObjectReference(context.governedObjectId);
        _enforceForeignEvidenceIfApplicable(context.appId, obj.evidenceReceiptId);
        if (INNER_VERIFICATION_MODULE != address(0)) {
            _requirePinnedIdentity(INNER_VERIFICATION_MODULE, INNER_VERIFICATION_MODULE_IDENTITY);
            IAVAVerificationModule(INNER_VERIFICATION_MODULE).validateVerification(context);
        }
    }

    /// @inheritdoc IAVATransitionGuard
    function validateTransition(
        uint256 packageId,
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind
    ) external view override {
        bool isExempt = toStatus == AVACoreTypes.RecognisedStateStatus.Frozen
            || toStatus == AVACoreTypes.RecognisedStateStatus.Downgraded
            || toStatus == AVACoreTypes.RecognisedStateStatus.Voided;
        bool fromKernel = msg.sender == address(GOVERNANCE_KERNEL);
        if (fromKernel && isExempt) return;
        (uint256 stateWord, bytes32 appId,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(recognisedStateId);
        if (!fromKernel && ((stateWord >> 120) & 0xffffffffff) != packageId) {
            revert AVACoreTypes.InvalidState(recognisedStateId);
        }
        if (isExempt) return;
        _enforceForeignEvidenceIfApplicable(appId, (stateWord >> 160) & 0xffffffffff);
    }

    /// @inheritdoc IAVARequestPolicy
    function validateResponseSupport(RequestContext calldata request, Witness[] calldata witness)
        external
        view
        override
    {
        _validateForeignSupportEntry(request, witness);
        if (INNER_REQUEST_POLICY != address(0)) {
            _requirePinnedIdentity(INNER_REQUEST_POLICY, INNER_REQUEST_POLICY_IDENTITY);
            IAVARequestPolicy(INNER_REQUEST_POLICY).validateResponseSupport(request, witness);
        } else {
            _validateDefaultExactSupport(request, witness);
        }
    }

    /// @inheritdoc IAVARequestPolicy
    function validateRequestAllocation(
        RequestContext calldata request,
        Witness[] calldata witness,
        DecisionContext calldata decision
    ) external view override {
        _validateForeignSupportEntry(request, witness);
        if (INNER_REQUEST_POLICY != address(0)) {
            _requirePinnedIdentity(INNER_REQUEST_POLICY, INNER_REQUEST_POLICY_IDENTITY);
            IAVARequestPolicy(INNER_REQUEST_POLICY).validateRequestAllocation(request, witness, decision);
        } else {
            _validateDefaultExactSupport(request, witness);
            if (
                decision.roleKey == bytes32(0) || decision.authorityId == bytes32(0) || decision.actor == address(0)
                    || decision.evaluatedAt != block.timestamp
            ) {
                revert InvalidRequestPolicyContext(request.requestId);
            }
        }
    }

    /// @inheritdoc IAVAAllocationPolicyModule
    function validateAllocation(AllocationPolicyContext calldata context) external view override {
        (uint256 stateWord, bytes32 stateAppId,) =
            GOVERNANCE_KERNEL.fetchSourceStateTuple(context.record.recognisedStateId);
        if (stateAppId != context.record.appId) {
            revert AVACoreTypes.CrossApplicationReference(context.record.appId, stateAppId);
        }
        uint256 stateEvidenceId = (stateWord >> 160) & 0xffffffffff;
        _enforceForeignEvidenceIfApplicable(stateAppId, stateEvidenceId);
        if (context.record.evidenceReceiptId != stateEvidenceId) {
            _enforceForeignEvidenceIfApplicable(context.record.appId, context.record.evidenceReceiptId);
        }
        if (INNER_REQUEST_POLICY != address(0)) {
            _requirePinnedIdentity(INNER_REQUEST_POLICY, INNER_REQUEST_POLICY_IDENTITY);
            IAVAAllocationPolicyModule(INNER_REQUEST_POLICY).validateAllocation(context);
        }
    }

    function _validateForeignSupportEntry(RequestContext calldata request, Witness[] calldata witness) private view {
        if (request.requestAllocation == address(0) || !_isRequestCaller(request.requestAllocation)) {
            revert InvalidRequestPolicyContext(request.requestId);
        }
        _validateForeignWitnesses(request, witness);
    }

    function _validateForeignWitnesses(RequestContext calldata request, Witness[] calldata witness) private view {
        uint256 len = witness.length;
        if (len == 0) revert InvalidRequestPolicyContext(request.requestId);
        bytes32 appId = request.appId;
        for (uint256 i; i < len;) {
            uint256 evId = witness[i].evidenceReceiptId;
            bool seen;
            for (uint256 j; j < i;) {
                if (witness[j].evidenceReceiptId == evId) {
                    seen = true;
                    break;
                }
                unchecked {
                    ++j;
                }
            }
            if (!seen) {
                _enforceForeignEvidenceIfApplicable(appId, evId);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _enforceForeignEvidenceIfApplicable(bytes32 appId, uint256 evidenceId) private view {
        AVAEvidenceRegistry.EvidenceReference memory ev = EVIDENCE_REGISTRY.getEvidenceReference(evidenceId);
        if (ev.appId != appId) revert AVACoreTypes.CrossApplicationReference(appId, ev.appId);
        if (ONLY_FOREIGN_EVIDENCE && ev.evidenceTypeHash != FOREIGN_EVIDENCE_TYPE) {
            revert UnsupportedEvidenceType(ev.evidenceTypeHash);
        }
        if (ev.evidenceTypeHash == FOREIGN_EVIDENCE_TYPE) {
            if (ev.status != AVACoreTypes.EvidenceStatus.Active) {
                revert AVACoreTypes.InvalidState(evidenceId);
            }
            _requireProofLive(appId, evidenceId, ev.commitment, false);
        }
    }

    function _verifyAndComputeCommitment(
        bytes32 localAppId,
        uint256 anchorId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf calldata leaf,
        bytes32[] calldata proof,
        uint64 freshnessWindowSeconds
    ) private view returns (bytes32 evidenceCommitment, uint64 expiresAt) {
        bytes32 finalityRuleHash;
        (expiresAt, finalityRuleHash,) = CROSS_KERNEL_ANCHOR.verifyForeignLeafInclusion(
            localAppId, anchorId, leaf, proof, freshnessWindowSeconds
        );
        evidenceCommitment = computeForeignEvidenceCommitment(localAppId, leaf, finalityRuleHash);
    }

    function _storeProof(
        StoredForeignEvidenceProof storage p,
        bytes32 localAppId,
        bytes32 evidenceCommitment,
        uint256 anchorId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf calldata leaf,
        uint64 expiresAt
    ) private {
        if (anchorId > type(uint64).max) revert AVACoreTypes.InvalidState(anchorId);
        uint32 scopeId = _internForeignScope(leaf.sourceAppId, leaf.sourceRulePackageHash);
        uint256 stateId = leaf.sourceRecognisedStateId;
        uint256 transitionId = leaf.sourceTransitionId;
        uint256 objectId = leaf.sourceObjectId;
        bool isLarge = (stateId | transitionId | objectId) > type(uint64).max;
        if (isLarge) {
            largeForeignIds[localAppId][evidenceCommitment] = LargeForeignIds({
                sourceRecognisedStateId: stateId,
                sourceTransitionId: transitionId,
                sourceObjectId: objectId
            });
        }
        uint256 slot0 = uint256(uint64(anchorId))
            | (uint256(expiresAt) << 64)
            | (isLarge ? 0 : ((uint256(uint64(stateId)) << 128) | (uint256(uint64(transitionId)) << 192)));
        bytes32 stateCommitment = leaf.sourceStateCommitment;
        uint256 slot2 = uint256(uint160(msg.sender))
            | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(scopeId) << 224);
        uint256 slot3 = (isLarge ? 0 : uint256(uint64(objectId))) | (uint256(uint8(leaf.sourceStatus)) << 64);
        assembly ("memory-safe") {
            let s := p.slot
            sstore(s, slot0)
            sstore(add(s, 1), stateCommitment)
            sstore(add(s, 2), slot2)
            sstore(add(s, 3), slot3)
        }
        emit ForeignEvidenceProofRegistered(
            localAppId,
            evidenceCommitment,
            anchorId,
            leaf.sourceChainId,
            leaf.sourceKernel,
            stateId,
            transitionId,
            expiresAt,
            msg.sender
        );
    }

    function _internForeignScope(bytes32 sourceAppId, bytes32 sourceRulePackageHash) private returns (uint32 scopeId) {
        bytes32 key;
        assembly ("memory-safe") {
            mstore(0x00, sourceAppId)
            mstore(0x20, sourceRulePackageHash)
            key := keccak256(0x00, 0x40)
        }
        scopeId = foreignScopeIdByKey[key];
        if (scopeId == 0) {
            uint32 nextId = nextForeignScopeId;
            if (nextId == type(uint32).max) revert AVACoreTypes.InvalidState(nextId);
            scopeId = nextId;
            unchecked {
                nextForeignScopeId = nextId + 1;
            }
            foreignScopeIdByKey[key] = scopeId;
            foreignScopeById[scopeId] = ForeignScope({
                sourceAppId: sourceAppId,
                sourceRulePackageHash: sourceRulePackageHash
            });
        }
    }

    function _loadSourceStateAndTransition(
        StoredForeignEvidenceProof storage p,
        bytes32 localAppId,
        bytes32 evidenceCommitment
    ) private view returns (uint256 sourceRecognisedStateId, uint256 sourceTransitionId) {
        sourceRecognisedStateId = p.sourceRecognisedStateId;
        if (sourceRecognisedStateId == 0) {
            LargeForeignIds storage large = largeForeignIds[localAppId][evidenceCommitment];
            return (large.sourceRecognisedStateId, large.sourceTransitionId);
        }
        return (sourceRecognisedStateId, p.sourceTransitionId);
    }

    function _evaluateStoredProof(
        StoredForeignEvidenceProof storage p,
        bytes32 localAppId,
        bytes32 evidenceCommitment,
        uint256 anchorId,
        uint64 expiresAt
    ) private view returns (bool live, AVACrossKernelAnchor.ProofFailureReason reason) {
        (uint256 srcStateId, uint256 srcTransitionId) =
            _loadSourceStateAndTransition(p, localAppId, evidenceCommitment);
        (live, reason,,) =
            CROSS_KERNEL_ANCHOR.evaluateForeignProof(localAppId, anchorId, srcStateId, srcTransitionId, expiresAt);
    }

    function _tryRefreshProof(
        StoredForeignEvidenceProof storage p,
        bytes32 localAppId,
        bytes32 evidenceCommitment,
        uint256 newAnchorId,
        uint64 expiresAt,
        bool revertOnIneligible
    ) private {
        uint64 currentAnchorId = p.anchorId;
        uint64 currentExpiresAt = p.expiresAt;
        if (newAnchorId < currentAnchorId) {
            if (revertOnIneligible) revert RefreshAnchorNotNewer(currentAnchorId, newAnchorId);
            (bool currentlyLive,) =
                _evaluateStoredProof(p, localAppId, evidenceCommitment, currentAnchorId, currentExpiresAt);
            if (!currentlyLive) revert RefreshAnchorNotNewer(currentAnchorId, newAnchorId);
            return;
        }
        if (expiresAt <= currentExpiresAt) {
            if (newAnchorId == currentAnchorId && expiresAt == currentExpiresAt) {
                if (revertOnIneligible) revert RefreshDoesNotExtendExpiry(currentExpiresAt, expiresAt);
                return;
            }
            (bool currentlyLive,) =
                _evaluateStoredProof(p, localAppId, evidenceCommitment, currentAnchorId, currentExpiresAt);
            if (currentlyLive) {
                if (revertOnIneligible) revert RefreshDoesNotExtendExpiry(currentExpiresAt, expiresAt);
                return;
            }
        }
        if (newAnchorId > type(uint64).max) revert AVACoreTypes.InvalidState(newAnchorId);
        p.anchorId = uint64(newAnchorId);
        p.expiresAt = expiresAt;
        emit ForeignEvidenceProofRefreshed(
            localAppId, evidenceCommitment, newAnchorId, currentAnchorId, expiresAt, msg.sender
        );
    }

    function _requireProofLive(bytes32 appId, uint256 evidenceId, bytes32 commitment, bool signalUnavailable)
        private
        view
    {
        StoredForeignEvidenceProof storage p = proofs[appId][commitment];
        uint256 anchorId = p.anchorId;
        if (anchorId == 0) {
            if (signalUnavailable && msg.sender != address(GOVERNANCE_KERNEL)) {
                revert AVACoreTypes.EvidenceUnavailable(evidenceId);
            }
            revert ForeignProofNotRegistered(appId, commitment);
        }
        (bool live, AVACrossKernelAnchor.ProofFailureReason reason) =
            _evaluateStoredProof(p, appId, commitment, anchorId, p.expiresAt);
        if (!live) {
            if (signalUnavailable) {
                revert AVACoreTypes.EvidenceUnavailable(evidenceId);
            }
            revert ForeignEvidenceNotLive(evidenceId, reason);
        }
    }

    function _validateDefaultExactSupport(RequestContext calldata request, Witness[] calldata witness) private view {
        if (
            request.requestId == 0 || request.appId == bytes32(0) || request.workflowKey == bytes32(0)
                || request.packageId == 0 || request.primaryRecognisedStateId == 0 || request.executor == address(0)
                || request.responseClass == bytes32(0) || request.parametersHash == bytes32(0)
                || request.burdenHash == bytes32(0) || request.validUntil <= block.timestamp || !request.exactCommitment
                || witness.length != 1
        ) {
            revert InvalidRequestPolicyContext(request.requestId);
        }
        Witness calldata source = witness[0];
        bytes32 expectedCommitment = AVAExtensionHelpers.requestCommitment(
            request.requestAllocation,
            request.appId,
            request.executor,
            request.responseClass,
            request.parametersHash,
            request.burdenHash,
            request.validUntil
        );
        if (
            source.recognisedStateId != request.primaryRecognisedStateId || source.transitionId == 0
                || source.governedObjectId == 0 || source.packageId != request.packageId
                || source.objectTypeKey == bytes32(0) || source.subjectId == bytes32(0) || source.evidenceReceiptId == 0
                || source.scope.claimHash != request.commitment || source.scope.useHash != request.responseClass
                || source.scope.burdenHash != request.burdenHash || request.commitment != expectedCommitment
        ) {
            revert InvalidRequestPolicyContext(request.requestId);
        }
    }

    function _isRequestCaller(address extension) private view returns (bool) {
        if (msg.sender == extension) return true;
        try IAVACrossKernelRequestSupportOwner(extension).SUPPORT() returns (address support) {
            return support != address(0) && msg.sender == support;
        } catch {
            return false;
        }
    }

    function _requirePinnedIdentity(address module, bytes32 expectedIdentity) private view {
        if (!_hasPinnedIdentity(module, expectedIdentity)) {
            revert InnerModuleIdentityMismatch(module);
        }
    }
}
