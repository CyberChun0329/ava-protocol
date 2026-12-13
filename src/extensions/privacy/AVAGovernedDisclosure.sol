// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";
import {AVAPrivacyRegistry} from "./AVAPrivacyRegistry.sol";
import {AVAEvidenceResourceBinding} from "./AVAEvidenceResourceBinding.sol";

/// @notice Executes an Allocation once to grant time-limited access.
/// @dev The custodian checks the grant again before delivery. Finalising a correction to the
///      request invalidates the grant for future reads. Further access needs a new Allocation.
contract AVAGovernedDisclosure {
    bytes32 private constant PARAMETERS_DOMAIN = keccak256("ava.protected-disclosure.parameters.v1");
    bytes32 private constant DECISION_DOMAIN = keccak256("ava.protected-disclosure.allocation.v1");
    bytes32 private constant EFFECT_DOMAIN = keccak256("ava.protected-disclosure.access-authorized.v1");

    struct DisclosureParameters {
        bytes32 resourceId;
        bytes32 persona;
        bytes32 readerRole;
        bytes32 purpose;
        uint64 expiresAt;
        uint256 membershipGeneration;
        uint256 grantRevision;
    }

    struct Receipt {
        uint256 requestId;
        uint256 recognisedStateId;
        uint256 recognisedStateTransitionId;
        uint256 packageId;
        uint256 evidenceReceiptId;
        uint256 targetEvidenceId;
        DisclosureParameters parameters;
        bytes32 parametersHash;
        address allocator;
        bytes32 allocatorRoleKey;
        bytes32 allocatorAuthorityId;
        bytes32 decisionHash;
        bytes32 effectHash;
        uint256 resolutionHead;
        uint64 grantedAt;
    }

    struct StoredReceipt {
        uint48 targetEvidenceId;
        uint48 resolutionHead;
        uint48 paramMembershipGeneration;
        uint48 paramGrantRevision;
        uint64 paramExpiresAt;
        bytes32 paramResourceId;
        bytes32 paramPersona;
        bytes32 paramReaderRole;
        bytes32 paramPurpose;
        bytes32 effectHash;
    }

    AVARequestAllocation public immutable REQUEST_ALLOCATION;
    AVAPrivacyRegistry public immutable PRIVACY_REGISTRY;
    AVAEvidenceResourceBinding public immutable EVIDENCE_BINDINGS;
    AVAGovernanceKernel private immutable GOVERNANCE_KERNEL;
    AVAEvidenceRegistry private immutable EVIDENCE_REGISTRY;
    AVAIdentityRegistry private immutable IDENTITY_REGISTRY;
    bytes32 public immutable APP_ID;
    bytes32 public immutable WORKFLOW_KEY;
    bytes32 public immutable OBJECT_TYPE;
    bytes32 public immutable RESPONSE_CLASS;
    bytes32 public immutable BURDEN_HASH;
    mapping(uint256 => StoredReceipt) private receipts;

    event DisclosureAuthorized(uint256 indexed requestId, bytes32 indexed resourceId, bytes32 effectHash);

    constructor(
        AVAPrivacyRegistry privacy,
        AVARequestAllocation allocation,
        AVAEvidenceResourceBinding bindings,
        bytes32 appId,
        bytes32 workflowKey,
        bytes32 objectTypeKey,
        bytes32 responseClass,
        bytes32 burdenHash
    ) {
        if (
            !AVACoreTypes.hasContractCode(address(privacy)) || !AVACoreTypes.hasContractCode(address(allocation))
                || !AVACoreTypes.hasContractCode(address(bindings)) || appId == bytes32(0) || workflowKey == bytes32(0)
                || objectTypeKey == bytes32(0) || responseClass == bytes32(0) || burdenHash == bytes32(0)
        ) revert AVACoreTypes.EmptyValue();
        AVAEvidenceRegistry evidenceRegistry = bindings.EVIDENCE_REGISTRY();
        if (
            address(privacy.AUTHORITY_MATRIX()) != address(allocation.AUTHORITY_MATRIX())
                || address(bindings.PRIVACY_REGISTRY()) != address(privacy)
                || address(evidenceRegistry) != address(allocation.EVIDENCE_REGISTRY())
        ) revert AVACoreTypes.InvalidState(0);
        PRIVACY_REGISTRY = privacy;
        REQUEST_ALLOCATION = allocation;
        EVIDENCE_BINDINGS = bindings;
        GOVERNANCE_KERNEL = allocation.GOVERNANCE_KERNEL();
        EVIDENCE_REGISTRY = evidenceRegistry;
        IDENTITY_REGISTRY = evidenceRegistry.IDENTITY_REGISTRY();
        APP_ID = appId;
        WORKFLOW_KEY = workflowKey;
        OBJECT_TYPE = objectTypeKey;
        RESPONSE_CLASS = responseClass;
        BURDEN_HASH = burdenHash;
    }

    /// @dev The Core commitment additionally binds this hash to chain, Allocation host and executor.
    function parametersHash(DisclosureParameters memory parameters) public pure returns (bytes32) {
        return _parametersHash(
            parameters.resourceId,
            parameters.persona,
            parameters.readerRole,
            parameters.purpose,
            parameters.expiresAt,
            parameters.membershipGeneration,
            parameters.grantRevision
        );
    }

    function _parametersHash(
        bytes32 resourceId,
        bytes32 persona,
        bytes32 readerRole,
        bytes32 purpose,
        uint64 expiresAt,
        uint256 membershipGeneration,
        uint256 grantRevision
    ) private pure returns (bytes32 hash) {
        bytes32 domain = PARAMETERS_DOMAIN;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), resourceId)
            mstore(add(ptr, 0x40), persona)
            mstore(add(ptr, 0x60), readerRole)
            mstore(add(ptr, 0x80), purpose)
            mstore(add(ptr, 0xa0), and(expiresAt, 0xffffffffffffffff))
            mstore(add(ptr, 0xc0), membershipGeneration)
            mstore(add(ptr, 0xe0), grantRevision)
            hash := keccak256(ptr, 0x100)
        }
    }

    function _decisionHash(uint256 requestId, AVARequestAllocation.RequestRecord memory request, bytes32 hash)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                DECISION_DOMAIN,
                block.chainid,
                address(REQUEST_ALLOCATION),
                requestId,
                request.recognisedStateTransitionId,
                request.allocator,
                request.allocatorRoleKey,
                request.allocatorAuthorityId,
                request.approvedAt,
                hash,
                BURDEN_HASH
            )
        );
    }

    /// @notice Anyone can submit the approved instruction. The Allocation determines who receives access.
    function executeDisclosure(uint256 requestId, DisclosureParameters calldata parameters)
        external
        returns (bytes32 effectHash)
    {
        if (
            parameters.resourceId == bytes32(0) || parameters.persona == bytes32(0)
                || parameters.readerRole == bytes32(0) || parameters.purpose == bytes32(0)
                || parameters.expiresAt <= block.timestamp || parameters.membershipGeneration == 0
                || receipts[requestId].targetEvidenceId != 0
        ) revert AVACoreTypes.InvalidState(requestId);
        AVARequestAllocation.RequestRecord memory request = REQUEST_ALLOCATION.getRequest(requestId);
        // Limit the lease to the support deadline so the custodian can enforce it even if block time stalls.
        if (parameters.expiresAt > request.input.validUntil) revert AVACoreTypes.InvalidState(requestId);
        bytes32 hash = _parametersHash(
            parameters.resourceId,
            parameters.persona,
            parameters.readerRole,
            parameters.purpose,
            parameters.expiresAt,
            parameters.membershipGeneration,
            parameters.grantRevision
        );
        _requireRequestScope(request, hash);
        uint256 targetEvidenceId = _requireBoundEvidence(request, parameters.resourceId);
        REQUEST_ALLOCATION.consume(requestId, RESPONSE_CLASS, hash, msg.sender);
        PRIVACY_REGISTRY.grantAllocatedAccess(
            requestId,
            parameters.resourceId,
            parameters.persona,
            parameters.readerRole,
            parameters.purpose,
            parameters.expiresAt,
            parameters.membershipGeneration,
            parameters.grantRevision
        );
        bytes32 decisionHash = _decisionHash(requestId, request, hash);
        uint256 resolutionHead = REQUEST_ALLOCATION.lastResolutionIdByRequest(requestId);
        effectHash = keccak256(
            abi.encode(
                EFFECT_DOMAIN,
                block.chainid,
                address(this),
                requestId,
                request.recognisedStateTransitionId,
                request.packageId,
                request.evidenceReceiptId,
                targetEvidenceId,
                hash,
                decisionHash,
                resolutionHead,
                block.timestamp
            )
        );
        if (
            (targetEvidenceId | resolutionHead | parameters.membershipGeneration | parameters.grantRevision)
                > type(uint48).max
        ) revert AVACoreTypes.InvalidState(requestId);
        StoredReceipt storage stored = receipts[requestId];
        stored.targetEvidenceId = uint48(targetEvidenceId);
        stored.resolutionHead = uint48(resolutionHead);
        stored.paramMembershipGeneration = uint48(parameters.membershipGeneration);
        stored.paramGrantRevision = uint48(parameters.grantRevision);
        stored.paramExpiresAt = parameters.expiresAt;
        stored.paramResourceId = parameters.resourceId;
        stored.paramPersona = parameters.persona;
        stored.paramReaderRole = parameters.readerRole;
        stored.paramPurpose = parameters.purpose;
        stored.effectHash = effectHash;
        REQUEST_ALLOCATION.complete(requestId, effectHash);
        emit DisclosureAuthorized(requestId, parameters.resourceId, effectHash);
    }

    function getReceipt(uint256 requestId) external view returns (Receipt memory) {
        StoredReceipt storage r = receipts[requestId];
        uint256 targetEvidenceId = r.targetEvidenceId;
        if (targetEvidenceId == 0) revert AVACoreTypes.UnknownReference(requestId);
        uint256 resolutionHead = r.resolutionHead;
        DisclosureParameters memory params = DisclosureParameters({
            resourceId: r.paramResourceId,
            persona: r.paramPersona,
            readerRole: r.paramReaderRole,
            purpose: r.paramPurpose,
            expiresAt: r.paramExpiresAt,
            membershipGeneration: r.paramMembershipGeneration,
            grantRevision: r.paramGrantRevision
        });
        bytes32 storedEffectHash = r.effectHash;
        AVARequestAllocation.RequestRecord memory request = REQUEST_ALLOCATION.getRequest(requestId);
        bytes32 hash = parametersHash(params);
        bytes32 decisionHash = _decisionHash(requestId, request, hash);
        return Receipt({
            requestId: requestId,
            recognisedStateId: request.input.recognisedStateId,
            recognisedStateTransitionId: request.recognisedStateTransitionId,
            packageId: request.packageId,
            evidenceReceiptId: request.evidenceReceiptId,
            targetEvidenceId: targetEvidenceId,
            parameters: params,
            parametersHash: hash,
            allocator: request.allocator,
            allocatorRoleKey: request.allocatorRoleKey,
            allocatorAuthorityId: request.allocatorAuthorityId,
            decisionHash: decisionHash,
            effectHash: storedEffectHash,
            resolutionHead: resolutionHead,
            grantedAt: request.completedAt
        });
    }

    function grantEffectHash(uint256 requestId) external view returns (bytes32) {
        return receipts[requestId].effectHash;
    }

    /// @notice Checks whether the recorded grant still has support. The registry checks reader eligibility separately.
    /// @dev Restoring the source creates a new transition. It cannot reactivate the old grant.
    function isGrantCurrent(uint256 requestId) external view returns (bool) {
        StoredReceipt storage receipt = receipts[requestId];
        uint256 targetEvidenceId = receipt.targetEvidenceId;
        if (targetEvidenceId == 0 || block.timestamp >= receipt.paramExpiresAt) return false;
        uint256 resolutionHead = receipt.resolutionHead;
        AVARequestAllocation.RequestRecord memory request = REQUEST_ALLOCATION.getRequest(requestId);
        if (
            !request.completed || request.cancelled || request.effectHash != receipt.effectHash
                || REQUEST_ALLOCATION.lastResolutionIdByRequest(requestId) != resolutionHead
        ) return false;
        try REQUEST_ALLOCATION.validateCurrentSupport(requestId) returns (bytes32) {}
        catch {
            return false;
        }
        bytes32 resourceId = receipt.paramResourceId;
        try EVIDENCE_BINDINGS.evidenceByResource(resourceId) returns (uint256 boundEvidenceId) {
            if (boundEvidenceId != targetEvidenceId) return false;
        } catch {
            return false;
        }
        bytes32 targetCaseId;
        uint256 targetPolicyId;
        try PRIVACY_REGISTRY.resourceContext(resourceId) returns (
            bytes32 targetAppId, bytes32 caseId, uint256 policyId, bytes32, bytes32, bool targetResourceActive
        ) {
            if (targetAppId != APP_ID || !targetResourceActive) return false;
            targetCaseId = caseId;
            targetPolicyId = policyId;
        } catch {
            return false;
        }
        try PRIVACY_REGISTRY.policyContext(targetPolicyId) returns (bytes32, bool policyActive) {
            if (!policyActive) return false;
        } catch {
            return false;
        }
        AVAEvidenceRegistry.EvidenceReference memory targetEv;
        try EVIDENCE_REGISTRY.getEvidenceReference(targetEvidenceId) returns (
            AVAEvidenceRegistry.EvidenceReference memory ev
        ) {
            targetEv = ev;
        } catch {
            return false;
        }
        // When the target is the support receipt, validateCurrentSupport has already checked its availability.
        uint256 supportEvidenceId = request.evidenceReceiptId;
        if (targetEvidenceId == supportEvidenceId) {
            return targetEv.workflowKey == WORKFLOW_KEY && targetEv.packageId == request.packageId
                && targetEv.subjectId == request.subjectId;
        }
        if (targetEv.status != AVACoreTypes.EvidenceStatus.Active) return false;
        try EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(targetEvidenceId, targetEv.packageId) returns (
            bool qualified
        ) {
            if (!qualified) return false;
        } catch {
            return false;
        }
        // The request and target are current. Check that the separate support resource is still active
        // and belongs to this case and policy.
        try EVIDENCE_BINDINGS.requireBinding(supportEvidenceId) returns (
            AVAEvidenceResourceBinding.Binding memory support
        ) {
            if (
                support.appId != APP_ID || support.caseId != targetCaseId
                    || support.privacyPolicyId != targetPolicyId || support.workflowKey != WORKFLOW_KEY
                    || support.packageId != request.packageId || support.subjectId != request.subjectId
            ) return false;
            try PRIVACY_REGISTRY.resourceContext(support.resourceId) returns (
                bytes32, bytes32, uint256, bytes32, bytes32, bool resourceActive
            ) {
                return resourceActive;
            } catch {
                return false;
            }
        } catch {
            return false;
        }
    }

    function _requireRequestScope(AVARequestAllocation.RequestRecord memory request, bytes32 hash) private view {
        if (
            request.appId != APP_ID || request.workflowKey != WORKFLOW_KEY || request.input.executor != address(this)
                || request.input.responseClass != RESPONSE_CLASS || request.input.burdenHash != BURDEN_HASH
                || request.input.parametersHash != hash
        ) revert AVACoreTypes.InvalidState(request.id);
        (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(request.input.recognisedStateId);
        if (GOVERNANCE_KERNEL.getGovernedObjectReference(stateWord & 0xffffffffff).objectTypeKey != OBJECT_TYPE) {
            revert AVACoreTypes.InvalidState(request.id);
        }
    }

    function _requireBoundEvidence(AVARequestAllocation.RequestRecord memory request, bytes32 resourceId)
        private
        view
        returns (uint256)
    {
        uint256 evidenceId = EVIDENCE_BINDINGS.evidenceByResource(resourceId);
        if (evidenceId == 0) revert AVACoreTypes.UnknownReference(0);
        (bytes32 targetAppId, bytes32 targetCaseId, uint256 targetPolicyId,,, bool targetResourceActive) =
            PRIVACY_REGISTRY.resourceContext(resourceId);
        if (!targetResourceActive) revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        AVAEvidenceRegistry.EvidenceReference memory targetEv = EVIDENCE_REGISTRY.getEvidenceReference(evidenceId);
        if (targetEv.status != AVACoreTypes.EvidenceStatus.Active) {
            revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        }
        (, bool policyActive) = PRIVACY_REGISTRY.policyContext(targetPolicyId);
        if (!policyActive) revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        if (!IDENTITY_REGISTRY.getSubjectContext(targetEv.subjectId).active) {
            revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        }
        bool shared = evidenceId == request.evidenceReceiptId;
        if (shared) {
            if (
                targetAppId != APP_ID || targetEv.workflowKey != WORKFLOW_KEY
                    || targetEv.packageId != request.packageId || targetEv.subjectId != request.subjectId
            ) revert AVACoreTypes.InvalidState(request.id);
            return evidenceId;
        }
        AVAEvidenceResourceBinding.Binding memory support =
            _requireActiveBinding(request.evidenceReceiptId, targetPolicyId, targetEv.subjectId);
        if (
            targetAppId != APP_ID || support.appId != APP_ID || support.caseId != targetCaseId
                || support.workflowKey != WORKFLOW_KEY || support.packageId != request.packageId
                || support.subjectId != request.subjectId
        ) revert AVACoreTypes.InvalidState(request.id);
        // A target may be available for correction without qualifying as ordinary support.
        // Check the target under its own package. consume checks the evidence supporting the request.
        if (!EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(evidenceId, targetEv.packageId)) {
            revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        }
        return evidenceId;
    }

    /// @dev Use the same availability errors as requireUsableBinding. The caller checks the target package,
    ///      and consume checks the support package.
    function _requireActiveBinding(uint256 evidenceId, uint256 verifiedPolicyId, bytes32 verifiedSubjectId)
        private
        view
        returns (AVAEvidenceResourceBinding.Binding memory binding)
    {
        binding = EVIDENCE_BINDINGS.requireBinding(evidenceId);
        (,,,,, bool resourceActive) = PRIVACY_REGISTRY.resourceContext(binding.resourceId);
        if (!resourceActive || EVIDENCE_REGISTRY.getEvidenceReference(evidenceId).status != AVACoreTypes.EvidenceStatus.Active) {
            revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        }
        if (binding.privacyPolicyId != verifiedPolicyId) {
            (, bool policyActive) = PRIVACY_REGISTRY.policyContext(binding.privacyPolicyId);
            if (!policyActive) revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        }
        if (binding.subjectId != verifiedSubjectId && !IDENTITY_REGISTRY.getSubjectContext(binding.subjectId).active) {
            revert AVACoreTypes.EvidenceUnavailable(evidenceId);
        }
    }
}
