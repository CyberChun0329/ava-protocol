// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVAPrivacyRegistry} from "./AVAPrivacyRegistry.sol";

/// @notice Links each Core evidence receipt to a single encrypted resource and vice versa.
/// @dev The hash identifies the envelope. Checking its contents and encryption requires off-chain access.
contract AVAEvidenceResourceBinding {
    bytes32 public constant BIND_EVIDENCE = keccak256("ava.privacy.bind-evidence.v1");
    bytes32 public constant SHA256_ENCRYPTED_ENVELOPE = keccak256("sha256.encrypted-envelope.v1");

    struct Binding {
        uint256 evidenceId;
        bytes32 resourceId;
        bytes32 appId;
        bytes32 caseId;
        uint256 privacyPolicyId;
        bytes32 materialClass;
        bytes32 ciphertextHash;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 subjectId;
        uint256 disclosurePolicyId;
    }

    AVAPrivacyRegistry public immutable PRIVACY_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVAAuthorityMatrix private immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry private immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry private immutable RULE_PACKAGE_REGISTRY;
    mapping(uint256 => bytes32) private resourceByEvidence;
    mapping(bytes32 => uint256) public evidenceByResource;

    event EvidenceBound(
        uint256 indexed evidenceId,
        bytes32 indexed resourceId,
        bytes32 indexed caseId,
        uint256 privacyPolicyId,
        bytes32 authorityId
    );

    constructor(AVAPrivacyRegistry privacy_, AVAEvidenceRegistry evidence_) {
        if (!AVACoreTypes.hasContractCode(address(privacy_)) || !AVACoreTypes.hasContractCode(address(evidence_))) {
            revert AVACoreTypes.EmptyValue();
        }
        AVAAuthorityMatrix authorityMatrix = privacy_.AUTHORITY_MATRIX();
        if (address(authorityMatrix) != address(evidence_.AUTHORITY_MATRIX())) {
            revert AVACoreTypes.InvalidState(0);
        }
        PRIVACY_REGISTRY = privacy_;
        EVIDENCE_REGISTRY = evidence_;
        AUTHORITY_MATRIX = authorityMatrix;
        IDENTITY_REGISTRY = evidence_.IDENTITY_REGISTRY();
        RULE_PACKAGE_REGISTRY = evidence_.RULE_PACKAGE_REGISTRY();
    }

    struct BindingCache {
        bytes32 authorisedAppId;
        uint256 checkedPolicyId;
        bytes32 checkedPolicyApp;
    }

    function bindEvidence(uint256 evidenceId, bytes32 resourceId, bytes32 roleKey, bytes32 authorityId) external {
        BindingCache memory cache;
        _bindEvidence(evidenceId, resourceId, roleKey, authorityId, cache);
    }

    struct BindingInput {
        uint256 evidenceId;
        bytes32 resourceId;
    }

    /// @notice Binds two evidence receipts to distinct resources in the same case.
    function bindEvidencePair(bytes32 caseId, BindingInput[2] calldata input, bytes32 roleKey, bytes32 authorityId)
        external
    {
        BindingCache memory cache;
        for (uint256 i; i < 2;) {
            BindingInput calldata item = input[i];
            if (_bindEvidence(item.evidenceId, item.resourceId, roleKey, authorityId, cache) != caseId) {
                revert AVACoreTypes.InvalidState(item.evidenceId);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _bindEvidence(
        uint256 evidenceId,
        bytes32 resourceId,
        bytes32 roleKey,
        bytes32 authorityId,
        BindingCache memory cache
    ) private returns (bytes32 caseId) {
        if (evidenceId == 0 || resourceId == bytes32(0) || roleKey == bytes32(0) || authorityId == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        if (resourceByEvidence[evidenceId] != bytes32(0) || evidenceByResource[resourceId] != 0) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        AVACoreTypes.EvidenceRecord memory evidence = EVIDENCE_REGISTRY.getEvidence(evidenceId);
        if (evidence.appId != cache.authorisedAppId) {
            AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, evidence.appId, roleKey, BIND_EVIDENCE, authorityId);
            cache.authorisedAppId = evidence.appId;
        }
        (
            bytes32 appId,
            bytes32 boundCaseId,
            uint256 privacyPolicyId,
            ,
            bytes32 ciphertextHash,
            bool active
        ) = PRIVACY_REGISTRY.resourceContext(resourceId);
        bytes32 policyApp;
        bool policyActive;
        if (cache.checkedPolicyId != 0 && privacyPolicyId == cache.checkedPolicyId) {
            policyApp = cache.checkedPolicyApp;
            policyActive = true;
        } else {
            (policyApp, policyActive) = PRIVACY_REGISTRY.policyContext(privacyPolicyId);
            if (policyActive) {
                cache.checkedPolicyId = privacyPolicyId;
                cache.checkedPolicyApp = policyApp;
            }
        }
        // Review receipts are purpose-specific. Core checked the package scope of ordinary receipts at registration.
        if (
            appId != evidence.appId || policyApp != appId || !active || !policyActive
                || evidence.status != AVACoreTypes.EvidenceStatus.Active
                || evidence.evidenceTypeHash != SHA256_ENCRYPTED_ENVELOPE || evidence.commitment != ciphertextHash
                || keccak256(bytes(evidence.uri)) != keccak256(bytes(uriFor(resourceId)))
                || EVIDENCE_REGISTRY.reviewEvidenceRegistryById(evidenceId) != address(0)
        ) revert AVACoreTypes.InvalidState(evidenceId);
        resourceByEvidence[evidenceId] = resourceId;
        evidenceByResource[resourceId] = evidenceId;
        emit EvidenceBound(evidenceId, resourceId, boundCaseId, privacyPolicyId, authorityId);
        return boundCaseId;
    }

    /// @notice Returns the original binding even after the evidence or resource is retired.
    function requireBinding(uint256 evidenceId) public view returns (Binding memory binding) {
        (binding,) = _readBinding(evidenceId);
    }

    function _readBinding(uint256 evidenceId) private view returns (Binding memory binding, bool baseActive) {
        bytes32 resourceId = resourceByEvidence[evidenceId];
        if (resourceId == bytes32(0)) revert AVACoreTypes.UnknownReference(evidenceId);
        AVAEvidenceRegistry.EvidenceReference memory evidence = EVIDENCE_REGISTRY.getEvidenceReference(evidenceId);
        (
            bytes32 appId,
            bytes32 caseId,
            uint256 privacyPolicyId,
            bytes32 materialClass,
            bytes32 ciphertextHash,
            bool resourceActive
        ) = PRIVACY_REGISTRY.resourceContext(resourceId);
        binding = Binding({
            evidenceId: evidenceId,
            resourceId: resourceId,
            appId: appId,
            caseId: caseId,
            privacyPolicyId: privacyPolicyId,
            materialClass: materialClass,
            ciphertextHash: ciphertextHash,
            workflowKey: evidence.workflowKey,
            packageId: evidence.packageId,
            subjectId: evidence.subjectId,
            disclosurePolicyId: evidence.disclosurePolicyId
        });
        baseActive = resourceActive && evidence.status == AVACoreTypes.EvidenceStatus.Active;
    }

    /// @dev The binding is immutable. Availability flags describe the current state.
    function _bindingContext(uint256 evidenceId) private view returns (Binding memory binding, bool active) {
        bool baseActive;
        (binding, baseActive) = _readBinding(evidenceId);
        if (!baseActive) return (binding, false);
        (, active) = PRIVACY_REGISTRY.policyContext(binding.privacyPolicyId);
    }

    /// @notice Checks the original binding and current availability. The caller checks package policy.
    ///         Known unavailability returns false. Unknown IDs and read errors revert.
    function bindingStatus(uint256 evidenceId) external view returns (Binding memory binding, bool usable) {
        bool active;
        (binding, active) = _bindingContext(evidenceId);
        usable = _isUsable(binding, active);
    }

    function requireUsableBinding(uint256 evidenceId) external view returns (Binding memory binding) {
        bool active;
        (binding, active) = _bindingContext(evidenceId);
        if (!_isUsable(binding, active)) revert AVACoreTypes.EvidenceUnavailable(evidenceId);
    }

    function getBinding(uint256 evidenceId) external view returns (Binding memory) {
        return requireBinding(evidenceId);
    }

    /// @notice Returns the fields the gateway needs without calling back into Core evidence policy.
    function resourceBinding(bytes32 resourceId)
        external
        view
        returns (uint256 evidenceId, bytes32 workflowKey, uint256 packageId, uint256 disclosurePolicyId, bool usable)
    {
        evidenceId = evidenceByResource[resourceId];
        if (evidenceId == 0) return (0, bytes32(0), 0, 0, false);
        (Binding memory binding, bool active) = _bindingContext(evidenceId);
        return
            (evidenceId, binding.workflowKey, binding.packageId, binding.disclosurePolicyId, _isUsable(binding, active));
    }

    function uriFor(bytes32 resourceId) public pure returns (string memory) {
        bytes memory out = new bytes(79);
        bytes16 alphabet = "0123456789abcdef";
        assembly ("memory-safe") {
            let dst := add(out, 0x20)
            // "ava-private:v1:" (15 bytes, left-aligned)
            mstore(dst, 0x6176612d707269766174653a76313a0000000000000000000000000000000000)
            let hexDst := add(dst, 15)
            let val := resourceId
            for { let i := 64 } gt(i, 0) {} {
                i := sub(i, 1)
                mstore8(add(hexDst, i), byte(and(val, 0x0f), alphabet))
                val := shr(4, val)
            }
        }
        return string(out);
    }

    function _isUsable(Binding memory binding, bool active) private view returns (bool) {
        if (!active || !IDENTITY_REGISTRY.getSubjectContext(binding.subjectId).active) return false;
        RULE_PACKAGE_REGISTRY.getVerifiedPackageContext(binding.packageId);
        return true;
    }
}
