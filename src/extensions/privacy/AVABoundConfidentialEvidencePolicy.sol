// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {IAVAApplicationModule} from "../../interfaces/IAVAApplicationModule.sol";
import {AVAConfidentialEvidencePolicy} from "./AVAConfidentialEvidencePolicy.sol";
import {AVAEvidenceResourceBinding} from "./AVAEvidenceResourceBinding.sol";

/// @notice Checks the link between a Core evidence receipt and its private resource on each use.
contract AVABoundConfidentialEvidencePolicy is AVAConfidentialEvidencePolicy {
    bytes32 private constant ACTION_REQUIRE_USABLE_EVIDENCE = keccak256("ava.core.require-usable-evidence.v1");
    AVAEvidenceResourceBinding public immutable BINDINGS;
    uint256 public immutable PRIVACY_POLICY_ID;
    bytes32 private immutable BOUND_MODULE_CONFIG_HASH;

    constructor(
        bytes32 appId_,
        bytes32 workflowKey_,
        uint256 disclosurePolicyId_,
        AVAEvidenceResourceBinding bindings_,
        uint256 privacyPolicyId_
    ) AVAConfidentialEvidencePolicy(appId_, workflowKey_, disclosurePolicyId_) {
        if (!AVACoreTypes.hasContractCode(address(bindings_)) || privacyPolicyId_ == 0) {
            revert AVACoreTypes.EmptyValue();
        }
        (bytes32 policyApp,) = bindings_.PRIVACY_REGISTRY().policyContext(privacyPolicyId_);
        if (policyApp != appId_) revert AVACoreTypes.CrossApplicationReference(appId_, policyApp);
        BINDINGS = bindings_;
        PRIVACY_POLICY_ID = privacyPolicyId_;
        BOUND_MODULE_CONFIG_HASH = keccak256(abi.encode(super._moduleConfigurationHash(), bindings_, privacyPolicyId_));
    }

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata context) public view override {
        super.validateEvidenceUse(context);
        _requireContext(
            context.evidenceId,
            context.packageId,
            context.subjectId,
            context.actionKey == ACTION_REQUIRE_USABLE_EVIDENCE
        );
    }

    function validateDisclosure(DisclosureContext calldata context) public view override {
        super.validateDisclosure(context);
        // The registry assigns the ID after admission. Bind the resource before the first use.
        if (context.evidenceId != 0) {
            _requireContext(
                context.evidenceId,
                context.packageId,
                context.subjectId,
                context.actionKey == ACTION_REQUIRE_USABLE_EVIDENCE
            );
        }
    }

    function _requireContext(uint256 evidenceId, uint256 packageId, bytes32 subjectId, bool current) private view {
        address bindings = address(BINDINGS);
        bytes4 selector = current
            ? AVAEvidenceResourceBinding.bindingStatus.selector
            : AVAEvidenceResourceBinding.requireBinding.selector;
        bytes32 expectedApp = EXPECTED_APP;
        bytes32 expectedWorkflow = WORKFLOW_KEY;
        uint256 expectedDisclosure = DISCLOSURE_POLICY_ID;
        uint256 expectedPrivacy = PRIVACY_POLICY_ID;
        bool scopeMatch;
        bool usable;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, selector)
            mstore(add(ptr, 4), evidenceId)
            if iszero(staticcall(gas(), bindings, ptr, 0x24, ptr, 0x180)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), add(0x160, mul(current, 0x20))) { revert(0, 0) }
            // Binding ABI layout: 0x40=appId, 0x80=privacyPolicyId, 0xe0=workflowKey,
            // 0x100=packageId, 0x120=subjectId, 0x140=disclosurePolicyId; 0x160=usable (when current).
            scopeMatch := and(
                and(
                    and(eq(mload(add(ptr, 0x40)), expectedApp), eq(mload(add(ptr, 0xe0)), expectedWorkflow)),
                    and(eq(mload(add(ptr, 0x100)), packageId), eq(mload(add(ptr, 0x120)), subjectId))
                ),
                and(eq(mload(add(ptr, 0x140)), expectedDisclosure), eq(mload(add(ptr, 0x80)), expectedPrivacy))
            )
            if current {
                let rawUsable := mload(add(ptr, 0x160))
                if gt(rawUsable, 1) { revert(0, 0) }
                usable := rawUsable
            }
        }
        if (!scopeMatch) revert AVACoreTypes.InvalidState(evidenceId);
        // Check scope first. A mismatched binding is invalid even if the resource has been retired.
        if (current && !usable) revert AVACoreTypes.EvidenceUnavailable(evidenceId);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return BOUND_MODULE_CONFIG_HASH;
    }
}
