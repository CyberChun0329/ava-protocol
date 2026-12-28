// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {IAVAApplicationModule} from "../../interfaces/IAVAApplicationModule.sol";
import {AVAEvidenceUseHelper} from "../shared/AVAEvidenceUseHelper.sol";
import {AVAConfidentialEvidencePolicy} from "./AVAConfidentialEvidencePolicy.sol";
import {AVAEvidenceResourceBinding} from "./AVAEvidenceResourceBinding.sol";
import {AVAPrivacyRegistry} from "./AVAPrivacyRegistry.sol";

/// @notice Checks the link between a Core evidence receipt and its private resource on each use.
contract AVABoundConfidentialEvidencePolicy is AVAConfidentialEvidencePolicy {
    AVAEvidenceResourceBinding public immutable BINDINGS;
    AVAEvidenceRegistry private immutable EVIDENCE_REGISTRY;
    AVAPrivacyRegistry private immutable PRIVACY_REGISTRY;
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
        AVAPrivacyRegistry privacyRegistry = bindings_.PRIVACY_REGISTRY();
        (bytes32 policyApp,) = privacyRegistry.policyContext(privacyPolicyId_);
        if (policyApp != appId_) revert AVACoreTypes.CrossApplicationReference(appId_, policyApp);
        BINDINGS = bindings_;
        EVIDENCE_REGISTRY = bindings_.EVIDENCE_REGISTRY();
        PRIVACY_REGISTRY = privacyRegistry;
        PRIVACY_POLICY_ID = privacyPolicyId_;
        BOUND_MODULE_CONFIG_HASH = keccak256(abi.encode(super._moduleConfigurationHash(), bindings_, privacyPolicyId_));
    }

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata context) public view override {
        super.validateEvidenceUse(context);
        bool current = context.actionKey == AVAEvidenceUseHelper.ACTION_REQUIRE_USABLE_EVIDENCE;
        _requireContext(context.evidenceId, context.packageId, context.subjectId, current);
        if (current && context.evidenceStatus != AVACoreTypes.EvidenceStatus.Active) {
            revert AVACoreTypes.EvidenceUnavailable(context.evidenceId);
        }
    }

    function validateDisclosure(DisclosureContext calldata context) public view override {
        super.validateDisclosure(context);
        // The registry assigns the ID after admission. Bind the resource before the first use.
        if (context.evidenceId != 0) {
            _requireContext(
                context.evidenceId,
                context.packageId,
                context.subjectId,
                context.actionKey == AVAEvidenceUseHelper.ACTION_REQUIRE_USABLE_EVIDENCE
            );
        }
    }

    function _requireContext(uint256 evidenceId, uint256 packageId, bytes32 subjectId, bool current) private view {
        address bindings = address(BINDINGS);
        address privacyRegistry = address(PRIVACY_REGISTRY);
        bool useFastPath =
            current && msg.sig == this.validateEvidenceUse.selector && msg.sender == address(EVIDENCE_REGISTRY);
        bool useBindingStatus = current && !useFastPath;
        bytes4 bindSel = useBindingStatus
            ? AVAEvidenceResourceBinding.bindingStatus.selector
            : AVAEvidenceResourceBinding.requireBinding.selector;
        bytes4 resSel = AVAPrivacyRegistry.resourceContext.selector;
        bytes4 polSel = AVAPrivacyRegistry.policyContext.selector;
        bytes32 expectedApp = EXPECTED_APP;
        bytes32 expectedWorkflow = WORKFLOW_KEY;
        uint256 expectedDisclosure = DISCLOSURE_POLICY_ID;
        uint256 expectedPrivacy = PRIVACY_POLICY_ID;
        bool scopeMatch;
        bool usable;
        assembly ("memory-safe") {
            function callFlag(target, sel, arg, retLen, flagOff, p) -> active {
                mstore(p, sel)
                mstore(add(p, 4), arg)
                if iszero(staticcall(gas(), target, p, 0x24, p, retLen)) {
                    returndatacopy(p, 0, returndatasize())
                    revert(p, returndatasize())
                }
                if lt(returndatasize(), retLen) { revert(0, 0) }
                active := mload(add(p, flagOff))
                if gt(active, 1) { revert(0, 0) }
            }
            let ptr := mload(0x40)
            let bindRetLen := add(0x160, mul(useBindingStatus, 0x20))
            mstore(ptr, bindSel)
            mstore(add(ptr, 4), evidenceId)
            if iszero(staticcall(gas(), bindings, ptr, 0x24, ptr, bindRetLen)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), bindRetLen) { revert(0, 0) }
            // Binding ABI layout: 0x20=resourceId, 0x40=appId, 0x80=privacyPolicyId,
            // 0xe0=workflowKey, 0x100=packageId, 0x120=subjectId, 0x140=disclosurePolicyId;
            // 0x160=usable (when useBindingStatus).
            let resourceId := mload(add(ptr, 0x20))
            scopeMatch := and(
                and(
                    and(eq(mload(add(ptr, 0x40)), expectedApp), eq(mload(add(ptr, 0xe0)), expectedWorkflow)),
                    and(eq(mload(add(ptr, 0x100)), packageId), eq(mload(add(ptr, 0x120)), subjectId))
                ),
                and(eq(mload(add(ptr, 0x140)), expectedDisclosure), eq(mload(add(ptr, 0x80)), expectedPrivacy))
            )
            if and(scopeMatch, current) {
                switch useFastPath
                case 1 {
                    if callFlag(privacyRegistry, resSel, resourceId, 0xc0, 0xa0, ptr) {
                        usable := callFlag(privacyRegistry, polSel, expectedPrivacy, 0x40, 0x20, ptr)
                    }
                }
                default {
                    let rawUsable := mload(add(ptr, 0x160))
                    if gt(rawUsable, 1) { revert(0, 0) }
                    usable := rawUsable
                }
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
