// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {IAVAEvidencePolicyModule} from "../../core/interfaces/IAVACoreRuleModules.sol";

/// @notice Shared internal helper for active evidence reference lookup and policy-use validation.
library AVAEvidenceUseHelper {
    bytes32 private constant ACTION_REQUIRE_USABLE_EVIDENCE = keccak256("ava.core.require-usable-evidence.v1");

    function fetchAndValidateActiveEvidence(
        AVAEvidenceRegistry evidenceRegistry,
        address evidencePolicy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        uint256 evidenceId,
        bool allowCorrection
    ) internal view returns (bytes32 evSubjectId, uint256 evDisclosureId) {
        address evReg = address(evidenceRegistry);
        bytes4 ctxSel = AVAEvidenceRegistry.getEvidenceValidationContext.selector;
        bytes4 unknownSel = AVACoreTypes.UnknownReference.selector;
        bytes4 invalidSel = AVACoreTypes.InvalidState.selector;
        bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 reqAction = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        uint256 flagOffset = allowCorrection ? 0x100 : 0xe0;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ctxSel)
            mstore(add(ptr, 0x04), evidenceId)
            if iszero(staticcall(gas(), evReg, ptr, 0x24, ptr, 0x120)) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                if and(eq(rsize, 0x24), eq(and(mload(ptr), shl(224, 0xffffffff)), unknownSel)) {
                    mstore(ptr, invalidSel)
                    mstore(add(ptr, 0x04), evidenceId)
                    revert(ptr, 0x24)
                }
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0x120)) { revert(0, 0) }
            if or(
                or(
                    or(xor(mload(add(ptr, 0xc0)), activeStatus), xor(mload(add(ptr, 0x40)), packageId)),
                    or(xor(mload(ptr), appId), xor(mload(add(ptr, 0x20)), workflowKey))
                ),
                mload(add(ptr, flagOffset))
            ) {
                mstore(ptr, invalidSel)
                mstore(add(ptr, 0x04), evidenceId)
                revert(ptr, 0x24)
            }
            if iszero(evidencePolicy) {
                mstore(ptr, unknownSel)
                mstore(add(ptr, 0x04), packageId)
                revert(ptr, 0x24)
            }
            if iszero(extcodesize(evidencePolicy)) { revert(0, 0) }
            let evTypeHash := mload(add(ptr, 0x60))
            evSubjectId := mload(add(ptr, 0x80))
            evDisclosureId := mload(add(ptr, 0xa0))
            mstore(ptr, evUseSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0x24), workflowKey)
            mstore(add(ptr, 0x44), packageId)
            mstore(add(ptr, 0x64), reqAction)
            mstore(add(ptr, 0x84), 0)
            mstore(add(ptr, 0xa4), 0)
            mstore(add(ptr, 0xc4), 0)
            mstore(add(ptr, 0xe4), 0)
            mstore(add(ptr, 0x104), evSubjectId)
            mstore(add(ptr, 0x124), evidenceId)
            mstore(add(ptr, 0x144), evTypeHash)
            mstore(add(ptr, 0x164), evDisclosureId)
            mstore(add(ptr, 0x184), activeStatus)
            mstore(add(ptr, 0x1a4), 0)
            mstore(add(ptr, 0x1c4), 0)
            if iszero(staticcall(gas(), evidencePolicy, ptr, 0x1e4, 0, 0)) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
        }
    }

    function fetchActiveEvidenceTypeAndDisclosure(
        AVAEvidenceRegistry evidenceRegistry,
        uint256 evidenceId,
        bytes32 expectedAppId,
        bytes32 expectedWorkflowKey,
        uint256 expectedPackageId,
        bytes32 expectedSubjectId
    ) internal view returns (bool active, bytes32 evTypeHash, uint256 evDisclosureId) {
        address evReg = address(evidenceRegistry);
        bytes4 ctxSel = AVAEvidenceRegistry.getEvidenceValidationContext.selector;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ctxSel)
            mstore(add(ptr, 0x04), evidenceId)
            if iszero(staticcall(gas(), evReg, ptr, 0x24, ptr, 0x120)) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0x120)) { revert(0, 0) }
            if iszero(
                or(
                    or(
                        or(xor(mload(add(ptr, 0xc0)), activeStatus), xor(mload(add(ptr, 0x40)), expectedPackageId)),
                        mload(add(ptr, 0xe0))
                    ),
                    or(
                        or(xor(mload(ptr), expectedAppId), xor(mload(add(ptr, 0x20)), expectedWorkflowKey)),
                        xor(mload(add(ptr, 0x80)), expectedSubjectId)
                    )
                )
            ) {
                active := 1
                evTypeHash := mload(add(ptr, 0x60))
                evDisclosureId := mload(add(ptr, 0xa0))
            }
        }
    }

    function initEvidenceUseCallBuf() internal pure returns (bytes memory callBuf) {
        callBuf = new bytes(0x1e4);
        bytes4 sel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 actionKey = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let data := add(callBuf, 0x20)
            mstore(data, sel)
            mstore(add(data, 0x64), actionKey)
            mstore(add(data, 0x184), activeStatus)
        }
    }

    function isEvidencePolicyAvailable(
        address policy,
        bytes memory callBuf,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 subjectId,
        uint256 evidenceId,
        bytes32 evidenceTypeHash,
        uint256 disclosurePolicyId
    ) internal view returns (bool available) {
        bytes4 unavailSel = AVACoreTypes.EvidenceUnavailable.selector;
        assembly ("memory-safe") {
            if iszero(extcodesize(policy)) { revert(0, 0) }
            let data := add(callBuf, 0x20)
            mstore(add(data, 0x04), appId)
            mstore(add(data, 0x24), workflowKey)
            mstore(add(data, 0x44), packageId)
            mstore(add(data, 0x104), subjectId)
            mstore(add(data, 0x124), evidenceId)
            mstore(add(data, 0x144), evidenceTypeHash)
            mstore(add(data, 0x164), disclosurePolicyId)
            let ok := staticcall(gas(), policy, data, 0x1e4, 0, 0)
            if ok {
                available := 1
            }
            if iszero(ok) {
                let rsize := returndatasize()
                let matched := 0
                if eq(rsize, 0x24) {
                    returndatacopy(0x00, 0, 0x24)
                    if and(
                        eq(and(mload(0x00), shl(224, 0xffffffff)), unavailSel),
                        eq(mload(0x04), evidenceId)
                    ) {
                        matched := 1
                    }
                }
                if iszero(matched) {
                    let ptr := mload(0x40)
                    returndatacopy(ptr, 0, rsize)
                    revert(ptr, rsize)
                }
            }
        }
    }
}
