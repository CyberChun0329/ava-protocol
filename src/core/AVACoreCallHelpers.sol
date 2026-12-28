// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";
import {AVAIdentityRegistry} from "./AVAIdentityRegistry.sol";
import {IAVAEvidencePolicyModule} from "./interfaces/IAVACoreRuleModules.sol";

/// @notice Shared internal view call helpers for Core contracts so raw-ABI offsets live in one place.
library AVACoreCallHelpers {
    function isSubjectActive(AVAIdentityRegistry registry, bytes32 subjectId) internal view returns (bool active) {
        bytes4 sel = AVAIdentityRegistry.getSubjectContext.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), subjectId)
            if iszero(staticcall(gas(), registry, ptr, 0x24, ptr, 0xa0)) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0xa0)) { revert(0, 0) }
            active := iszero(iszero(mload(add(ptr, 0x80))))
        }
    }

    function getEvidenceValidationContext(
        AVAEvidenceRegistry registry,
        uint256 evidenceId,
        bool mapUnknownToInvalidState
    )
        internal
        view
        returns (
            bytes32 appId,
            bytes32 workflowKey,
            uint256 packageId,
            bytes32 evidenceTypeHash,
            bytes32 subjectId,
            uint256 disclosurePolicyId,
            AVACoreTypes.EvidenceStatus status,
            bool isCorrection,
            bool isReview
        )
    {
        bytes4 ctxSel = AVAEvidenceRegistry.getEvidenceValidationContext.selector;
        bytes4 unknownRefSel = AVACoreTypes.UnknownReference.selector;
        bytes4 invalidStateSel = AVACoreTypes.InvalidState.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ctxSel)
            mstore(add(ptr, 0x04), evidenceId)
            if iszero(staticcall(gas(), registry, ptr, 0x24, ptr, 0x120)) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                if mapUnknownToInvalidState {
                    if and(
                        eq(rsize, 0x24),
                        eq(and(mload(ptr), shl(224, 0xffffffff)), unknownRefSel)
                    ) {
                        mstore(0x00, invalidStateSel)
                        mstore(0x04, evidenceId)
                        revert(0x00, 0x24)
                    }
                }
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0x120)) { revert(0, 0) }
            appId := mload(ptr)
            workflowKey := mload(add(ptr, 0x20))
            packageId := mload(add(ptr, 0x40))
            evidenceTypeHash := mload(add(ptr, 0x60))
            subjectId := mload(add(ptr, 0x80))
            disclosurePolicyId := mload(add(ptr, 0xa0))
            status := mload(add(ptr, 0xc0))
            isCorrection := iszero(iszero(mload(add(ptr, 0xe0))))
            isReview := iszero(iszero(mload(add(ptr, 0x100))))
        }
    }

    function validateEvidenceUse(
        address evidencePolicy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 subjectId,
        uint256 evidenceId,
        bytes32 evidenceTypeHash,
        uint256 disclosurePolicyId
    ) internal view returns (bool ok) {
        bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes4 unknownSel = AVACoreTypes.UnknownReference.selector;
        bytes32 reqAction = AVACoreTypes.ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            if iszero(evidencePolicy) {
                mstore(0x00, unknownSel)
                mstore(0x04, packageId)
                revert(0x00, 0x24)
            }
            let ptr := mload(0x40)
            calldatacopy(ptr, calldatasize(), 0x1e4)
            mstore(ptr, evUseSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0x24), workflowKey)
            mstore(add(ptr, 0x44), packageId)
            mstore(add(ptr, 0x64), reqAction)
            mstore(add(ptr, 0x104), subjectId)
            mstore(add(ptr, 0x124), evidenceId)
            mstore(add(ptr, 0x144), evidenceTypeHash)
            mstore(add(ptr, 0x164), disclosurePolicyId)
            mstore(add(ptr, 0x184), activeStatus)
            ok := staticcall(gas(), evidencePolicy, ptr, 0x1e4, 0, 0)
        }
    }

    function requireUsableEvidenceUse(
        address evidencePolicy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 subjectId,
        uint256 evidenceId,
        bytes32 evidenceTypeHash,
        uint256 disclosurePolicyId
    ) internal view {
        if (
            !validateEvidenceUse(
                evidencePolicy,
                appId,
                workflowKey,
                packageId,
                subjectId,
                evidenceId,
                evidenceTypeHash,
                disclosurePolicyId
            )
        ) {
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
        }
    }

    function initEvidenceUseCallBuf() internal pure returns (bytes memory callBuf) {
        callBuf = new bytes(0x1e4);
        bytes4 sel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 actionKey = AVACoreTypes.ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let data := add(callBuf, 0x20)
            mstore(data, sel)
            mstore(add(data, 0x64), actionKey)
            mstore(add(data, 0x184), activeStatus)
        }
    }

    function revertUnlessUnavailable(uint256 evidenceId, bool catchUnavailable) internal pure {
        bytes4 unavailSel = AVACoreTypes.EvidenceUnavailable.selector;
        assembly ("memory-safe") {
            let rsize := returndatasize()
            let matched := 0
            if and(catchUnavailable, eq(rsize, 0x24)) {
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
