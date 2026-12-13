// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {IAVAEvidencePolicyModule} from "../../core/interfaces/IAVACoreRuleModules.sol";

/// @notice Shared internal helper for active evidence reference lookup and policy-use validation.
library AVAEvidenceUseHelper {
    bytes32 private constant ACTION_REQUIRE_USABLE_EVIDENCE = keccak256("ava.core.require-usable-evidence.v1");

    struct EvidenceRef {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 evidenceTypeHash;
        bytes32 subjectId;
        uint256 disclosurePolicyId;
        AVACoreTypes.EvidenceStatus status;
    }

    function fetchEvidenceReference(
        AVAEvidenceRegistry evidenceRegistry,
        uint256 evidenceId,
        bool remapUnknownToInvalid
    ) internal view returns (EvidenceRef memory ref) {
        address evReg = address(evidenceRegistry);
        bytes4 refSel = AVAEvidenceRegistry.getEvidenceReference.selector;
        bytes4 unknownSel = AVACoreTypes.UnknownReference.selector;
        bytes4 invalidSel = AVACoreTypes.InvalidState.selector;
        bytes32 evAppId;
        bytes32 evWorkflowKey;
        uint256 evPackageId;
        bytes32 evTypeHash;
        bytes32 evSubjectId;
        uint256 evDisclosureId;
        AVACoreTypes.EvidenceStatus evStatus;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, refSel)
            mstore(add(ptr, 0x04), evidenceId)
            let ok := staticcall(gas(), evReg, ptr, 0x24, ptr, 0x180)
            if iszero(ok) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                if and(
                    remapUnknownToInvalid,
                    and(eq(rsize, 0x24), eq(and(mload(ptr), shl(224, 0xffffffff)), unknownSel))
                ) {
                    mstore(ptr, invalidSel)
                    mstore(add(ptr, 0x04), evidenceId)
                    revert(ptr, 0x24)
                }
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0x180)) { revert(0, 0) }
            evAppId := mload(add(ptr, 0x20))
            evWorkflowKey := mload(add(ptr, 0x40))
            evPackageId := mload(add(ptr, 0x60))
            evTypeHash := mload(add(ptr, 0xa0))
            evSubjectId := mload(add(ptr, 0xc0))
            evDisclosureId := mload(add(ptr, 0xe0))
            evStatus := mload(add(ptr, 0x120))
        }
        ref = EvidenceRef({
            appId: evAppId,
            workflowKey: evWorkflowKey,
            packageId: evPackageId,
            evidenceTypeHash: evTypeHash,
            subjectId: evSubjectId,
            disclosurePolicyId: evDisclosureId,
            status: evStatus
        });
    }

    function validateActiveEvidenceUse(address evidencePolicy, uint256 evidenceId, EvidenceRef memory ref)
        internal
        view
    {
        bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 reqAction = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        bytes32 evAppId = ref.appId;
        bytes32 evWorkflowKey = ref.workflowKey;
        uint256 evPackageId = ref.packageId;
        bytes32 evSubjectId = ref.subjectId;
        bytes32 evTypeHash = ref.evidenceTypeHash;
        uint256 evDisclosureId = ref.disclosurePolicyId;
        assembly ("memory-safe") {
            if iszero(extcodesize(evidencePolicy)) { revert(0, 0) }
            let ptr := mload(0x40)
            mstore(ptr, evUseSel)
            mstore(add(ptr, 0x04), evAppId)
            mstore(add(ptr, 0x24), evWorkflowKey)
            mstore(add(ptr, 0x44), evPackageId)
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

    function fetchAndValidateActiveEvidence(
        AVAEvidenceRegistry evidenceRegistry,
        address evidencePolicy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        uint256 evidenceId
    ) internal view returns (bytes32 evSubjectId, uint256 evDisclosureId) {
        address evReg = address(evidenceRegistry);
        bytes4 refSel = AVAEvidenceRegistry.getEvidenceReference.selector;
        bytes4 unknownSel = AVACoreTypes.UnknownReference.selector;
        bytes4 invalidSel = AVACoreTypes.InvalidState.selector;
        bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 reqAction = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, refSel)
            mstore(add(ptr, 0x04), evidenceId)
            let ok := staticcall(gas(), evReg, ptr, 0x24, ptr, 0x180)
            if iszero(ok) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                if and(eq(rsize, 0x24), eq(and(mload(ptr), shl(224, 0xffffffff)), unknownSel)) {
                    mstore(ptr, invalidSel)
                    mstore(add(ptr, 0x04), evidenceId)
                    revert(ptr, 0x24)
                }
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0x180)) { revert(0, 0) }
            if or(
                or(xor(mload(add(ptr, 0x120)), activeStatus), xor(mload(add(ptr, 0x60)), packageId)),
                or(xor(mload(add(ptr, 0x20)), appId), xor(mload(add(ptr, 0x40)), workflowKey))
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
            let evTypeHash := mload(add(ptr, 0xa0))
            evSubjectId := mload(add(ptr, 0xc0))
            evDisclosureId := mload(add(ptr, 0xe0))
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
}
