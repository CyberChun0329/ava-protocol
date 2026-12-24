// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";
import {IAVAApplicationModule} from "../interfaces/IAVAApplicationModule.sol";
import {
    IAVAAttributionModule,
    IAVAEvidencePolicyModule,
    IAVAFieldPolicyModule,
    IAVAAntiAbusePolicyModule
} from "./interfaces/IAVACoreRuleModules.sol";

/// @notice Linked governed-object policy validation helper called by AVAGovernanceKernel.
library AVAGovernedObjectValidation {
    bytes32 private constant ACTION_REQUIRE_USABLE_EVIDENCE = keccak256("ava.core.require-usable-evidence.v1");

    function validate(
        AVAEvidenceRegistry evidenceRegistry,
        IAVAEvidencePolicyModule evidencePolicy,
        IAVAApplicationModule application,
        IAVAAttributionModule attribution,
        IAVAFieldPolicyModule fieldPolicy,
        IAVAAntiAbusePolicyModule antiAbuse,
        IAVAApplicationModule.GovernedObjectContext calldata context
    ) external view {
        _validateEvidence(evidenceRegistry, evidencePolicy, context);
        application.validateGovernedObject(context);
        attribution.validateAttribution(context);
        if (address(fieldPolicy) != address(0)) {
            fieldPolicy.validateFieldPolicy(
                IAVAFieldPolicyModule.FieldPolicyContext({
                    appId: context.appId,
                    workflowKey: context.workflowKey,
                    packageId: context.packageId,
                    actionKey: AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT,
                    roleKey: context.roleKey,
                    stage: AVACoreTypes.Stage.Attribution,
                    targetId: uint256(context.objectCommitment),
                    objectTypeKey: context.objectTypeKey,
                    subjectId: context.subjectId,
                    evidenceId: context.evidenceReceiptId,
                    authorityId: context.authorityId,
                    actor: context.actor
                })
            );
        }
        if (address(antiAbuse) != address(0)) {
            antiAbuse.validateAntiAbuse(
                IAVAAntiAbusePolicyModule.AntiAbuseContext({
                    appId: context.appId,
                    workflowKey: context.workflowKey,
                    packageId: context.packageId,
                    actionKey: AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT,
                    roleKey: context.roleKey,
                    targetId: uint256(context.objectCommitment),
                    targetTypeKey: context.objectTypeKey,
                    actorSubjectId: context.authorityId,
                    targetSubjectId: context.subjectId,
                    authorityId: context.authorityId,
                    actor: context.actor
                })
            );
        }
    }

    function _validateEvidence(
        AVAEvidenceRegistry evidenceRegistry,
        IAVAEvidencePolicyModule evidencePolicy,
        IAVAApplicationModule.GovernedObjectContext calldata context
    ) private view {
        uint256 evidenceReceiptId = context.evidenceReceiptId;
        bytes4 ctxSel = AVAEvidenceRegistry.getEvidenceValidationContext.selector;
        bytes4 unknownRefSel = AVACoreTypes.UnknownReference.selector;
        bytes4 invalidStateSel = AVACoreTypes.InvalidState.selector;
        bytes32 evAppId;
        bytes32 evWorkflowKey;
        uint256 evPackageId;
        bytes32 evTypeHash;
        bytes32 evSubjectId;
        uint256 evDisclosurePolicyId;
        AVACoreTypes.EvidenceStatus evStatus;
        bool isCorrection;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ctxSel)
            mstore(add(ptr, 0x04), evidenceReceiptId)
            if iszero(staticcall(gas(), evidenceRegistry, ptr, 0x24, ptr, 0x120)) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                if and(
                    iszero(lt(rsize, 4)),
                    eq(and(mload(ptr), shl(224, 0xffffffff)), unknownRefSel)
                ) {
                    mstore(0x00, invalidStateSel)
                    mstore(0x04, evidenceReceiptId)
                    revert(0x00, 0x24)
                }
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0x120)) { revert(0, 0) }
            evAppId := mload(ptr)
            evWorkflowKey := mload(add(ptr, 0x20))
            evPackageId := mload(add(ptr, 0x40))
            evTypeHash := mload(add(ptr, 0x60))
            evSubjectId := mload(add(ptr, 0x80))
            evDisclosurePolicyId := mload(add(ptr, 0xa0))
            evStatus := mload(add(ptr, 0xc0))
            isCorrection := iszero(iszero(mload(add(ptr, 0xe0))))
        }
        if (
            evPackageId != context.packageId || evStatus != AVACoreTypes.EvidenceStatus.Active
                || evAppId != context.appId || evWorkflowKey != context.workflowKey || evSubjectId != context.subjectId
                || evDisclosurePolicyId != context.disclosurePolicyId || isCorrection
        ) revert AVACoreTypes.InvalidState(evidenceReceiptId);
        bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 reqAction = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, calldatasize(), 0x1e4)
            mstore(ptr, evUseSel)
            mstore(add(ptr, 0x04), evAppId)
            mstore(add(ptr, 0x24), evWorkflowKey)
            mstore(add(ptr, 0x44), evPackageId)
            mstore(add(ptr, 0x64), reqAction)
            mstore(add(ptr, 0x104), evSubjectId)
            mstore(add(ptr, 0x124), evidenceReceiptId)
            mstore(add(ptr, 0x144), evTypeHash)
            mstore(add(ptr, 0x164), evDisclosurePolicyId)
            mstore(add(ptr, 0x184), activeStatus)
            if iszero(extcodesize(evidencePolicy)) { revert(0, 0) }
            if iszero(staticcall(gas(), evidencePolicy, ptr, 0x1e4, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
        }
    }
}
