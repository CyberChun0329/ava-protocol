// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVACoreCallHelpers} from "./AVACoreCallHelpers.sol";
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
        (
            bytes32 evAppId,
            bytes32 evWorkflowKey,
            uint256 evPackageId,
            bytes32 evTypeHash,
            bytes32 evSubjectId,
            uint256 evDisclosurePolicyId,
            AVACoreTypes.EvidenceStatus evStatus,
            bool isCorrection,
        ) = AVACoreCallHelpers.getEvidenceValidationContext(evidenceRegistry, evidenceReceiptId, true);
        if (
            evPackageId != context.packageId || evStatus != AVACoreTypes.EvidenceStatus.Active
                || evAppId != context.appId || evWorkflowKey != context.workflowKey || evSubjectId != context.subjectId
                || evDisclosurePolicyId != context.disclosurePolicyId || isCorrection
        ) revert AVACoreTypes.InvalidState(evidenceReceiptId);
        AVACoreCallHelpers.requireUsableEvidenceUse(
            address(evidencePolicy),
            evAppId,
            evWorkflowKey,
            evPackageId,
            evSubjectId,
            evidenceReceiptId,
            evTypeHash,
            evDisclosurePolicyId
        );
    }
}
