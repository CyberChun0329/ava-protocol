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
        IAVAApplicationModule.GovernedObjectContext memory context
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
        IAVAApplicationModule.GovernedObjectContext memory context
    ) private view {
        uint256 evidenceReceiptId = context.evidenceReceiptId;
        uint256 packageId = context.packageId;
        AVAEvidenceRegistry.EvidenceReference memory evidence;
        try evidenceRegistry.getEvidenceReference(evidenceReceiptId) returns (
            AVAEvidenceRegistry.EvidenceReference memory loaded
        ) {
            evidence = loaded;
        } catch (bytes memory revertData) {
            bytes4 selector;
            assembly ("memory-safe") {
                if iszero(lt(mload(revertData), 4)) {
                    selector := mload(add(revertData, 32))
                }
            }
            if (selector == AVACoreTypes.UnknownReference.selector) {
                revert AVACoreTypes.InvalidState(evidenceReceiptId);
            }
            assembly ("memory-safe") {
                revert(add(revertData, 32), mload(revertData))
            }
        }
        if (
            evidence.appId == bytes32(0) || evidence.packageId != packageId
                || evidence.status != AVACoreTypes.EvidenceStatus.Active
        ) revert AVACoreTypes.InvalidState(evidenceReceiptId);
        if (address(evidencePolicy) == address(0)) revert AVACoreTypes.UnknownReference(packageId);
        evidencePolicy.validateEvidenceUse(
            IAVAApplicationModule.EvidenceUseContext({
                appId: evidence.appId,
                workflowKey: evidence.workflowKey,
                packageId: evidence.packageId,
                actionKey: ACTION_REQUIRE_USABLE_EVIDENCE,
                roleKey: bytes32(0),
                stage: AVACoreTypes.Stage.None,
                targetId: 0,
                objectTypeKey: bytes32(0),
                subjectId: evidence.subjectId,
                evidenceId: evidenceReceiptId,
                evidenceTypeHash: evidence.evidenceTypeHash,
                disclosurePolicyId: evidence.disclosurePolicyId,
                evidenceStatus: AVACoreTypes.EvidenceStatus.Active,
                authorityId: bytes32(0),
                actor: address(0)
            })
        );
        if (
            evidenceRegistry.isCorrectionEvidence(evidenceReceiptId) || evidence.appId != context.appId
                || evidence.workflowKey != context.workflowKey || evidence.subjectId != context.subjectId
                || evidence.disclosurePolicyId != context.disclosurePolicyId
        ) revert AVACoreTypes.InvalidState(evidenceReceiptId);
    }
}
