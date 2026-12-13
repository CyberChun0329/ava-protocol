// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IAVAApplicationModule} from "../interfaces/IAVAApplicationModule.sol";
import {AVACoreRulePackageRegistry} from "./AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVADisclosurePolicyRegistry} from "./AVADisclosurePolicyRegistry.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";
import {
    IAVAVerificationModule,
    IAVATransitionRuleModule,
    IAVAEvidencePolicyModule,
    IAVAEvidenceLifecycleModule,
    IAVADisclosurePolicyModule,
    IAVAChallengePolicyModule,
    IAVAAuthorityPolicyModule,
    IAVAFieldPolicyModule,
    IAVAAntiAbusePolicyModule
} from "./interfaces/IAVACoreRuleModules.sol";

/// @notice Stateless dispatcher for package-bound recognised-state policies.
/// @dev The governance kernel retains all reference checks, hard transition rules, storage, and mutation authority.
contract AVAWorkflowPolicyRouter {
    bytes32 public constant FORMATION_DECISION_DOMAIN = keccak256("ava.core.formation-decision.v1");
    bytes32 public constant TRANSITION_DECISION_DOMAIN = keccak256("ava.core.transition-decision.v1");
    bytes32 private constant ACTION_REQUIRE_USABLE_EVIDENCE = keccak256("ava.core.require-usable-evidence.v1");

    struct FormationPolicyInput {
        IAVAApplicationModule.RecognisedStateFormationContext context;
        uint256 evidenceId;
        uint256 disclosurePolicyId;
        bytes32 reasonHash;
    }

    struct TransitionPolicyInput {
        IAVAApplicationModule.RecognisedStateTransitionContext context;
        bytes32 actionKey;
        uint256 evidenceId;
        uint256 disclosurePolicyId;
        uint256 targetVersionId;
        uint256 decisionPackageId;
        uint256 decisionEvidenceId;
        uint256 sourceRecordId;
        uint256 disclosureTargetId;
        bytes32 reasonHash;
        bytes32 decisionHash;
        bool allowInactiveEvidence;
    }

    struct WorkflowModules {
        AVACoreRulePackageRegistry.VerifiedPackageContext rulePackage;
        IAVAApplicationModule application;
        IAVAVerificationModule verification;
        IAVATransitionRuleModule transitionRule;
        IAVAEvidencePolicyModule evidencePolicy;
        IAVAEvidenceLifecycleModule evidenceLifecycle;
        IAVADisclosurePolicyModule disclosurePolicy;
        IAVAAuthorityPolicyModule authorityPolicy;
        IAVAFieldPolicyModule fieldPolicy;
        IAVAAntiAbusePolicyModule antiAbusePolicy;
    }

    struct ChallengePolicyInput {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 actionKey;
        bytes32 roleKey;
        AVACoreTypes.Stage stage;
        bytes32 objectTypeKey;
        uint256 challengeId;
        uint256 recognisedStateId;
        bytes32 actorSubjectId;
        bytes32 targetSubjectId;
        bytes32 outcomeKey;
        AVACoreTypes.RecognisedStateStatus targetStatus;
        uint256 evidenceId;
        uint256 disclosurePolicyId;
        bytes32 authorityId;
        bytes32 decisionHash;
        address actor;
        bool validateDisclosure;
        bool validateAuthority;
    }

    struct ChallengeModules {
        IAVAChallengePolicyModule challengePolicy;
        IAVADisclosurePolicyModule disclosurePolicy;
        IAVAAuthorityPolicyModule authorityPolicy;
        IAVAAntiAbusePolicyModule antiAbusePolicy;
    }

    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVADisclosurePolicyRegistry public immutable DISCLOSURE_REGISTRY;

    constructor(
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_,
        AVADisclosurePolicyRegistry disclosureRegistry_
    ) {
        if (
            address(rulePackageRegistry_) == address(0) || address(evidenceRegistry_) == address(0)
                || address(disclosureRegistry_) == address(0)
        ) revert AVACoreTypes.EmptyValue();
        if (
            address(evidenceRegistry_.RULE_PACKAGE_REGISTRY()) != address(rulePackageRegistry_)
                || address(evidenceRegistry_.DISCLOSURE_REGISTRY()) != address(disclosureRegistry_)
        ) revert AVACoreTypes.InvalidState(0);
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
        EVIDENCE_REGISTRY = evidenceRegistry_;
        DISCLOSURE_REGISTRY = disclosureRegistry_;
    }

    function validateFormation(FormationPolicyInput calldata input) external view {
        WorkflowModules memory modules =
            _loadModules(input.context.packageId, input.context.appId, input.context.workflowKey);
        (bytes32 evidenceTypeHash, AVACoreTypes.EvidenceStatus evidenceStatus) = _requireEvidence(
            address(modules.evidencePolicy),
            input.context.appId,
            input.context.workflowKey,
            input.context.packageId,
            input.context.subjectId,
            input.evidenceId,
            input.disclosurePolicyId,
            false
        );
        _callFormationModules(address(modules.application), address(modules.verification));
        _validateSharedPolicies(
            modules,
            input.context.appId,
            input.context.workflowKey,
            input.context.packageId,
            AVACoreTypes.ACTION_FORM_RECOGNISED_STATE,
            input.context.roleKey,
            input.context.stage,
            input.context.objectTypeKey,
            input.context.subjectId,
            input.evidenceId,
            input.disclosurePolicyId,
            input.context.governedObjectId,
            input.context.governedObjectId,
            input.context.governedObjectId,
            input.context.authorityId,
            input.context.actor,
            _formationDecisionHash(input),
            evidenceTypeHash,
            evidenceStatus
        );
    }

    function validateTransition(TransitionPolicyInput calldata input) external view {
        WorkflowModules memory modules =
            _loadModules(input.context.packageId, input.context.appId, input.context.workflowKey);
        (bytes32 evidenceTypeHash, AVACoreTypes.EvidenceStatus evidenceStatus) = _requireEvidence(
            address(modules.evidencePolicy),
            input.context.appId,
            input.context.workflowKey,
            input.context.packageId,
            input.context.subjectId,
            input.evidenceId,
            input.disclosurePolicyId,
            input.allowInactiveEvidence
        );
        _requireDecisionEvidence(input, modules.rulePackage);
        _callTransitionModules(address(modules.application), address(modules.transitionRule));
        bytes32 decisionHash = input.decisionHash == bytes32(0) ? _transitionDecisionHash(input) : input.decisionHash;
        _validateSharedPolicies(
            modules,
            input.context.appId,
            input.context.workflowKey,
            input.context.packageId,
            input.actionKey,
            input.context.roleKey,
            input.context.stage,
            input.context.objectTypeKey,
            input.context.subjectId,
            input.evidenceId,
            input.disclosurePolicyId,
            input.disclosureTargetId == 0 ? input.context.recognisedStateId : input.disclosureTargetId,
            input.sourceRecordId == 0 ? input.context.recognisedStateId : input.sourceRecordId,
            input.context.recognisedStateId,
            input.context.authorityId,
            input.context.actor,
            decisionHash,
            evidenceTypeHash,
            evidenceStatus
        );
    }

    function computeFormationDecisionHash(FormationPolicyInput calldata input) external pure returns (bytes32) {
        return _formationDecisionHash(input);
    }

    function computeTransitionDecisionHash(TransitionPolicyInput calldata input) external pure returns (bytes32) {
        return input.decisionHash == bytes32(0) ? _transitionDecisionHash(input) : input.decisionHash;
    }

    function validateChallengePolicies(ChallengePolicyInput calldata input) external view {
        ChallengeModules memory modules = _loadChallengeModules(input.packageId, input.appId, input.workflowKey);
        modules.challengePolicy
            .validateChallenge(
                IAVAChallengePolicyModule.ChallengeContext({
                    appId: input.appId,
                    workflowKey: input.workflowKey,
                    packageId: input.packageId,
                    actionKey: input.actionKey,
                    roleKey: input.roleKey,
                    challengeId: input.challengeId,
                    recognisedStateId: input.recognisedStateId,
                    actorSubjectId: input.actorSubjectId,
                    targetSubjectId: input.targetSubjectId,
                    outcomeKey: input.outcomeKey,
                    targetStatus: input.targetStatus,
                    authorityId: input.authorityId,
                    actor: input.actor
                })
            );
        if (input.validateDisclosure) _validateChallengeDisclosure(modules.disclosurePolicy, input);
        uint256 targetId = input.challengeId == 0 ? input.recognisedStateId : input.challengeId;
        if (input.validateAuthority) {
            if (input.decisionHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
            modules.authorityPolicy
                .validateAuthority(
                    IAVAAuthorityPolicyModule.AuthorityContext({
                        appId: input.appId,
                        workflowKey: input.workflowKey,
                        packageId: input.packageId,
                        actionKey: input.actionKey,
                        roleKey: input.roleKey,
                        stage: input.stage,
                        objectTypeKey: input.objectTypeKey,
                        targetId: targetId,
                        targetSubjectId: input.targetSubjectId,
                        authorityId: input.authorityId,
                        decisionHash: input.decisionHash,
                        actor: input.actor
                    })
                );
        }
        if (address(modules.antiAbusePolicy) != address(0)) {
            modules.antiAbusePolicy
                .validateAntiAbuse(
                    IAVAAntiAbusePolicyModule.AntiAbuseContext({
                        appId: input.appId,
                        workflowKey: input.workflowKey,
                        packageId: input.packageId,
                        actionKey: input.actionKey,
                        roleKey: input.roleKey,
                        targetId: targetId,
                        targetTypeKey: input.objectTypeKey,
                        actorSubjectId: input.actorSubjectId,
                        targetSubjectId: input.targetSubjectId,
                        authorityId: input.authorityId,
                        actor: input.actor
                    })
                );
        }
    }

    function _loadModules(uint256 packageId, bytes32 appId, bytes32 workflowKey)
        private
        view
        returns (WorkflowModules memory modules)
    {
        (
            AVACoreRulePackageRegistry.VerifiedPackageContext memory packageContext,
            AVACoreRulePackageRegistry.WorkflowPolicyModules memory addresses
        ) = RULE_PACKAGE_REGISTRY.getVerifiedWorkflowPolicyModules(packageId);
        if (packageContext.appId != appId || packageContext.workflowKey != workflowKey) {
            revert AVACoreTypes.InvalidState(packageId);
        }
        modules = WorkflowModules({
            rulePackage: packageContext,
            application: IAVAApplicationModule(addresses.application),
            verification: IAVAVerificationModule(addresses.verification),
            transitionRule: IAVATransitionRuleModule(addresses.transitionRule),
            evidencePolicy: IAVAEvidencePolicyModule(addresses.evidencePolicy),
            evidenceLifecycle: IAVAEvidenceLifecycleModule(addresses.evidenceLifecycle),
            disclosurePolicy: IAVADisclosurePolicyModule(addresses.disclosurePolicy),
            authorityPolicy: IAVAAuthorityPolicyModule(addresses.authorityPolicy),
            fieldPolicy: IAVAFieldPolicyModule(addresses.fieldPolicy),
            antiAbusePolicy: IAVAAntiAbusePolicyModule(addresses.antiAbusePolicy)
        });
    }

    function _requireDecisionEvidence(
        TransitionPolicyInput calldata input,
        AVACoreRulePackageRegistry.VerifiedPackageContext memory targetPackage
    ) private view {
        if (input.decisionPackageId == 0 || input.decisionEvidenceId == 0) {
            revert AVACoreTypes.EmptyValue();
        }
        AVACoreRulePackageRegistry.VerifiedPackageContext memory decisionPackage = targetPackage;
        if (input.decisionPackageId != targetPackage.packageId) {
            decisionPackage = RULE_PACKAGE_REGISTRY.getVerifiedPackageContext(input.decisionPackageId);
            if (
                decisionPackage.appId != targetPackage.appId
                    || decisionPackage.compatibilityKey != targetPackage.compatibilityKey
            ) revert AVACoreTypes.InvalidState(input.decisionPackageId);
        }

        bool reusesActiveTargetEvidence = input.decisionPackageId == targetPackage.packageId
            && input.decisionEvidenceId == input.evidenceId && !input.allowInactiveEvidence;
        if (reusesActiveTargetEvidence) return;

        bytes32 evidenceAppId;
        bytes32 evidenceWorkflowKey;
        bool usesCorrectionEvidencePath = input.sourceRecordId != 0
            && ((input.context.transitionKind == AVACoreTypes.TransitionKind.ChallengeCorrection
                    && input.actionKey == AVACoreTypes.ACTION_RESOLVE_CHALLENGE)
                || (input.context.transitionKind == AVACoreTypes.TransitionKind.Restoration
                    && input.actionKey == AVACoreTypes.ACTION_APPLY_RESTORATION));
        if (usesCorrectionEvidencePath) {
            (evidenceAppId, evidenceWorkflowKey,,,) = EVIDENCE_REGISTRY
                .requireUsableCorrectionEvidenceReferenceForPackage(input.decisionEvidenceId, input.decisionPackageId);
        } else {
            (evidenceAppId, evidenceWorkflowKey,,,) = EVIDENCE_REGISTRY.requireUsableEvidenceReferenceForPackage(
                input.decisionEvidenceId, input.decisionPackageId
            );
        }
        if (evidenceAppId != decisionPackage.appId || evidenceWorkflowKey != decisionPackage.workflowKey) {
            revert AVACoreTypes.InvalidState(input.decisionEvidenceId);
        }
    }

    function _loadChallengeModules(uint256 packageId, bytes32 appId, bytes32 workflowKey)
        private
        view
        returns (ChallengeModules memory modules)
    {
        (
            AVACoreRulePackageRegistry.VerifiedPackageContext memory packageContext,
            AVACoreRulePackageRegistry.ChallengePolicyModules memory addresses
        ) = RULE_PACKAGE_REGISTRY.getVerifiedChallengePolicyModules(packageId);
        if (
            packageContext.appId != appId || packageContext.workflowKey != workflowKey
                || addresses.challengePolicy == address(0)
        ) revert AVACoreTypes.InvalidState(packageId);
        modules = ChallengeModules({
            challengePolicy: IAVAChallengePolicyModule(addresses.challengePolicy),
            disclosurePolicy: IAVADisclosurePolicyModule(addresses.disclosurePolicy),
            authorityPolicy: IAVAAuthorityPolicyModule(addresses.authorityPolicy),
            antiAbusePolicy: IAVAAntiAbusePolicyModule(addresses.antiAbusePolicy)
        });
    }

    function _validateChallengeDisclosure(
        IAVADisclosurePolicyModule disclosurePolicy,
        ChallengePolicyInput calldata input
    ) private view {
        AVAEvidenceRegistry.EvidenceReference memory evidence = EVIDENCE_REGISTRY.getEvidenceReference(input.evidenceId);
        if (
            evidence.appId != input.appId || evidence.workflowKey != input.workflowKey
                || evidence.packageId != input.packageId || evidence.subjectId != input.actorSubjectId
                || evidence.disclosurePolicyId != input.disclosurePolicyId
        ) revert AVACoreTypes.InvalidState(input.evidenceId);
        disclosurePolicy.validateDisclosure(
            IAVADisclosurePolicyModule.DisclosureContext({
                appId: input.appId,
                workflowKey: input.workflowKey,
                packageId: input.packageId,
                actionKey: input.actionKey,
                roleKey: input.roleKey,
                stage: input.stage,
                objectTypeKey: input.objectTypeKey,
                subjectId: input.actorSubjectId,
                disclosurePolicyId: input.disclosurePolicyId,
                targetId: input.recognisedStateId,
                evidenceId: input.evidenceId,
                evidenceTypeHash: evidence.evidenceTypeHash,
                authorityId: input.authorityId,
                actor: input.actor
            })
        );
    }

    function _callFormationModules(address application, address verification) private view {
        bytes4 appSel = IAVAApplicationModule.validateRecognisedStateFormation.selector;
        bytes4 verSel = IAVAVerificationModule.validateVerification.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appSel)
            calldatacopy(add(ptr, 0x04), 0x04, 0x160)
            if iszero(extcodesize(application)) { revert(0, 0) }
            if iszero(staticcall(gas(), application, ptr, 0x164, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            let firstWord := mload(add(ptr, 0x04))
            mstore(ptr, verSel)
            mstore(add(ptr, 0x04), firstWord)
            if iszero(extcodesize(verification)) { revert(0, 0) }
            if iszero(staticcall(gas(), verification, ptr, 0x164, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
        }
    }

    function _callTransitionModules(address application, address transitionRule) private view {
        bytes4 appSel = IAVAApplicationModule.validateRecognisedStateTransition.selector;
        bytes4 trSel = IAVATransitionRuleModule.validateTransition.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appSel)
            calldatacopy(add(ptr, 0x04), 0x04, 0x200)
            if iszero(extcodesize(application)) { revert(0, 0) }
            if iszero(staticcall(gas(), application, ptr, 0x204, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            let firstWord := mload(add(ptr, 0x04))
            mstore(ptr, trSel)
            mstore(add(ptr, 0x04), firstWord)
            if iszero(extcodesize(transitionRule)) { revert(0, 0) }
            if iszero(staticcall(gas(), transitionRule, ptr, 0x204, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
        }
    }

    function _requireEvidence(
        address evidencePolicy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 subjectId,
        uint256 evidenceId,
        uint256 disclosurePolicyId,
        bool allowInactiveEvidence
    ) private view returns (bytes32 evidenceTypeHash, AVACoreTypes.EvidenceStatus evidenceStatus) {
        address evReg = address(EVIDENCE_REGISTRY);
        bytes4 refSel = AVAEvidenceRegistry.getEvidenceReference.selector;
        bytes32 evAppId;
        bytes32 evWorkflowKey;
        uint256 evPackageId;
        bytes32 evSubjectId;
        uint256 evDisclosureId;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, refSel)
            mstore(add(ptr, 0x04), evidenceId)
            if iszero(staticcall(gas(), evReg, ptr, 0x24, ptr, 0x180)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if iszero(eq(returndatasize(), 0x180)) { revert(0, 0) }
            evAppId := mload(add(ptr, 0x20))
            evWorkflowKey := mload(add(ptr, 0x40))
            evPackageId := mload(add(ptr, 0x60))
            evidenceTypeHash := mload(add(ptr, 0xa0))
            evSubjectId := mload(add(ptr, 0xc0))
            evDisclosureId := mload(add(ptr, 0xe0))
            evidenceStatus := mload(add(ptr, 0x120))
        }
        if (
            (!allowInactiveEvidence && evidenceStatus != AVACoreTypes.EvidenceStatus.Active) || evAppId != appId
                || evWorkflowKey != workflowKey || evPackageId != packageId || evSubjectId != subjectId
                || evDisclosureId != disclosurePolicyId || EVIDENCE_REGISTRY.isCorrectionEvidence(evidenceId)
        ) revert AVACoreTypes.InvalidState(evidenceId);
        if (!allowInactiveEvidence) {
            bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
            bytes32 reqAction = ACTION_REQUIRE_USABLE_EVIDENCE;
            uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
            assembly ("memory-safe") {
                if iszero(extcodesize(evidencePolicy)) { revert(0, 0) }
                let ptr := mload(0x40)
                mstore(ptr, evUseSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0x24), workflowKey)
                mstore(add(ptr, 0x44), packageId)
                mstore(add(ptr, 0x64), reqAction)
                mstore(add(ptr, 0x84), 0)
                mstore(add(ptr, 0xa4), 0)
                mstore(add(ptr, 0xc4), 0)
                mstore(add(ptr, 0xe4), 0)
                mstore(add(ptr, 0x104), subjectId)
                mstore(add(ptr, 0x124), evidenceId)
                mstore(add(ptr, 0x144), evidenceTypeHash)
                mstore(add(ptr, 0x164), disclosurePolicyId)
                mstore(add(ptr, 0x184), activeStatus)
                mstore(add(ptr, 0x1a4), 0)
                mstore(add(ptr, 0x1c4), 0)
                if iszero(staticcall(gas(), evidencePolicy, ptr, 0x1e4, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }
        DISCLOSURE_REGISTRY.requireActivePolicyReference(disclosurePolicyId, appId);
    }

    function _validateSharedPolicies(
        WorkflowModules memory modules,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 actionKey,
        bytes32 roleKey,
        AVACoreTypes.Stage stage,
        bytes32 objectTypeKey,
        bytes32 subjectId,
        uint256 evidenceId,
        uint256 disclosurePolicyId,
        uint256 evidenceTargetId,
        uint256 authorityTargetId,
        uint256 optionalTargetId,
        bytes32 authorityId,
        address actor,
        bytes32 decisionHash,
        bytes32 evidenceTypeHash,
        AVACoreTypes.EvidenceStatus evidenceStatus
    ) private view {
        address evPolicy = address(modules.evidencePolicy);
        address evLifecycle = address(modules.evidenceLifecycle);
        address discPolicy = address(modules.disclosurePolicy);
        address authPolicy = address(modules.authorityPolicy);
        address fieldPolicy = address(modules.fieldPolicy);
        address antiAbusePolicy = address(modules.antiAbusePolicy);
        bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes4 discSel = IAVADisclosurePolicyModule.validateDisclosure.selector;
        bytes4 authSel = IAVAAuthorityPolicyModule.validateAuthority.selector;
        bytes4 fieldSel = IAVAFieldPolicyModule.validateFieldPolicy.selector;
        bytes4 antiSel = IAVAAntiAbusePolicyModule.validateAntiAbuse.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            // Common tail of prefix: workflowKey, packageId, actionKey, roleKey, stage
            mstore(add(ptr, 0x24), workflowKey)
            mstore(add(ptr, 0x44), packageId)
            mstore(add(ptr, 0x64), actionKey)
            mstore(add(ptr, 0x84), roleKey)
            mstore(add(ptr, 0xa4), stage)

            // 1. evidencePolicy.validateEvidenceUse (and evidenceLifecycle if distinct)
            mstore(ptr, evUseSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0xc4), evidenceTargetId)
            mstore(add(ptr, 0xe4), objectTypeKey)
            mstore(add(ptr, 0x104), subjectId)
            mstore(add(ptr, 0x124), evidenceId)
            mstore(add(ptr, 0x144), evidenceTypeHash)
            mstore(add(ptr, 0x164), disclosurePolicyId)
            mstore(add(ptr, 0x184), evidenceStatus)
            mstore(add(ptr, 0x1a4), authorityId)
            mstore(add(ptr, 0x1c4), actor)
            if iszero(extcodesize(evPolicy)) { revert(0, 0) }
            if iszero(staticcall(gas(), evPolicy, ptr, 0x1e4, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if iszero(eq(evLifecycle, evPolicy)) {
                if iszero(extcodesize(evLifecycle)) { revert(0, 0) }
                if iszero(staticcall(gas(), evLifecycle, ptr, 0x1e4, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }

            // 2. disclosurePolicy.validateDisclosure
            mstore(ptr, discSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0xc4), objectTypeKey)
            mstore(add(ptr, 0xe4), subjectId)
            mstore(add(ptr, 0x104), disclosurePolicyId)
            mstore(add(ptr, 0x124), evidenceTargetId)
            mstore(add(ptr, 0x144), evidenceId)
            mstore(add(ptr, 0x164), evidenceTypeHash)
            mstore(add(ptr, 0x184), authorityId)
            mstore(add(ptr, 0x1a4), actor)
            if iszero(extcodesize(discPolicy)) { revert(0, 0) }
            if iszero(staticcall(gas(), discPolicy, ptr, 0x1c4, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }

            // 3. authorityPolicy.validateAuthority (reuses 0x24..0xc4 including objectTypeKey)
            mstore(ptr, authSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0xe4), authorityTargetId)
            mstore(add(ptr, 0x104), subjectId)
            mstore(add(ptr, 0x124), authorityId)
            mstore(add(ptr, 0x144), decisionHash)
            mstore(add(ptr, 0x164), actor)
            if iszero(extcodesize(authPolicy)) { revert(0, 0) }
            if iszero(staticcall(gas(), authPolicy, ptr, 0x184, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }

            // 4. Optional fieldPolicy.validateFieldPolicy
            if fieldPolicy {
                mstore(ptr, fieldSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0xc4), optionalTargetId)
                mstore(add(ptr, 0xe4), objectTypeKey)
                mstore(add(ptr, 0x104), subjectId)
                mstore(add(ptr, 0x124), evidenceId)
                mstore(add(ptr, 0x144), authorityId)
                mstore(add(ptr, 0x164), actor)
                if iszero(extcodesize(fieldPolicy)) { revert(0, 0) }
                if iszero(staticcall(gas(), fieldPolicy, ptr, 0x184, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }

            // 5. Optional antiAbusePolicy.validateAntiAbuse
            if antiAbusePolicy {
                mstore(ptr, antiSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0xa4), optionalTargetId)
                mstore(add(ptr, 0xc4), objectTypeKey)
                mstore(add(ptr, 0xe4), authorityId)
                mstore(add(ptr, 0x104), subjectId)
                mstore(add(ptr, 0x124), authorityId)
                mstore(add(ptr, 0x144), actor)
                if iszero(extcodesize(antiAbusePolicy)) { revert(0, 0) }
                if iszero(staticcall(gas(), antiAbusePolicy, ptr, 0x164, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }
    }

    function _formationDecisionHash(FormationPolicyInput calldata input) private pure returns (bytes32 digest) {
        bytes32 domain = FORMATION_DECISION_DOMAIN;
        bytes32 appId = input.context.appId;
        bytes32 workflowKey = input.context.workflowKey;
        uint256 packageId = input.context.packageId;
        bytes32 roleKey = input.context.roleKey;
        uint256 governedObjectId = input.context.governedObjectId;
        bytes32 objectTypeKey = input.context.objectTypeKey;
        bytes32 subjectId = input.context.subjectId;
        AVACoreTypes.Stage stage = input.context.stage;
        AVACoreTypes.RecognisedStateStatus status = input.context.status;
        uint256 evidenceId = input.evidenceId;
        uint256 disclosurePolicyId = input.disclosurePolicyId;
        bytes32 authorityId = input.context.authorityId;
        bytes32 reasonHash = input.reasonHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), appId)
            mstore(add(ptr, 0x40), workflowKey)
            mstore(add(ptr, 0x60), packageId)
            mstore(add(ptr, 0x80), roleKey)
            mstore(add(ptr, 0xa0), governedObjectId)
            mstore(add(ptr, 0xc0), objectTypeKey)
            mstore(add(ptr, 0xe0), subjectId)
            mstore(add(ptr, 0x100), stage)
            mstore(add(ptr, 0x120), status)
            mstore(add(ptr, 0x140), evidenceId)
            mstore(add(ptr, 0x160), disclosurePolicyId)
            mstore(add(ptr, 0x180), authorityId)
            mstore(add(ptr, 0x1a0), reasonHash)
            digest := keccak256(ptr, 0x1c0)
        }
    }

    function _transitionDecisionHash(TransitionPolicyInput calldata input) private pure returns (bytes32 digest) {
        bytes32 targetHash;
        bytes32 sourceHash;
        {
            bytes32 appId = input.context.appId;
            bytes32 workflowKey = input.context.workflowKey;
            uint256 packageId = input.context.packageId;
            bytes32 actionKey = input.actionKey;
            bytes32 roleKey = input.context.roleKey;
            uint256 recognisedStateId = input.context.recognisedStateId;
            uint256 governedObjectId = input.context.governedObjectId;
            bytes32 objectTypeKey = input.context.objectTypeKey;
            bytes32 subjectId = input.context.subjectId;
            AVACoreTypes.Stage stage = input.context.stage;
            AVACoreTypes.RecognisedStateStatus fromStatus = input.context.fromStatus;
            AVACoreTypes.RecognisedStateStatus toStatus = input.context.toStatus;
            AVACoreTypes.TransitionKind transitionKind = input.context.transitionKind;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, appId)
                mstore(add(ptr, 0x20), workflowKey)
                mstore(add(ptr, 0x40), packageId)
                mstore(add(ptr, 0x60), actionKey)
                mstore(add(ptr, 0x80), roleKey)
                mstore(add(ptr, 0xa0), recognisedStateId)
                mstore(add(ptr, 0xc0), governedObjectId)
                mstore(add(ptr, 0xe0), objectTypeKey)
                mstore(add(ptr, 0x100), subjectId)
                mstore(add(ptr, 0x120), stage)
                mstore(add(ptr, 0x140), fromStatus)
                mstore(add(ptr, 0x160), toStatus)
                mstore(add(ptr, 0x180), transitionKind)
                targetHash := keccak256(ptr, 0x1a0)
            }
        }
        {
            uint256 targetVersionId = input.targetVersionId;
            uint256 decisionPackageId = input.decisionPackageId;
            uint256 decisionEvidenceId = input.decisionEvidenceId;
            uint256 sourceRecordId = input.sourceRecordId;
            uint256 disclosureTargetId = input.disclosureTargetId;
            uint256 evidenceId = input.evidenceId;
            uint256 disclosurePolicyId = input.disclosurePolicyId;
            bytes32 authorityId = input.context.authorityId;
            bytes32 reasonHash = input.reasonHash;
            bytes32 domain = TRANSITION_DECISION_DOMAIN;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, targetVersionId)
                mstore(add(ptr, 0x20), decisionPackageId)
                mstore(add(ptr, 0x40), decisionEvidenceId)
                mstore(add(ptr, 0x60), sourceRecordId)
                mstore(add(ptr, 0x80), disclosureTargetId)
                mstore(add(ptr, 0xa0), evidenceId)
                mstore(add(ptr, 0xc0), disclosurePolicyId)
                mstore(add(ptr, 0xe0), authorityId)
                mstore(add(ptr, 0x100), reasonHash)
                sourceHash := keccak256(ptr, 0x120)
                mstore(ptr, domain)
                mstore(add(ptr, 0x20), targetHash)
                mstore(add(ptr, 0x40), sourceHash)
                digest := keccak256(ptr, 0x60)
            }
        }
    }
}
