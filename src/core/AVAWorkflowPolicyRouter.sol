// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IAVAApplicationModule} from "../interfaces/IAVAApplicationModule.sol";
import {AVACapabilityKeys} from "./AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "./AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVACoreCallHelpers} from "./AVACoreCallHelpers.sol";
import {AVADisclosurePolicyRegistry} from "./AVADisclosurePolicyRegistry.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";
import {AVAIdentityRegistry} from "./AVAIdentityRegistry.sol";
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

    // Field order and memory layout are relied upon by assembly ABI encoding in _validateSharedPolicies.
    struct SharedPolicyContext {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 actionKey;
        bytes32 roleKey;
        AVACoreTypes.Stage stage;
        bytes32 objectTypeKey;
        bytes32 subjectId;
        uint256 evidenceId;
        uint256 disclosurePolicyId;
        uint256 evidenceTargetId;
        uint256 authorityTargetId;
        uint256 optionalTargetId;
        bytes32 authorityId;
        address actor;
        bytes32 decisionHash;
        bytes32 evidenceTypeHash;
        AVACoreTypes.EvidenceStatus evidenceStatus;
        bool skipEvidenceUse;
    }

    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVADisclosurePolicyRegistry public immutable DISCLOSURE_REGISTRY;
    AVAIdentityRegistry private immutable IDENTITY_REGISTRY;

    constructor(
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_,
        AVADisclosurePolicyRegistry disclosureRegistry_
    ) {
        if (
            !AVACoreTypes.hasContractCode(address(rulePackageRegistry_))
                || !AVACoreTypes.hasContractCode(address(evidenceRegistry_))
                || !AVACoreTypes.hasContractCode(address(disclosureRegistry_))
        ) revert AVACoreTypes.EmptyValue();
        if (
            address(evidenceRegistry_.RULE_PACKAGE_REGISTRY()) != address(rulePackageRegistry_)
                || address(evidenceRegistry_.DISCLOSURE_REGISTRY()) != address(disclosureRegistry_)
        ) revert AVACoreTypes.InvalidState(0);
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
        EVIDENCE_REGISTRY = evidenceRegistry_;
        DISCLOSURE_REGISTRY = disclosureRegistry_;
        IDENTITY_REGISTRY = evidenceRegistry_.IDENTITY_REGISTRY();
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
        _validateFormationWithModules(modules, input, evidenceTypeHash, evidenceStatus);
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
        _requireDecisionEvidence(input, modules.rulePackage, address(modules.evidencePolicy));
        _validateTransitionWithModules(modules, input, evidenceTypeHash, evidenceStatus);
    }

    function _validateFormationWithModules(
        WorkflowModules memory modules,
        FormationPolicyInput calldata input,
        bytes32 evidenceTypeHash,
        AVACoreTypes.EvidenceStatus evidenceStatus
    ) private view {
        _callFormationModules(address(modules.application), address(modules.verification));
        _validateSharedPolicies(
            modules,
            SharedPolicyContext({
                appId: input.context.appId,
                workflowKey: input.context.workflowKey,
                packageId: input.context.packageId,
                actionKey: AVACoreTypes.ACTION_FORM_RECOGNISED_STATE,
                roleKey: input.context.roleKey,
                stage: input.context.stage,
                objectTypeKey: input.context.objectTypeKey,
                subjectId: input.context.subjectId,
                evidenceId: input.evidenceId,
                disclosurePolicyId: input.disclosurePolicyId,
                evidenceTargetId: input.context.governedObjectId,
                authorityTargetId: input.context.governedObjectId,
                optionalTargetId: input.context.governedObjectId,
                authorityId: input.context.authorityId,
                actor: input.context.actor,
                decisionHash: _formationDecisionHash(input),
                evidenceTypeHash: evidenceTypeHash,
                evidenceStatus: evidenceStatus,
                skipEvidenceUse: false
            })
        );
    }

    function _validateTransitionWithModules(
        WorkflowModules memory modules,
        TransitionPolicyInput calldata input,
        bytes32 evidenceTypeHash,
        AVACoreTypes.EvidenceStatus evidenceStatus
    ) private view {
        _callTransitionModules(address(modules.application), address(modules.transitionRule));
        bytes32 decisionHash = input.decisionHash == bytes32(0) ? _transitionDecisionHash(input) : input.decisionHash;
        bool skipEvidenceUse = input.allowInactiveEvidence && input.sourceRecordId == 0
            && input.context.toStatus == AVACoreTypes.RecognisedStateStatus.Frozen;
        _validateSharedPolicies(
            modules,
            SharedPolicyContext({
                appId: input.context.appId,
                workflowKey: input.context.workflowKey,
                packageId: input.context.packageId,
                actionKey: input.actionKey,
                roleKey: input.context.roleKey,
                stage: input.context.stage,
                objectTypeKey: input.context.objectTypeKey,
                subjectId: input.context.subjectId,
                evidenceId: input.evidenceId,
                disclosurePolicyId: input.disclosurePolicyId,
                evidenceTargetId: input.disclosureTargetId == 0
                    ? input.context.recognisedStateId
                    : input.disclosureTargetId,
                authorityTargetId: input.sourceRecordId == 0 ? input.context.recognisedStateId : input.sourceRecordId,
                optionalTargetId: input.context.recognisedStateId,
                authorityId: input.context.authorityId,
                actor: input.context.actor,
                decisionHash: decisionHash,
                evidenceTypeHash: evidenceTypeHash,
                evidenceStatus: evidenceStatus,
                skipEvidenceUse: skipEvidenceUse
            })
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
        address challengePolicy = address(modules.challengePolicy);
        address antiAbusePolicy = address(modules.antiAbusePolicy);
        bytes32 appId = input.appId;
        bytes32 workflowKey = input.workflowKey;
        uint256 packageId = input.packageId;
        bytes32 actionKey = input.actionKey;
        bytes32 roleKey = input.roleKey;
        bytes32 actorSubjectId = input.actorSubjectId;
        bytes32 targetSubjectId = input.targetSubjectId;
        bytes32 authorityId = input.authorityId;
        address actor = input.actor;
        bytes4 chSel = IAVAChallengePolicyModule.validateChallenge.selector;
        {
            uint256 challengeId = input.challengeId;
            uint256 recognisedStateId = input.recognisedStateId;
            bytes32 outcomeKey = input.outcomeKey;
            uint256 targetStatusWord = uint8(input.targetStatus);
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, chSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0x24), workflowKey)
                mstore(add(ptr, 0x44), packageId)
                mstore(add(ptr, 0x64), actionKey)
                mstore(add(ptr, 0x84), roleKey)
                mstore(add(ptr, 0xa4), challengeId)
                mstore(add(ptr, 0xc4), recognisedStateId)
                mstore(add(ptr, 0xe4), actorSubjectId)
                mstore(add(ptr, 0x104), targetSubjectId)
                mstore(add(ptr, 0x124), outcomeKey)
                mstore(add(ptr, 0x144), targetStatusWord)
                mstore(add(ptr, 0x164), authorityId)
                mstore(add(ptr, 0x184), actor)
                if iszero(staticcall(gas(), challengePolicy, ptr, 0x1a4, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }
        if (input.validateDisclosure) _validateChallengeDisclosure(modules.disclosurePolicy, input);
        bool validateAuthority = input.validateAuthority;
        if (validateAuthority && input.decisionHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        if (validateAuthority || antiAbusePolicy != address(0)) {
            uint256 targetId = input.challengeId == 0 ? input.recognisedStateId : input.challengeId;
            address authPolicy = address(modules.authorityPolicy);
            uint256 stageWord = uint8(input.stage);
            bytes32 objectTypeKey = input.objectTypeKey;
            bytes32 decisionHash = input.decisionHash;
            bytes4 authSel = IAVAAuthorityPolicyModule.validateAuthority.selector;
            bytes4 antiSel = IAVAAntiAbusePolicyModule.validateAntiAbuse.selector;
            assembly ("memory-safe") {
                function callOrRevert(target, p, len) {
                    if iszero(staticcall(gas(), target, p, len, 0, 0)) {
                        returndatacopy(p, 0, returndatasize())
                        revert(p, returndatasize())
                    }
                }
                let ptr := mload(0x40)
                // Common tail of prefix across AuthorityContext and AntiAbuseContext plus objectTypeKey at 0xc4.
                mstore(add(ptr, 0x24), workflowKey)
                mstore(add(ptr, 0x44), packageId)
                mstore(add(ptr, 0x64), actionKey)
                mstore(add(ptr, 0x84), roleKey)
                mstore(add(ptr, 0xc4), objectTypeKey)

                if validateAuthority {
                    mstore(ptr, authSel)
                    mstore(add(ptr, 0x04), appId)
                    mstore(add(ptr, 0xa4), stageWord)
                    mstore(add(ptr, 0xe4), targetId)
                    mstore(add(ptr, 0x104), targetSubjectId)
                    mstore(add(ptr, 0x124), authorityId)
                    mstore(add(ptr, 0x144), decisionHash)
                    mstore(add(ptr, 0x164), actor)
                    callOrRevert(authPolicy, ptr, 0x184)
                }

                if antiAbusePolicy {
                    mstore(ptr, antiSel)
                    mstore(add(ptr, 0x04), appId)
                    mstore(add(ptr, 0xa4), targetId)
                    mstore(add(ptr, 0xe4), actorSubjectId)
                    mstore(add(ptr, 0x104), targetSubjectId)
                    mstore(add(ptr, 0x124), authorityId)
                    mstore(add(ptr, 0x144), actor)
                    callOrRevert(antiAbusePolicy, ptr, 0x164)
                }
            }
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
        AVACoreRulePackageRegistry.VerifiedPackageContext memory targetPackage,
        address targetEvidencePolicy
    ) private view {
        if (input.decisionPackageId == 0 || input.decisionEvidenceId == 0) {
            revert AVACoreTypes.EmptyValue();
        }
        bool samePackage = input.decisionPackageId == targetPackage.packageId;
        AVACoreRulePackageRegistry.VerifiedPackageContext memory decisionPackage = targetPackage;
        address decisionEvidencePolicy = targetEvidencePolicy;
        if (!samePackage) {
            bytes32[] memory keys = new bytes32[](1);
            keys[0] = AVACapabilityKeys.EVIDENCE_POLICY;
            address[] memory decisionModules;
            (decisionPackage, decisionModules) =
                RULE_PACKAGE_REGISTRY.getVerifiedModulesCompact(input.decisionPackageId, keys);
            if (
                decisionPackage.appId != targetPackage.appId
                    || decisionPackage.compatibilityKey != targetPackage.compatibilityKey
            ) revert AVACoreTypes.InvalidState(input.decisionPackageId);
            decisionEvidencePolicy = decisionModules[0];
        } else if (
            input.decisionEvidenceId == input.evidenceId
                && (
                    !input.allowInactiveEvidence
                        || (input.sourceRecordId == 0
                            && input.context.toStatus == AVACoreTypes.RecognisedStateStatus.Frozen)
                )
        ) {
            return;
        }

        uint256 decisionEvidenceId = input.decisionEvidenceId;
        (
            bytes32 evAppId,
            bytes32 evWorkflowKey,
            uint256 evPackageId,
            bytes32 evTypeHash,
            bytes32 evSubjectId,
            uint256 evDisclosureId,
            AVACoreTypes.EvidenceStatus evStatus,
            bool isCorrection,
            bool isReview
        ) = AVACoreCallHelpers.getEvidenceValidationContext(EVIDENCE_REGISTRY, decisionEvidenceId, true);
        bool usesCorrectionEvidencePath = input.sourceRecordId != 0
            && ((input.context.transitionKind == AVACoreTypes.TransitionKind.ChallengeCorrection
                    && input.actionKey == AVACoreTypes.ACTION_RESOLVE_CHALLENGE)
                || (input.context.transitionKind == AVACoreTypes.TransitionKind.Restoration
                    && input.actionKey == AVACoreTypes.ACTION_APPLY_RESTORATION));
        if (
            evPackageId != input.decisionPackageId || evStatus != AVACoreTypes.EvidenceStatus.Active
                || evAppId != decisionPackage.appId || evWorkflowKey != decisionPackage.workflowKey
                || (usesCorrectionEvidencePath ? isReview : isCorrection)
        ) revert AVACoreTypes.InvalidState(decisionEvidenceId);
        if (
            evSubjectId != input.context.authorityId
                && (input.allowInactiveEvidence || evSubjectId != input.context.subjectId)
        ) {
            IDENTITY_REGISTRY.requireActiveSubjectReference(evSubjectId, evAppId);
        }

        AVACoreCallHelpers.requireUsableEvidenceUse(
            decisionEvidencePolicy,
            evAppId,
            evWorkflowKey,
            input.decisionPackageId,
            evSubjectId,
            decisionEvidenceId,
            evTypeHash,
            evDisclosureId
        );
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
        (
            bytes32 evAppId,
            bytes32 evWorkflowKey,
            uint256 evPackageId,
            bytes32 evTypeHash,
            bytes32 evSubjectId,
            uint256 evDisclosurePolicyId,
            AVACoreTypes.EvidenceStatus evStatus,
            ,
            bool isReview
        ) = AVACoreCallHelpers.getEvidenceValidationContext(EVIDENCE_REGISTRY, input.evidenceId, false);
        if (
            evAppId != input.appId || evWorkflowKey != input.workflowKey || evPackageId != input.packageId
                || evSubjectId != input.actorSubjectId || evDisclosurePolicyId != input.disclosurePolicyId
                || evStatus != AVACoreTypes.EvidenceStatus.Active || isReview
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
                evidenceTypeHash: evTypeHash,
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
            if iszero(staticcall(gas(), application, ptr, 0x164, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            let firstWord := mload(add(ptr, 0x04))
            mstore(ptr, verSel)
            mstore(add(ptr, 0x04), firstWord)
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
            if iszero(staticcall(gas(), application, ptr, 0x204, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            let firstWord := mload(add(ptr, 0x04))
            mstore(ptr, trSel)
            mstore(add(ptr, 0x04), firstWord)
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
        bytes32 evAppId;
        bytes32 evWorkflowKey;
        uint256 evPackageId;
        bytes32 evSubjectId;
        uint256 evDisclosureId;
        bool isCorrection;
        (evAppId, evWorkflowKey, evPackageId, evidenceTypeHash, evSubjectId, evDisclosureId, evidenceStatus, isCorrection,)
        = AVACoreCallHelpers.getEvidenceValidationContext(EVIDENCE_REGISTRY, evidenceId, false);
        if (
            (!allowInactiveEvidence && evidenceStatus != AVACoreTypes.EvidenceStatus.Active) || evAppId != appId
                || evWorkflowKey != workflowKey || evPackageId != packageId || evSubjectId != subjectId
                || evDisclosureId != disclosurePolicyId || isCorrection
        ) revert AVACoreTypes.InvalidState(evidenceId);
        if (!allowInactiveEvidence) {
            AVACoreCallHelpers.requireUsableEvidenceUse(
                evidencePolicy, appId, workflowKey, packageId, subjectId, evidenceId, evidenceTypeHash, disclosurePolicyId
            );
        }
    }

    function _validateSharedPolicies(WorkflowModules memory modules, SharedPolicyContext memory ctx) private view {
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
            function callOrRevert(target, p, len) {
                if iszero(staticcall(gas(), target, p, len, 0, 0)) {
                    returndatacopy(p, 0, returndatasize())
                    revert(p, returndatasize())
                }
            }
            let ptr := mload(0x40)
            let appId := mload(ctx)
            // Common tail of prefix: workflowKey, packageId, actionKey, roleKey, stage
            mstore(add(ptr, 0x24), mload(add(ctx, 0x20)))
            mstore(add(ptr, 0x44), mload(add(ctx, 0x40)))
            mstore(add(ptr, 0x64), mload(add(ctx, 0x60)))
            mstore(add(ptr, 0x84), mload(add(ctx, 0x80)))
            mstore(add(ptr, 0xa4), mload(add(ctx, 0xa0)))

            let objectTypeKey := mload(add(ctx, 0xc0))
            let subjectId := mload(add(ctx, 0xe0))
            let evidenceId := mload(add(ctx, 0x100))
            let disclosurePolicyId := mload(add(ctx, 0x120))
            let evidenceTargetId := mload(add(ctx, 0x140))
            let authorityId := mload(add(ctx, 0x1a0))
            let actor := mload(add(ctx, 0x1c0))
            let evidenceTypeHash := mload(add(ctx, 0x200))

            // 1. evidencePolicy.validateEvidenceUse (and evidenceLifecycle if distinct)
            if iszero(mload(add(ctx, 0x240))) {
                mstore(ptr, evUseSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0xc4), evidenceTargetId)
                mstore(add(ptr, 0xe4), objectTypeKey)
                mstore(add(ptr, 0x104), subjectId)
                mstore(add(ptr, 0x124), evidenceId)
                mstore(add(ptr, 0x144), evidenceTypeHash)
                mstore(add(ptr, 0x164), disclosurePolicyId)
                mstore(add(ptr, 0x184), mload(add(ctx, 0x220)))
                mstore(add(ptr, 0x1a4), authorityId)
                mstore(add(ptr, 0x1c4), actor)
                callOrRevert(evPolicy, ptr, 0x1e4)
                if iszero(eq(evLifecycle, evPolicy)) {
                    callOrRevert(evLifecycle, ptr, 0x1e4)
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
            callOrRevert(discPolicy, ptr, 0x1c4)

            // 3. authorityPolicy.validateAuthority (reuses 0x24..0xc4 including objectTypeKey)
            mstore(ptr, authSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0xe4), mload(add(ctx, 0x160)))
            mstore(add(ptr, 0x104), subjectId)
            mstore(add(ptr, 0x124), authorityId)
            mstore(add(ptr, 0x144), mload(add(ctx, 0x1e0)))
            mstore(add(ptr, 0x164), actor)
            callOrRevert(authPolicy, ptr, 0x184)

            // 4. Optional fieldPolicy.validateFieldPolicy
            if fieldPolicy {
                mstore(ptr, fieldSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0xc4), mload(add(ctx, 0x180)))
                mstore(add(ptr, 0xe4), objectTypeKey)
                mstore(add(ptr, 0x104), subjectId)
                mstore(add(ptr, 0x124), evidenceId)
                mstore(add(ptr, 0x144), authorityId)
                mstore(add(ptr, 0x164), actor)
                callOrRevert(fieldPolicy, ptr, 0x184)
            }

            // 5. Optional antiAbusePolicy.validateAntiAbuse
            if antiAbusePolicy {
                mstore(ptr, antiSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0xa4), mload(add(ctx, 0x180)))
                mstore(add(ptr, 0xc4), objectTypeKey)
                mstore(add(ptr, 0xe4), authorityId)
                mstore(add(ptr, 0x104), subjectId)
                mstore(add(ptr, 0x124), authorityId)
                mstore(add(ptr, 0x144), actor)
                callOrRevert(antiAbusePolicy, ptr, 0x164)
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
