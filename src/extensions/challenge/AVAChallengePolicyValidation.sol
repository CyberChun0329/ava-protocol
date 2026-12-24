// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVACoreTransitionRules} from "../../core/AVACoreTransitionRules.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVAWorkflowPolicyRouter} from "../../core/AVAWorkflowPolicyRouter.sol";
import {IRuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {AVAChallengeExtension} from "./AVAChallengeExtension.sol";

interface IAVATransitionGuardWrapper {
    function INNER_TRANSITION_GUARD() external view returns (address);
    function INNER_TRANSITION_GUARD_IDENTITY() external view returns (bytes32);
}

/// @notice Challenge policy checks that run in the context of AVAChallengeExtension.
library AVAChallengePolicyValidation {
    struct RouterPolicyArgs {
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
        bytes32 authorityId;
        bytes32 decisionHash;
        address actor;
        bool validateAuthority;
    }

    function validateFiling(
        AVAGovernanceKernel kernel,
        AVAAuthorityMatrix authorityMatrix,
        AVAIdentityRegistry identityRegistry,
        AVACoreRulePackageRegistry rulePackageRegistry,
        AVAWorkflowPolicyRouter router,
        AVAChallengeExtension.ChallengeFilingInput calldata input
    )
        external
        view
        returns (
            AVAGovernanceKernel.RecognisedStateReference memory challengeState,
            AVAGovernanceKernel.GovernedObjectReference memory challengeObject,
            AVAGovernanceKernel.RecognisedStateReference memory target
        )
    {
        challengeState = kernel.getRecognisedStateReference(input.challengeRecognisedStateId);
        target = kernel.getRecognisedStateReference(input.challengedRecognisedStateId);
        if (
            challengeState.id == target.id || challengeState.appId != input.appId
                || challengeState.workflowKey != input.workflowKey || challengeState.packageId != input.packageId
                || challengeState.stage != AVACoreTypes.Stage.Verification
                || challengeState.status != AVACoreTypes.RecognisedStateStatus.Registered || target.appId != input.appId
                || !AVACoreTransitionRules.isChallengeTarget(target.status)
        ) revert AVACoreTypes.InvalidState(input.challengeRecognisedStateId);
        challengeObject = kernel.getGovernedObjectReference(challengeState.governedObjectId);
        if (challengeObject.id == target.governedObjectId || challengeObject.parentObjectId != target.governedObjectId) {
            revert AVACoreTypes.InvalidState(input.challengeRecognisedStateId);
        }

        authorityMatrix.requireAuthorisedSubject(
            msg.sender, input.appId, input.roleKey, AVACoreTypes.ACTION_FILE_CHALLENGE, challengeState.subjectId
        );
        if (
            kernel.sourceBoundTransitionRequesterByPackage(input.packageId) != address(this)
                || !_isBoundGuardOrWrapper(kernel, input.packageId, address(this))
        ) revert AVACoreTypes.InvalidState(input.packageId);

        bool crossPackage = target.packageId != input.packageId;
        if (crossPackage) {
            AVACoreRulePackageRegistry.VerifiedPackageContext memory challengePackage =
                rulePackageRegistry.getVerifiedPackageContext(input.packageId);
            AVACoreRulePackageRegistry.VerifiedPackageContext memory targetPackage =
                rulePackageRegistry.getVerifiedPackageContext(target.packageId);
            if (
                challengePackage.appId != input.appId || challengePackage.workflowKey != input.workflowKey
                    || targetPackage.appId != input.appId
                    || challengePackage.compatibilityKey != targetPackage.compatibilityKey
                    || kernel.sourceBoundTransitionRequesterByPackage(target.packageId) != address(this)
                    || !_isBoundGuardOrWrapper(kernel, target.packageId, address(this))
            ) revert AVACoreTypes.InvalidState(input.packageId);
        }

        // The source-bound transition checks the filing evidence and its scope. Here the caller
        // is already the authorised challenger. Exclude the account whose state is challenged.
        if (identityRegistry.getSubjectContext(target.subjectId).account == msg.sender) {
            revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_FILE_CHALLENGE);
        }

        bytes32 targetObjectTypeKey =
            crossPackage ? kernel.getGovernedObjectReference(target.governedObjectId).objectTypeKey : bytes32(0);
        _callRouterChallengePolicies(
            address(router),
            RouterPolicyArgs({
                appId: input.appId,
                workflowKey: input.workflowKey,
                packageId: input.packageId,
                actionKey: AVACoreTypes.ACTION_FILE_CHALLENGE,
                roleKey: input.roleKey,
                stage: AVACoreTypes.Stage.Verification,
                objectTypeKey: challengeObject.objectTypeKey,
                challengeId: 0,
                recognisedStateId: target.id,
                actorSubjectId: challengeState.subjectId,
                targetSubjectId: target.subjectId,
                outcomeKey: bytes32(0),
                targetStatus: target.status,
                authorityId: challengeState.subjectId,
                decisionHash: bytes32(0),
                actor: msg.sender,
                validateAuthority: false
            }),
            crossPackage,
            target.appId,
            target.workflowKey,
            target.packageId,
            target.stage,
            targetObjectTypeKey
        );
    }

    function validateStored(
        AVAGovernanceKernel kernel,
        AVAWorkflowPolicyRouter router,
        uint256 challengeId,
        bytes32 appId,
        bytes32 workflowKey,
        AVAChallengeExtension.StoredChallengeRecord storage challenge,
        AVAGovernanceKernel.RecognisedStateReference memory target,
        AVAChallengeExtension.StoredPolicyInput memory input
    ) external view returns (bytes32 decisionHash) {
        bytes32 objectTypeKey = kernel.getGovernedObjectReference(target.governedObjectId).objectTypeKey;
        uint256 packageId = challenge.packageId;
        uint256 targetPackageId = challenge.targetPackageId;
        uint256 evidenceReceiptId = challenge.evidenceReceiptId;
        uint256 decisionEvidenceReceiptId = challenge.decisionEvidenceReceiptId;
        uint256 targetLastTransitionId = target.lastTransitionId;
        bytes32 actionKey = input.actionKey;
        uint256 outcomeVal = uint8(input.outcome);
        bytes32 reasonHash = input.reasonHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, challengeId)
            mstore(add(ptr, 0x20), actionKey)
            mstore(add(ptr, 0x40), targetLastTransitionId)
            mstore(add(ptr, 0x60), outcomeVal)
            mstore(add(ptr, 0x80), reasonHash)
            mstore(add(ptr, 0xa0), packageId)
            mstore(add(ptr, 0xc0), targetPackageId)
            mstore(add(ptr, 0xe0), evidenceReceiptId)
            mstore(add(ptr, 0x100), decisionEvidenceReceiptId)
            decisionHash := keccak256(ptr, 0x120)
        }
        _callRouterChallengePolicies(
            address(router),
            RouterPolicyArgs({
                appId: appId,
                workflowKey: workflowKey,
                packageId: packageId,
                actionKey: actionKey,
                roleKey: input.roleKey,
                stage: target.stage,
                objectTypeKey: objectTypeKey,
                challengeId: challengeId,
                recognisedStateId: target.id,
                actorSubjectId: input.authorityId,
                targetSubjectId: target.subjectId,
                outcomeKey: bytes32(outcomeVal),
                targetStatus: target.status,
                authorityId: input.authorityId,
                decisionHash: decisionHash,
                actor: input.authorityActor,
                validateAuthority: true
            }),
            targetPackageId != packageId,
            target.appId,
            target.workflowKey,
            targetPackageId,
            target.stage,
            objectTypeKey
        );
    }

    function _isBoundGuardOrWrapper(AVAGovernanceKernel kernel, uint256 packageId, address requester)
        private
        view
        returns (bool)
    {
        address guard = address(kernel.transitionGuardByPackage(packageId));
        if (guard == requester) return true;
        if (guard == address(0)) return false;
        bytes32 expectedGuardIdentity = kernel.transitionGuardIdentityByPackage(packageId);
        bytes32 expectedReqIdentity = kernel.sourceBoundTransitionRequesterIdentityByPackage(packageId);
        if (expectedGuardIdentity == bytes32(0) || expectedReqIdentity == bytes32(0)) return false;
        try IRuleModuleIdentity(guard).moduleIdentityHash() returns (bytes32 guardIdentity) {
            if (guardIdentity != expectedGuardIdentity) return false;
        } catch {
            return false;
        }
        try IAVATransitionGuardWrapper(guard).INNER_TRANSITION_GUARD() returns (address innerGuard) {
            if (innerGuard != requester) return false;
        } catch {
            return false;
        }
        try IAVATransitionGuardWrapper(guard).INNER_TRANSITION_GUARD_IDENTITY() returns (bytes32 innerIdentity) {
            return innerIdentity == expectedReqIdentity;
        } catch {
            return false;
        }
    }

    function _callRouterChallengePolicies(
        address router,
        RouterPolicyArgs memory a,
        bool callTarget,
        bytes32 targetAppId,
        bytes32 targetWorkflowKey,
        uint256 targetPackageId,
        AVACoreTypes.Stage targetStage,
        bytes32 targetObjectTypeKey
    ) private view {
        bytes4 sel = AVAWorkflowPolicyRouter.validateChallengePolicies.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, sel)
            // RouterPolicyArgs omits evidenceId/disclosurePolicyId because validateDisclosure is always 0.
            mcopy(add(ptr, 0x04), a, 0x1a0)
            mstore(add(ptr, 0x1a4), 0)
            mstore(add(ptr, 0x1c4), 0)
            mcopy(add(ptr, 0x1e4), add(a, 0x1a0), 0x60)
            mstore(add(ptr, 0x244), 0)
            mstore(add(ptr, 0x264), mload(add(a, 0x200)))
            if iszero(extcodesize(router)) { revert(0, 0) }
            if iszero(staticcall(gas(), router, ptr, 0x284, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if callTarget {
                mstore(add(ptr, 0x04), targetAppId)
                mstore(add(ptr, 0x24), targetWorkflowKey)
                mstore(add(ptr, 0x44), targetPackageId)
                mstore(add(ptr, 0xa4), targetStage)
                mstore(add(ptr, 0xc4), targetObjectTypeKey)
                if iszero(staticcall(gas(), router, ptr, 0x284, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }
    }
}
