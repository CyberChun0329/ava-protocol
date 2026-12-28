// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACapabilityKeys} from "../AVACapabilityKeys.sol";
import {IAVARequestPolicy} from "../interfaces/IAVARequestPolicy.sol";
import {IAVAApplicationModule} from "../../interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {
    IAVAAttributionModule,
    IAVAVerificationModule,
    IAVATransitionRuleModule,
    IAVAEvidencePolicyModule,
    IAVAEvidenceLifecycleModule,
    IAVADisclosurePolicyModule,
    IAVAChallengePolicyModule,
    IAVAAuthorityPolicyModule,
    IAVAStandingPolicyModule,
    IAVAAllocationPolicyModule,
    IAVAConsequencePolicyModule,
    IAVAFieldPolicyModule,
    IAVAAntiAbusePolicyModule
} from "../interfaces/IAVACoreRuleModules.sol";

/// @notice Structural exact-request checks only; no institutional sufficiency judgment.
interface IAVARequestSupportOwner {
    function SUPPORT() external view returns (address);
    function RULE_PACKAGE_REGISTRY() external view returns (address);
}

interface IAVACoreRulePackageAllocationLookup {
    function getPackageScope(uint256 packageId) external view returns (bytes32 appId, bytes32 workflowKey);
    function getModule(uint256 packageId, bytes32 capabilityKey) external view returns (address);
}

interface IAVARequestPolicyWrapper {
    function INNER_REQUEST_POLICY() external view returns (address);
}

library DefaultCoreExactRequestLib {
    bytes32 private constant REQUEST_COMMITMENT_DOMAIN = keccak256("ava.request-allocation.commitment.v1");

    error InvalidRequestPolicyContext(uint256 requestId);

    function _readAddress(address target, bytes4 selector) private view returns (bool ok, address value) {
        uint256 word;
        assembly ("memory-safe") {
            mstore(0x00, selector)
            ok := staticcall(gas(), target, 0x00, 0x04, 0x00, 0x20)
            if ok {
                ok := eq(returndatasize(), 0x20)
                word := mload(0x00)
            }
        }
        if (!ok || word >> 160 != 0) return (false, address(0));
        return (true, address(uint160(word)));
    }

    function _isBoundAllocationInScope(address registry, uint256 packageId, bytes32 appId, bytes32 workflowKey)
        private
        view
        returns (bool ok)
    {
        bytes4 scopeSel = IAVACoreRulePackageAllocationLookup.getPackageScope.selector;
        bytes4 moduleSel = IAVACoreRulePackageAllocationLookup.getModule.selector;
        bytes32 allocKey = AVACapabilityKeys.ALLOCATION;
        assembly ("memory-safe") {
            mstore(0x00, scopeSel)
            mstore(0x04, packageId)
            ok := staticcall(gas(), registry, 0x00, 0x24, 0x00, 0x40)
            if ok {
                ok := and(eq(returndatasize(), 0x40), and(eq(mload(0x00), appId), eq(mload(0x20), workflowKey)))
            }
            if ok {
                let ptr := mload(0x40)
                mstore(ptr, moduleSel)
                mstore(add(ptr, 0x04), packageId)
                mstore(add(ptr, 0x24), allocKey)
                ok := staticcall(gas(), registry, ptr, 0x44, 0x00, 0x20)
                if ok { ok := and(eq(returndatasize(), 0x20), eq(mload(0x00), caller())) }
            }
        }
    }

    function isRequestCaller(address extension, bytes32 appId, bytes32 workflowKey, uint256 packageId)
        internal
        view
        returns (bool)
    {
        if (msg.sender == extension) return true;
        (bool ok, address support) = _readAddress(extension, IAVARequestSupportOwner.SUPPORT.selector);
        if (!ok) return false;
        if (support != address(0) && msg.sender == support) return true;
        address inner;
        (ok, inner) = _readAddress(msg.sender, IAVARequestPolicyWrapper.INNER_REQUEST_POLICY.selector);
        if (!ok || inner != address(this)) return false;
        address registry;
        (ok, registry) = _readAddress(extension, IAVARequestSupportOwner.RULE_PACKAGE_REGISTRY.selector);
        if (!ok || registry == address(0)) return false;
        return _isBoundAllocationInScope(registry, packageId, appId, workflowKey);
    }

    function validateExactSupport(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.Witness[] calldata witness
    ) internal view {
        if (
            request.requestAllocation == address(0) || request.requestId == 0 || request.appId == bytes32(0)
                || request.workflowKey == bytes32(0) || request.packageId == 0
                || !isRequestCaller(request.requestAllocation, request.appId, request.workflowKey, request.packageId)
                || request.primaryRecognisedStateId == 0 || request.executor == address(0)
                || request.responseClass == bytes32(0) || request.parametersHash == bytes32(0)
                || request.burdenHash == bytes32(0) || request.validUntil <= block.timestamp || !request.exactCommitment
                || witness.length != 1
        ) revert InvalidRequestPolicyContext(request.requestId);
        IAVARequestPolicy.Witness calldata source = witness[0];
        if (
            source.recognisedStateId != request.primaryRecognisedStateId || source.transitionId == 0
                || source.governedObjectId == 0 || source.packageId != request.packageId
                || source.objectTypeKey == bytes32(0) || source.subjectId == bytes32(0) || source.evidenceReceiptId == 0
                || source.scope.claimHash != request.commitment || source.scope.useHash != request.responseClass
                || source.scope.burdenHash != request.burdenHash || request.commitment != requestCommitment(request)
        ) revert InvalidRequestPolicyContext(request.requestId);
    }

    function requireDecisionContext(uint256 requestId, IAVARequestPolicy.DecisionContext calldata decision)
        internal
        view
    {
        // Canonical role/action authority is checked by the request extension.
        if (
            decision.roleKey == bytes32(0) || decision.authorityId == bytes32(0) || decision.actor == address(0)
                || decision.evaluatedAt != block.timestamp
        ) revert InvalidRequestPolicyContext(requestId);
    }

    function requestCommitment(IAVARequestPolicy.RequestContext calldata request) internal view returns (bytes32 h) {
        bytes32 domain = REQUEST_COMMITMENT_DOMAIN;
        address requestAllocation = request.requestAllocation;
        bytes32 appId = request.appId;
        address executor = request.executor;
        bytes32 responseClass = request.responseClass;
        bytes32 parametersHash = request.parametersHash;
        bytes32 burdenHash = request.burdenHash;
        uint64 validUntil = request.validUntil;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), and(requestAllocation, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x60), appId)
            mstore(add(ptr, 0x80), and(executor, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0xa0), responseClass)
            mstore(add(ptr, 0xc0), parametersHash)
            mstore(add(ptr, 0xe0), burdenHash)
            mstore(add(ptr, 0x100), and(validUntil, 0xffffffffffffffff))
            h := keccak256(ptr, 0x120)
        }
    }
}

/// @notice Open exact-request policy base with a virtual support hook; does not opt into combined validation.
abstract contract DefaultCoreExactRequestPolicy is IAVARequestPolicy {
    error InvalidRequestPolicyContext(uint256 requestId);

    function validateResponseSupport(RequestContext calldata request, Witness[] calldata witness) external view {
        _validateResponseSupport(request, witness);
    }

    function validateRequestAllocation(
        RequestContext calldata request,
        Witness[] calldata witness,
        DecisionContext calldata decision
    ) external view {
        _validateResponseSupport(request, witness);
        DefaultCoreExactRequestLib.requireDecisionContext(request.requestId, decision);
    }

    function _validateResponseSupport(RequestContext calldata request, Witness[] calldata witness)
        internal
        view
        virtual
    {
        if (
            request.requestAllocation == address(0) || request.requestId == 0 || request.appId == bytes32(0)
                || request.workflowKey == bytes32(0) || request.packageId == 0
                || !DefaultCoreExactRequestLib.isRequestCaller(
                    request.requestAllocation, request.appId, request.workflowKey, request.packageId
                ) || request.primaryRecognisedStateId == 0 || request.executor == address(0)
                || request.responseClass == bytes32(0) || request.parametersHash == bytes32(0)
                || request.burdenHash == bytes32(0) || request.validUntil <= block.timestamp || !request.exactCommitment
                || witness.length != 1
        ) revert InvalidRequestPolicyContext(request.requestId);
        Witness calldata source = witness[0];
        if (
            source.recognisedStateId != request.primaryRecognisedStateId || source.transitionId == 0
                || source.governedObjectId == 0 || source.packageId != request.packageId
                || source.objectTypeKey == bytes32(0) || source.subjectId == bytes32(0) || source.evidenceReceiptId == 0
                || source.scope.claimHash != request.commitment || source.scope.useHash != request.responseClass
                || source.scope.burdenHash != request.burdenHash
                || request.commitment != DefaultCoreExactRequestLib.requestCommitment(request)
        ) revert InvalidRequestPolicyContext(request.requestId);
    }
}

/// @notice Shared stateless implementation for the default core policy capabilities.
/// @dev Capability keys remain independently bound and replaceable in each rule package.
contract DefaultAVACorePolicyBundle is
    IAVAAttributionModule,
    IAVAVerificationModule,
    IAVATransitionRuleModule,
    IAVAEvidencePolicyModule,
    IAVAEvidenceLifecycleModule,
    IAVADisclosurePolicyModule,
    IAVAChallengePolicyModule,
    IAVAAuthorityPolicyModule,
    IAVAStandingPolicyModule,
    IAVAAllocationPolicyModule,
    IAVARequestPolicy,
    IAVAConsequencePolicyModule,
    IAVAFieldPolicyModule,
    IAVAAntiAbusePolicyModule,
    RuleModuleIdentity
{
    /// @dev Signals AVARequestSupport that validateRequestAllocation already enforces validateResponseSupport.
    ///      Neither external entry point is virtual, so subclasses cannot alter support validation.
    bytes4 public constant COMBINED_DECISION_VALIDATION = IAVARequestPolicy.validateRequestAllocation.selector;

    error InvalidRequestPolicyContext(uint256 requestId);

    function validateResponseSupport(RequestContext calldata request, Witness[] calldata witness) external view {
        DefaultCoreExactRequestLib.validateExactSupport(request, witness);
    }

    function validateRequestAllocation(
        RequestContext calldata request,
        Witness[] calldata witness,
        DecisionContext calldata decision
    ) external view {
        DefaultCoreExactRequestLib.validateExactSupport(request, witness);
        DefaultCoreExactRequestLib.requireDecisionContext(request.requestId, decision);
    }

    function validateAttribution(IAVAApplicationModule.GovernedObjectContext calldata) external pure {}

    function validateVerification(IAVAApplicationModule.RecognisedStateFormationContext calldata) external pure {}

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata) external pure {}

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external pure {}

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata)
        external
        pure
        override(IAVAEvidencePolicyModule, IAVAEvidenceLifecycleModule)
    {}

    function validateEvidenceLifecycle(EvidenceLifecycleContext calldata) external pure {}

    function validateDisclosure(DisclosureContext calldata) external pure {}

    function validateChallenge(ChallengeContext calldata) external pure {}

    function validateAuthority(AuthorityContext calldata) external pure {}

    function validateStanding(StandingPolicyContext calldata) external pure {}

    function validateAllocation(AllocationPolicyContext calldata) external pure {}

    function validateConsequence(IAVAApplicationModule.DownstreamRecordContext calldata) external pure {}

    function validateFieldPolicy(FieldPolicyContext calldata) external pure {}

    function validateAntiAbuse(AntiAbuseContext calldata) external pure {}
}

contract DefaultCoreAttributionModule is IAVAAttributionModule, RuleModuleIdentity {
    function validateAttribution(IAVAApplicationModule.GovernedObjectContext calldata) external pure {}
}

contract DefaultCoreVerificationModule is IAVAVerificationModule, RuleModuleIdentity {
    function validateVerification(IAVAApplicationModule.RecognisedStateFormationContext calldata) external pure {}
}

contract DefaultCoreTransitionRuleModule is IAVATransitionRuleModule, RuleModuleIdentity {
    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata) external pure {}
}

contract DefaultCoreEvidencePolicyModule is IAVAEvidencePolicyModule, RuleModuleIdentity {
    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external pure {}

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure {}
}

contract DefaultCoreEvidenceLifecycleModule is IAVAEvidenceLifecycleModule, RuleModuleIdentity {
    function validateEvidenceLifecycle(EvidenceLifecycleContext calldata) external pure {}

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure {}
}

contract DefaultCoreDisclosurePolicyModule is IAVADisclosurePolicyModule, RuleModuleIdentity {
    function validateDisclosure(DisclosureContext calldata) external pure {}
}

contract DefaultCoreChallengePolicyModule is IAVAChallengePolicyModule, RuleModuleIdentity {
    function validateChallenge(ChallengeContext calldata) external pure {}
}

contract DefaultCoreAuthorityPolicyModule is IAVAAuthorityPolicyModule, RuleModuleIdentity {
    function validateAuthority(AuthorityContext calldata) external pure {}
}

contract DefaultCoreStandingPolicyModule is IAVAStandingPolicyModule, RuleModuleIdentity {
    function validateStanding(StandingPolicyContext calldata) external pure {}
}

contract DefaultCoreAllocationPolicyModule is
    IAVAAllocationPolicyModule,
    DefaultCoreExactRequestPolicy,
    RuleModuleIdentity
{
    function validateAllocation(AllocationPolicyContext calldata) external view virtual {}
}

contract DefaultCoreConsequencePolicyModule is IAVAConsequencePolicyModule, RuleModuleIdentity {
    function validateConsequence(IAVAApplicationModule.DownstreamRecordContext calldata) external pure {}
}
