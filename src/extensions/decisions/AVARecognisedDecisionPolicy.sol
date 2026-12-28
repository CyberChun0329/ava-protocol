// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {IAVAAllocationPolicyModule} from "../../core/interfaces/IAVACoreRuleModules.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {IAVADecisionRegistry} from "./IAVADecisionRegistry.sol";

interface IDecisionRequestOwner {
    function SUPPORT() external view returns (address);
}

/// @notice Require the request to match the decision selected from the policy's catalogue.
/// @dev Bind directly as `ALLOCATION` so `AVARequestSupport` can verify `DECISION_REGISTRY()` on decision bridges.
///      Decision-backed workflows that also require cross-kernel evidence bind `AVACrossKernelEvidencePolicy` as
///      `EVIDENCE_POLICY` rather than wrapping this contract as `INNER_REQUEST_POLICY`.
contract AVARecognisedDecisionPolicy is IAVARequestPolicy, IAVAAllocationPolicyModule, RuleModuleIdentity {
    address public immutable DECISION_REGISTRY;
    address public immutable REQUEST_ALLOCATION;
    address private immutable REQUEST_SUPPORT;
    bytes32 private immutable MODULE_CONFIG_HASH;
    error InvalidDecisionBinding();

    constructor(IAVADecisionRegistry registry) {
        if (!AVACoreTypes.hasContractCode(address(registry))) revert InvalidDecisionBinding();
        address requests = registry.REQUEST_ALLOCATION();
        if (!AVACoreTypes.hasContractCode(requests)) revert InvalidDecisionBinding();
        address support = IDecisionRequestOwner(requests).SUPPORT();
        if (!AVACoreTypes.hasContractCode(support)) revert InvalidDecisionBinding();
        DECISION_REGISTRY = address(registry);
        REQUEST_ALLOCATION = requests;
        REQUEST_SUPPORT = support;
        MODULE_CONFIG_HASH = keccak256(abi.encode(address(registry), requests, support));
    }

    function validateResponseSupport(RequestContext calldata request, Witness[] calldata witness) external view {
        witness;
        _requireBoundCaller(request);
        _forwardDecisionStatic(IAVADecisionRegistry.validateExecutionSupport.selector);
    }

    function validateRequestAllocation(
        RequestContext calldata request,
        Witness[] calldata,
        DecisionContext calldata decision
    ) external view virtual {
        _requireBoundCaller(request);
        if (decision.evaluatedAt != block.timestamp) revert InvalidDecisionBinding();
        // The support check covered the catalogue. Recheck the selected witnesses and decision here.
        IAVADecisionRegistry(DECISION_REGISTRY).validateExecutionDecision(request, decision);
    }

    // The caller checks actor and application permissions. One request authorises one unit.
    function validateAllocation(AllocationPolicyContext calldata context) external pure {
        if (context.units != 1) revert InvalidDecisionBinding();
    }

    function _requireBoundCaller(RequestContext calldata request) internal view {
        if (request.requestAllocation != REQUEST_ALLOCATION) revert InvalidDecisionBinding();
        if (msg.sender != REQUEST_ALLOCATION && msg.sender != REQUEST_SUPPORT) {
            revert InvalidDecisionBinding();
        }
    }

    function _forwardDecisionStatic(bytes4 selector) internal view {
        address registry = DECISION_REGISTRY;
        assembly ("memory-safe") {
            let size := calldatasize()
            let ptr := mload(0x40)
            mstore(ptr, selector)
            calldatacopy(add(ptr, 4), 4, sub(size, 4))
            if iszero(staticcall(gas(), registry, ptr, size, 0, 0)) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }
}
