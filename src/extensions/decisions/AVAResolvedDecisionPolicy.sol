// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVARecognisedDecisionPolicy} from "./AVARecognisedDecisionPolicy.sol";
import {AVADecisionRegistry} from "./AVADecisionRegistry.sol";
import {IAVAResolvedDecisionRegistry} from "./IAVAResolvedDecisionRegistry.sol";

/// @notice Validate support and the selected decision together.
/// @dev The registry must check the full substantive catalogue in the resolved callback.
///      Use AVARecognisedDecisionPolicy if the registry needs a separate support check.
contract AVAResolvedDecisionPolicy is AVARecognisedDecisionPolicy {
    /// @dev Tells AVARequestSupport to use the combined registry callback.
    bytes4 public constant COMBINED_DECISION_VALIDATION =
        IAVAResolvedDecisionRegistry.validateResolvedExecutionDecision.selector;
    /// @dev Allows AVARequestSupport to pass verified witnesses directly to the registry.
    bytes4 public constant SUPPORT_DIRECT_VALIDATION =
        AVADecisionRegistry.validateSupportResolvedExecutionDecision.selector;

    constructor(IAVAResolvedDecisionRegistry registry) AVARecognisedDecisionPolicy(registry) {
        if (
            registry.RESOLVED_DECISION_CALLBACK()
                != IAVAResolvedDecisionRegistry.validateResolvedExecutionDecision.selector
        ) revert InvalidDecisionBinding();
    }

    function validateRequestAllocation(
        RequestContext calldata request,
        Witness[] calldata witness,
        DecisionContext calldata decision
    ) external view override {
        witness;
        _requireBoundCaller(request);
        if (decision.evaluatedAt != block.timestamp) revert InvalidDecisionBinding();
        if (msg.sender == REQUEST_ALLOCATION) {
            IAVAResolvedDecisionRegistry(DECISION_REGISTRY).validateExecutionDecision(request, decision);
        } else {
            _forwardDecisionStatic(COMBINED_DECISION_VALIDATION);
        }
    }
}
