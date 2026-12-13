// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";

library AVAExecutionApproval {
    bytes32 internal constant CAPABILITY = keccak256("ava.extension.request.execution-approval.v1");
}

/// @notice Decide whether an existing approval still authorises execution.
/// @dev This check replaces only the check of the original allocator’s current authority.
///      Split execution calls it at consumeSplit, completeAttempt and consumeRecovery.
///      After consumption, check that the request remains incomplete and uncancelled.
///      Requiring an unconsumed request would block both completion and recovery.
interface IAVAExecutionApprovalPolicy {
    function validateExecutionApproval(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.DecisionContext calldata decision
    ) external view;
}
