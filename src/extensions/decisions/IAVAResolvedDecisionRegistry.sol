// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IAVADecisionRegistry} from "./IAVADecisionRegistry.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";

/// @notice Accept execution witnesses that AVARequestSupport has already resolved.
interface IAVAResolvedDecisionRegistry is IAVADecisionRegistry {
    /// @notice Return the callback selector checked by AVAResolvedDecisionPolicy at installation.
    function RESOLVED_DECISION_CALLBACK() external view returns (bytes4);

    /// @dev Only the verified allocation policy may call this after witness resolution.
    ///      With COMBINED_DECISION_VALIDATION, AVARequestSupport skips validateResponseSupport.
    ///      Check the full substantive catalogue here, including unselected resolvers and index bounds,
    ///      before accepting the selected decision.
    function validateResolvedExecutionDecision(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.Witness[] calldata witness,
        IAVARequestPolicy.DecisionContext calldata decision
    ) external view;
}
