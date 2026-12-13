// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {IRuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";

/// @notice Optional domain-specific policy hook for scoped AI agent delegation.
/// @dev Implementations must be deterministic, read-only, and pinned by immutable moduleIdentityHash.
interface IAVADelegationPolicy is IRuleModuleIdentity {
    struct DelegationExecutionContext {
        uint256 mandateId;
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 actionKey;
        address principalAccount;
        bytes32 principalSubjectId;
        address delegate;
        address target;
        bytes4 selector;
        bytes32 scopeHash;
        bytes32 callHash;
        uint32 useIndex;
        bool offchain;
        bytes payload;
    }

    function validateDelegation(DelegationExecutionContext calldata context) external view;
}
