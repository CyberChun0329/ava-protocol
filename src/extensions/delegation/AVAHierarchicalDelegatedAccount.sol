// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVABaseDelegatedAccount} from "./AVABaseDelegatedAccount.sol";
import {AVAHierarchicalDelegation} from "./AVAHierarchicalDelegation.sol";

/// @notice The principal account for hierarchical delegation.
/// @dev Register the account as the principal's subject account. Core checks its authority
///      while AVAHierarchicalDelegation checks the path from the delegate to the root.
contract AVAHierarchicalDelegatedAccount is AVABaseDelegatedAccount {
    AVAHierarchicalDelegation public immutable HIERARCHICAL_DELEGATION;

    constructor(address owner_, AVAHierarchicalDelegation registry_)
        AVABaseDelegatedAccount(owner_, address(registry_))
    {
        HIERARCHICAL_DELEGATION = registry_;
    }

    function grantRootMandate(AVAHierarchicalDelegation.MandateInput calldata input)
        external
        onlyOwner
        returns (uint256 mandateId)
    {
        input;
        mandateId;
        _forwardRegistry();
    }

    function _registry() internal view override returns (address) {
        return address(HIERARCHICAL_DELEGATION);
    }

    function _verifyDelegatedL1(bytes32 hash, bytes calldata payload) internal view override returns (bool) {
        try HIERARCHICAL_DELEGATION.isValidHierarchicalL1Signature(address(this), hash, payload) returns (bool valid) {
            return valid;
        } catch {
            return false;
        }
    }
}
