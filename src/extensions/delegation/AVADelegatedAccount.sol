// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVABaseDelegatedAccount} from "./AVABaseDelegatedAccount.sol";
import {AVADelegationRegistry} from "./AVADelegationRegistry.sol";

/// @notice Principal smart account for single-hop delegation of signed receipts and on-chain calls.
/// @dev Register this contract as the principal's account in AVAIdentityRegistry so Core and extensions enforce
///      principal authority natively while delegates operate strictly within active mandates.
contract AVADelegatedAccount is AVABaseDelegatedAccount {
    AVADelegationRegistry public immutable DELEGATION_REGISTRY;

    constructor(address owner_, AVADelegationRegistry registry_) AVABaseDelegatedAccount(owner_, address(registry_)) {
        DELEGATION_REGISTRY = registry_;
    }

    function grantMandate(AVADelegationRegistry.MandateInput calldata input)
        external
        onlyOwner
        returns (uint256 mandateId)
    {
        input;
        mandateId;
        _forwardRegistry();
    }

    function _registry() internal view override returns (address) {
        return address(DELEGATION_REGISTRY);
    }

    function _verifyDelegatedL1(bytes32 hash, bytes calldata payload) internal view override returns (bool) {
        try DELEGATION_REGISTRY.verifyDelegatedL1Signature(address(this), hash, payload) returns (bool valid) {
            return valid;
        } catch {
            return false;
        }
    }
}
