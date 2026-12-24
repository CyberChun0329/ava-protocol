// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "../core/AVACoreTypes.sol";

interface IRuleModuleIdentity {
    /// @notice Re-verifiable identity for runtime behavior and immutable configuration.
    function moduleIdentityHash() external view returns (bytes32);
}

abstract contract RuleModuleIdentity is IRuleModuleIdentity {
    bytes32 private constant MODULE_IDENTITY_DOMAIN = keccak256("AVA_RULE_MODULE_IDENTITY_V1");

    function moduleIdentityHash() external view virtual returns (bytes32) {
        bytes32 domain = MODULE_IDENTITY_DOMAIN;
        bytes32 configHash = _moduleConfigurationHash();
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), extcodehash(address()))
            mstore(add(ptr, 0x40), configHash)
            mstore(0x00, keccak256(ptr, 0x60))
            return(0x00, 0x20)
        }
    }

    function _moduleConfigurationHash() internal view virtual returns (bytes32) {
        return bytes32(0);
    }

    function _pinOptionalIdentity(address module) internal view returns (bytes32 identity) {
        if (module == address(0)) return bytes32(0);
        if (!AVACoreTypes.hasContractCode(module)) revert AVACoreTypes.EmptyValue();
        identity = IRuleModuleIdentity(module).moduleIdentityHash();
        if (identity == bytes32(0)) revert AVACoreTypes.InvalidState(0);
    }

    function _hasPinnedIdentity(address module, bytes32 expectedIdentity) internal view returns (bool) {
        return IRuleModuleIdentity(module).moduleIdentityHash() == expectedIdentity;
    }

    function _requirePinnedIdentity(address module, bytes32 expectedIdentity, uint256 refId) internal view {
        if (!_hasPinnedIdentity(module, expectedIdentity)) {
            revert AVACoreTypes.InvalidState(refId);
        }
    }
}
