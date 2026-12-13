// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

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
}
