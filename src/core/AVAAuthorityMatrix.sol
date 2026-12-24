// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAApplicationRegistry} from "../AVAApplicationRegistry.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVAIdentityRegistry} from "./AVAIdentityRegistry.sol";

contract AVAAuthorityMatrix {
    struct PermissionUpdate {
        bytes32 roleKey;
        bytes32 actionKey;
        bool allowed;
    }

    uint256 private constant ALLOWED_MASK = 1;
    uint256 private constant EPOCH_SHIFT = 8;

    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;

    // Bit 0: current allowed flag. Bits 8..71: monotonic uint64 revocationEpoch
    // incremented only on actual true -> false transitions. Bits 1..7 and 72..255 reserved 0.
    mapping(bytes32 => uint256) private permissionStates;

    event PermissionConfigured(bytes32 indexed appId, bytes32 indexed roleKey, bytes32 indexed actionKey, bool allowed);

    constructor(AVAApplicationRegistry applicationRegistry_, AVAIdentityRegistry identityRegistry_) {
        if (
            !AVACoreTypes.hasContractCode(address(applicationRegistry_))
                || !AVACoreTypes.hasContractCode(address(identityRegistry_))
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (address(identityRegistry_.APPLICATION_REGISTRY()) != address(applicationRegistry_)) {
            revert AVACoreTypes.InvalidState(0);
        }
        APPLICATION_REGISTRY = applicationRegistry_;
        IDENTITY_REGISTRY = identityRegistry_;
    }

    function setPermission(bytes32 appId, bytes32 roleKey, bytes32 actionKey, bool allowed) external {
        if (appId == bytes32(0) || roleKey == bytes32(0) || actionKey == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        _setPermission(appId, roleKey, actionKey, allowed);
    }

    function setPermissions(bytes32 appId, PermissionUpdate[] calldata updates) external {
        uint256 len = updates.length;
        if (appId == bytes32(0) || len == 0) revert AVACoreTypes.EmptyValue();
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        for (uint256 i; i < len;) {
            PermissionUpdate calldata update = updates[i];
            if (update.roleKey == bytes32(0) || update.actionKey == bytes32(0)) revert AVACoreTypes.EmptyValue();
            _setPermission(appId, update.roleKey, update.actionKey, update.allowed);
            unchecked {
                ++i;
            }
        }
    }

    function _setPermission(bytes32 appId, bytes32 roleKey, bytes32 actionKey, bool allowed) private {
        bytes32 key = _permissionKey(appId, roleKey, actionKey);
        uint256 prevWord = permissionStates[key];
        bool wasAllowed = (prevWord & ALLOWED_MASK) != 0;
        if (wasAllowed != allowed) {
            uint256 nextWord;
            if (allowed) {
                nextWord = prevWord | ALLOWED_MASK;
            } else {
                uint64 epoch = uint64(prevWord >> EPOCH_SHIFT);
                if (epoch == type(uint64).max) revert AVACoreTypes.InvalidState(uint256(key));
                unchecked {
                    nextWord = uint256(epoch + 1) << EPOCH_SHIFT;
                }
            }
            permissionStates[key] = nextWord;
        }
        emit PermissionConfigured(appId, roleKey, actionKey, allowed);
    }

    function permissionState(bytes32 appId, bytes32 roleKey, bytes32 actionKey)
        external
        view
        returns (bool allowed, uint64 revocationEpoch)
    {
        uint256 word = permissionStates[_permissionKey(appId, roleKey, actionKey)];
        allowed = (word & ALLOWED_MASK) != 0;
        revocationEpoch = uint64(word >> EPOCH_SHIFT);
    }

    function revocationEpochOf(bytes32 appId, bytes32 roleKey, bytes32 actionKey) external view returns (uint64) {
        return uint64(permissionStates[_permissionKey(appId, roleKey, actionKey)] >> EPOCH_SHIFT);
    }

    function isAuthorised(address account, bytes32 appId, bytes32 roleKey, bytes32 actionKey)
        public
        view
        returns (bool)
    {
        return _isPermissionAllowed(appId, roleKey, actionKey)
            && IDENTITY_REGISTRY.subjectOf(account, appId, roleKey) != bytes32(0);
    }

    function isAuthorisedSubject(
        address account,
        bytes32 appId,
        bytes32 roleKey,
        bytes32 actionKey,
        bytes32 authorityId
    ) external view returns (bool) {
        return authorityId != bytes32(0) && _isPermissionAllowed(appId, roleKey, actionKey)
            && IDENTITY_REGISTRY.subjectOf(account, appId, roleKey) == authorityId;
    }

    function requireAuthorisedCanonicalSubject(address account, bytes32 appId, bytes32 roleKey, bytes32 actionKey)
        public
        view
        returns (bytes32 subjectId)
    {
        if (!_isPermissionAllowed(appId, roleKey, actionKey)) {
            revert AVACoreTypes.NotAuthorised(account, actionKey);
        }
        subjectId = IDENTITY_REGISTRY.subjectOf(account, appId, roleKey);
        if (subjectId == bytes32(0)) revert AVACoreTypes.NotAuthorised(account, actionKey);
    }

    function requireAuthorisedSubject(
        address account,
        bytes32 appId,
        bytes32 roleKey,
        bytes32 actionKey,
        bytes32 authorityId
    ) external view returns (bytes32 subjectId) {
        subjectId = requireAuthorisedCanonicalSubject(account, appId, roleKey, actionKey);
        if (subjectId != authorityId) revert AVACoreTypes.SubjectMismatch(subjectId, authorityId);
    }

    function _isPermissionAllowed(bytes32 appId, bytes32 roleKey, bytes32 actionKey) private view returns (bool) {
        return (permissionStates[_permissionKey(appId, roleKey, actionKey)] & ALLOWED_MASK) != 0;
    }

    function _permissionKey(bytes32 appId, bytes32 roleKey, bytes32 actionKey) private pure returns (bytes32 key) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 0x20), roleKey)
            mstore(add(ptr, 0x40), actionKey)
            key := keccak256(ptr, 0x60)
        }
    }
}
