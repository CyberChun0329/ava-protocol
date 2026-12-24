// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {IERC1271} from "../../vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {SignatureChecker} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";

interface IAVADelegatedAccountRegistry {
    function DELEGATED_SIG_MAGIC() external view returns (bytes8);
    function consumeExecution(uint256 mandateId, address delegateCaller, address target, bytes calldata callData)
        external
        returns (uint32 useIndex);
    function consumeSignedExecution(
        uint256 mandateId,
        address target,
        bytes calldata callData,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata delegateSignature
    ) external returns (address delegate, uint32 useIndex);
}

/// @notice Shared principal smart-account base for single-hop and hierarchical delegation.
/// @dev Register the concrete account as the principal's subject account in AVAIdentityRegistry so Core
///      and extensions enforce principal authority natively while delegates operate within active mandates.
abstract contract AVABaseDelegatedAccount is IERC1271 {
    bytes4 internal constant ERC1271_MAGIC_VALUE = IERC1271.isValidSignature.selector;
    bytes4 internal constant ERC1271_INVALID_VALUE = bytes4(0xffffffff);
    uint256 private constant DELEGATED_LOCK_SLOT = 1;

    address public immutable OWNER;
    bytes8 internal immutable DELEGATED_SIG_MAGIC;

    constructor(address owner_, address registry_) {
        if (owner_ == address(0) || !AVACoreTypes.hasContractCode(registry_) || owner_ == registry_) {
            revert AVACoreTypes.EmptyValue();
        }
        OWNER = owner_;
        DELEGATED_SIG_MAGIC = IAVADelegatedAccountRegistry(registry_).DELEGATED_SIG_MAGIC();
    }

    modifier onlyOwner() {
        _requireOwner();
        _;
    }

    modifier nonReentrantDelegated() {
        if (_isDelegatedLocked()) revert AVACoreTypes.InvalidState(0);
        assembly ("memory-safe") {
            tstore(DELEGATED_LOCK_SLOT, 1)
        }
        _;
        assembly ("memory-safe") {
            tstore(DELEGATED_LOCK_SLOT, 0)
        }
    }

    function _registry() internal view virtual returns (address);

    function _verifyDelegatedL1(bytes32 hash, bytes calldata payload) internal view virtual returns (bool);

    /// @notice Direct owner execution without a mandate, preserving full principal control.
    function execute(address target, bytes calldata data) external onlyOwner returns (bytes memory result) {
        if (target == address(0) || target == address(this)) {
            revert AVACoreTypes.InvalidState(0);
        }
        return _callTarget(target, data);
    }

    function revokeMandate(uint256 mandateId, bytes32 reasonHash) external onlyOwner {
        mandateId;
        reasonHash;
        _forwardRegistry();
    }

    function bumpPrincipalEpoch() external onlyOwner returns (uint64 newEpoch) {
        newEpoch;
        _forwardRegistry();
    }

    /// @notice Direct on-chain call by the delegate within its mandate. Non-payable: delegates cannot send ETH.
    function executeDelegated(uint256 mandateId, address target, bytes calldata data)
        external
        nonReentrantDelegated
        returns (bytes memory result)
    {
        _requireDelegatableTarget(mandateId, target);
        IAVADelegatedAccountRegistry(_registry()).consumeExecution(mandateId, msg.sender, target, data);
        return _callTarget(target, data);
    }

    /// @notice Relayed on-chain call authorised by an EIP-712 execution signature from the delegate.
    function executeDelegatedWithSignature(
        uint256 mandateId,
        address target,
        bytes calldata data,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata delegateSignature
    ) external nonReentrantDelegated returns (bytes memory result) {
        _requireDelegatableTarget(mandateId, target);
        IAVADelegatedAccountRegistry(_registry())
            .consumeSignedExecution(mandateId, target, data, deadline, nonce, delegateSignature);
        return _callTarget(target, data);
    }

    /// @notice Check an owner signature or a delegated signed receipt or evidence signature under ERC-1271.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (signature.length > 65 && bytes8(signature[0:8]) == DELEGATED_SIG_MAGIC) {
            return _verifyDelegatedL1(hash, signature[8:]) ? ERC1271_MAGIC_VALUE : ERC1271_INVALID_VALUE;
        }
        return SignatureChecker.isValidSignatureNow(OWNER, hash, signature)
            ? ERC1271_MAGIC_VALUE
            : ERC1271_INVALID_VALUE;
    }

    function _requireOwner() private view {
        if (msg.sender != OWNER) revert AVACoreTypes.NotAuthorised(msg.sender, bytes32(0));
        if (_isDelegatedLocked()) revert AVACoreTypes.InvalidState(0);
    }

    /// @dev Raw `return(ptr, rsize)` exits the frame immediately and bypasses any modifier epilogue.
    ///      Invariant: callers must only attach modifiers without post-body code (such as `onlyOwner`).
    function _forwardRegistry() internal {
        address registry = _registry();
        assembly ("memory-safe") {
            let size := calldatasize()
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, size)
            let ok := call(gas(), registry, 0, ptr, size, 0, 0)
            let rsize := returndatasize()
            returndatacopy(ptr, 0, rsize)
            if iszero(ok) { revert(ptr, rsize) }
            return(ptr, rsize)
        }
    }

    function _isDelegatedLocked() private view returns (bool locked) {
        assembly ("memory-safe") {
            locked := tload(DELEGATED_LOCK_SLOT)
        }
    }

    function _requireDelegatableTarget(uint256 mandateId, address target) private view {
        if (target == address(0) || target == address(this) || target == _registry()) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
    }

    function _callTarget(address target, bytes calldata data) private returns (bytes memory result) {
        bool ok;
        (ok, result) = target.call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
    }
}
