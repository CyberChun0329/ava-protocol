// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {IERC1271} from "../../vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {SignatureChecker} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";
import {AVADelegationRegistry} from "./AVADelegationRegistry.sol";

/// @notice Thin principal smart account (ERC-1271 + scoped L2 forwarder) bound to an immutable OWNER and AVADelegationRegistry.
/// @dev Register this contract as the principal's account in AVAIdentityRegistry so Core and Extensions enforce
///      principal authority natively while delegated AI agents operate strictly within active mandates.
contract AVADelegatedAccount is IERC1271 {
    bytes4 private constant ERC1271_MAGIC_VALUE = IERC1271.isValidSignature.selector;
    bytes4 private constant ERC1271_INVALID_VALUE = bytes4(0xffffffff);
    uint256 private constant DELEGATED_LOCK_SLOT = 1;

    address public immutable OWNER;
    AVADelegationRegistry public immutable DELEGATION_REGISTRY;
    bytes8 private immutable DELEGATED_SIG_MAGIC;

    constructor(address owner_, AVADelegationRegistry registry_) {
        if (
            owner_ == address(0) || !AVACoreTypes.hasContractCode(address(registry_)) || owner_ == address(registry_)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        OWNER = owner_;
        DELEGATION_REGISTRY = registry_;
        DELEGATED_SIG_MAGIC = registry_.DELEGATED_SIG_MAGIC();
    }

    modifier onlyOwner() {
        if (msg.sender != OWNER) revert AVACoreTypes.NotAuthorised(msg.sender, bytes32(0));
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

    /// @notice Direct owner execution escape hatch preserving full principal control over the registered identity.
    function execute(address target, bytes calldata data) external onlyOwner returns (bytes memory result) {
        if (_isDelegatedLocked() || target == address(0) || target == address(this)) {
            revert AVACoreTypes.InvalidState(0);
        }
        return _callTarget(target, data);
    }

    function grantMandate(AVADelegationRegistry.MandateInput calldata input)
        external
        onlyOwner
        returns (uint256 mandateId)
    {
        return DELEGATION_REGISTRY.grantMandate(input);
    }

    function revokeMandate(uint256 mandateId, bytes32 reasonHash) external onlyOwner {
        DELEGATION_REGISTRY.revokeMandate(mandateId, reasonHash);
    }

    function bumpPrincipalEpoch() external onlyOwner returns (uint64 newEpoch) {
        return DELEGATION_REGISTRY.bumpPrincipalEpoch();
    }

    /// @notice Direct L2 execution by the mandated AI agent key. Non-payable: agents cannot transfer ETH.
    function executeDelegated(uint256 mandateId, address target, bytes calldata data)
        external
        nonReentrantDelegated
        returns (bytes memory result)
    {
        _requireDelegatableTarget(mandateId, target);
        DELEGATION_REGISTRY.consumeExecution(mandateId, msg.sender, target, data);
        return _callTarget(target, data);
    }

    /// @notice Relayed L2 execution authorised by an EIP-712 DelegatedExecution signature from the mandated AI agent.
    function executeDelegatedWithSignature(
        uint256 mandateId,
        address target,
        bytes calldata data,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata delegateSignature
    ) external nonReentrantDelegated returns (bytes memory result) {
        _requireDelegatableTarget(mandateId, target);
        DELEGATION_REGISTRY.consumeSignedExecution(mandateId, target, data, deadline, nonce, delegateSignature);
        return _callTarget(target, data);
    }

    /// @notice ERC-1271 verification supporting both direct OWNER signatures (EOA or smart contract) and scoped L1 agent mandates.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (signature.length > 65 && bytes8(signature[0:8]) == DELEGATED_SIG_MAGIC) {
            try DELEGATION_REGISTRY.verifyDelegatedL1Signature(address(this), hash, signature[8:]) returns (bool valid) {
                return valid ? ERC1271_MAGIC_VALUE : ERC1271_INVALID_VALUE;
            } catch {
                return ERC1271_INVALID_VALUE;
            }
        }
        return SignatureChecker.isValidSignatureNow(OWNER, hash, signature)
            ? ERC1271_MAGIC_VALUE
            : ERC1271_INVALID_VALUE;
    }

    function _isDelegatedLocked() private view returns (bool locked) {
        assembly ("memory-safe") {
            locked := tload(DELEGATED_LOCK_SLOT)
        }
    }

    function _requireDelegatableTarget(uint256 mandateId, address target) private view {
        if (target == address(0) || target == address(this) || target == address(DELEGATION_REGISTRY)) {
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
