// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {IAVACorrectionReview} from "../../core/interfaces/IAVACorrectionReview.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";

/// @notice Shared pure/view helpers inlined across request, decision, and challenge extensions.
library AVAExtensionHelpers {
    bytes32 private constant RECOGNITION_SCOPE_DOMAIN = keccak256("ava.recognition-scope.v1");
    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 internal constant REQUEST_COMMITMENT_DOMAIN = keccak256("ava.request-allocation.commitment.v1");

    function recognitionScopeHash(IAVARequestPolicy.RecognitionScope memory scope) internal pure returns (bytes32 h) {
        bytes32 domain = RECOGNITION_SCOPE_DOMAIN;
        bytes32 claimHash = scope.claimHash;
        bytes32 useHash = scope.useHash;
        bytes32 burdenHash = scope.burdenHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), claimHash)
            mstore(add(ptr, 0x40), useHash)
            mstore(add(ptr, 0x60), burdenHash)
            h := keccak256(ptr, 0x80)
        }
    }

    function requestCommitment(
        address requestAllocation,
        bytes32 appId,
        address executor,
        bytes32 responseClass,
        bytes32 parametersHash,
        bytes32 burdenHash,
        uint64 validUntil
    ) internal view returns (bytes32 h) {
        bytes32 domain = REQUEST_COMMITMENT_DOMAIN;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), and(requestAllocation, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x60), appId)
            mstore(add(ptr, 0x80), and(executor, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0xa0), responseClass)
            mstore(add(ptr, 0xc0), parametersHash)
            mstore(add(ptr, 0xe0), burdenHash)
            mstore(add(ptr, 0x100), and(validUntil, 0xffffffffffffffff))
            h := keccak256(ptr, 0x120)
        }
    }

    function meaningKey(
        address requestAllocation,
        bytes32 appId,
        address executor,
        bytes32 responseClass,
        bytes32 parametersHash
    ) internal view returns (bytes32 h) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, chainid())
            mstore(add(ptr, 0x20), requestAllocation)
            mstore(add(ptr, 0x40), appId)
            mstore(add(ptr, 0x60), executor)
            mstore(add(ptr, 0x80), responseClass)
            mstore(add(ptr, 0xa0), parametersHash)
            h := keccak256(ptr, 0xc0)
        }
    }

    function requireEmptyFinding(IAVACorrectionReview.FindingInput calldata f, uint256 caseId) internal pure {
        if (
            f.existingFindingId != 0 || f.supersedesFindingId != 0 || f.claimHash != bytes32(0)
                || f.useScopeHash != bytes32(0) || f.burdenHash != bytes32(0)
        ) {
            revert AVACoreTypes.InvalidState(caseId);
        }
    }

    function buildDomainSeparator(bytes32 nameHash) internal view returns (bytes32) {
        return buildDomainSeparator(EIP712_DOMAIN_TYPEHASH, nameHash, EIP712_VERSION_HASH);
    }

    function buildDomainSeparator(bytes32 typeHash, bytes32 nameHash, bytes32 versionHash)
        internal
        view
        returns (bytes32 separator)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), nameHash)
            mstore(add(ptr, 0x40), versionHash)
            mstore(add(ptr, 0x60), chainid())
            mstore(add(ptr, 0x80), address())
            separator := keccak256(ptr, 0xa0)
        }
    }

    function toTypedDataHash(bytes32 domainSeparator_, bytes32 structHash) internal pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, shl(240, 0x1901))
            mstore(add(ptr, 2), domainSeparator_)
            mstore(add(ptr, 34), structHash)
            digest := keccak256(ptr, 66)
        }
    }

    function merkleLeafNode(bytes32 leafHash) internal pure returns (bytes32 node) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x01)
            mstore(add(ptr, 1), leafHash)
            node := keccak256(ptr, 33)
        }
    }

    function verifySortedMerkleProof(bytes32 leafHash, bytes32[] calldata proof, bytes32 root)
        internal
        pure
        returns (bool)
    {
        bytes32 computed = merkleLeafNode(leafHash);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x02)
            let p1 := add(ptr, 1)
            let p33 := add(ptr, 33)
            let off := proof.offset
            let end := add(off, shl(5, proof.length))
            for {} lt(off, end) { off := add(off, 0x20) } {
                let sibling := calldataload(off)
                switch iszero(gt(computed, sibling))
                case 1 {
                    mstore(p1, computed)
                    mstore(p33, sibling)
                }
                default {
                    mstore(p1, sibling)
                    mstore(p33, computed)
                }
                computed := keccak256(ptr, 65)
            }
        }
        return computed == root;
    }

    function supportsZeroUnknownRefProbe(address target, bytes4 selector) internal view returns (bool supported) {
        bytes4 unknownRefSel = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, selector)
            mstore(0x04, 0)
            let success := staticcall(gas(), target, 0x00, 0x24, 0x00, 0x00)
            if and(iszero(success), eq(returndatasize(), 0x24)) {
                returndatacopy(0x00, 0x00, 0x24)
                supported := and(eq(and(mload(0x00), shl(224, 0xffffffff)), unknownRefSel), iszero(mload(0x04)))
            }
        }
    }

    function wrapsTransitionGuard(address guard, address requester, bytes32 expectedReqIdentity)
        internal
        view
        returns (bool wrapped)
    {
        if (guard == address(0) || expectedReqIdentity == bytes32(0)) return false;
        bytes4 innerGuardSel = bytes4(keccak256("INNER_TRANSITION_GUARD()"));
        bytes4 innerIdentitySel = bytes4(keccak256("INNER_TRANSITION_GUARD_IDENTITY()"));
        assembly ("memory-safe") {
            mstore(0x00, innerGuardSel)
            let ok := staticcall(gas(), guard, 0x00, 0x04, 0x00, 0x20)
            if and(and(ok, eq(returndatasize(), 0x20)), eq(mload(0x00), requester)) {
                mstore(0x00, innerIdentitySel)
                let ok2 := staticcall(gas(), guard, 0x00, 0x04, 0x00, 0x20)
                wrapped := and(and(ok2, eq(returndatasize(), 0x20)), eq(mload(0x00), expectedReqIdentity))
            }
        }
    }

    function isValidSignatureNow(address signer, bytes32 digest, bytes calldata signature)
        internal
        view
        returns (bool ok)
    {
        assembly ("memory-safe") {
            let sAddr := and(signer, 0xffffffffffffffffffffffffffffffffffffffff)
            if sAddr {
                let sigLen := signature.length
                let ptr := mload(0x40)
                if or(eq(sigLen, 65), eq(sigLen, 64)) {
                    let s := calldataload(add(signature.offset, 0x20))
                    let v
                    switch sigLen
                    case 65 { v := byte(0, calldataload(add(signature.offset, 0x40))) }
                    default {
                        v := add(shr(255, s), 27)
                        s := and(s, 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
                    }
                    if and(
                        iszero(gt(s, 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0)),
                        or(eq(v, 27), eq(v, 28))
                    ) {
                        mstore(ptr, digest)
                        mstore(add(ptr, 0x20), v)
                        mstore(add(ptr, 0x40), calldataload(signature.offset))
                        mstore(add(ptr, 0x60), s)
                        mstore(0x00, 0)
                        let eok := staticcall(gas(), 1, ptr, 0x80, 0x00, 0x20)
                        ok := and(eok, eq(mload(0x00), sAddr))
                    }
                }
                if iszero(ok) {
                    if extcodesize(sAddr) {
                        mstore(ptr, shl(224, 0x1626ba7e))
                        mstore(add(ptr, 0x04), digest)
                        mstore(add(ptr, 0x24), 0x40)
                        mstore(add(ptr, 0x44), sigLen)
                        let padded := and(add(sigLen, 31), not(31))
                        if padded {
                            mstore(add(ptr, add(0x44, padded)), 0)
                            calldatacopy(add(ptr, 0x64), signature.offset, sigLen)
                        }
                        let callOk := staticcall(gas(), sAddr, ptr, add(0x64, padded), 0x00, 0x20)
                        ok := and(and(callOk, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), shl(224, 0x1626ba7e)))
                    }
                }
            }
        }
    }

    function isValidSignatureNowMemory(address signer, bytes32 digest, bytes memory signature)
        internal
        view
        returns (bool ok)
    {
        assembly ("memory-safe") {
            let sAddr := and(signer, 0xffffffffffffffffffffffffffffffffffffffff)
            if sAddr {
                let sigLen := mload(signature)
                let ptr := mload(0x40)
                if or(eq(sigLen, 65), eq(sigLen, 64)) {
                    let s := mload(add(signature, 0x40))
                    let v
                    switch sigLen
                    case 65 { v := byte(0, mload(add(signature, 0x60))) }
                    default {
                        v := add(shr(255, s), 27)
                        s := and(s, 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
                    }
                    if and(
                        iszero(gt(s, 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0)),
                        or(eq(v, 27), eq(v, 28))
                    ) {
                        mstore(ptr, digest)
                        mstore(add(ptr, 0x20), v)
                        mstore(add(ptr, 0x40), mload(add(signature, 0x20)))
                        mstore(add(ptr, 0x60), s)
                        mstore(0x00, 0)
                        let eok := staticcall(gas(), 1, ptr, 0x80, 0x00, 0x20)
                        ok := and(eok, eq(mload(0x00), sAddr))
                    }
                }
                if iszero(ok) {
                    if extcodesize(sAddr) {
                        mstore(ptr, shl(224, 0x1626ba7e))
                        mstore(add(ptr, 0x04), digest)
                        mstore(add(ptr, 0x24), 0x40)
                        mstore(add(ptr, 0x44), sigLen)
                        let padded := and(add(sigLen, 31), not(31))
                        if padded {
                            mstore(add(ptr, add(0x44, padded)), 0)
                            mcopy(add(ptr, 0x64), add(signature, 0x20), sigLen)
                        }
                        let callOk := staticcall(gas(), sAddr, ptr, add(0x64, padded), 0x00, 0x20)
                        ok := and(and(callOk, iszero(lt(returndatasize(), 0x20))), eq(mload(0x00), shl(224, 0x1626ba7e)))
                    }
                }
            }
        }
    }

    function ceilLog2(uint256 n) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            if gt(n, 1) {
                for { let x := sub(n, 1) } x { x := shr(1, x) } { r := add(r, 1) }
            }
        }
    }
}
