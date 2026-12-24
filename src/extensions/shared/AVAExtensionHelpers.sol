// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {IAVACorrectionReview} from "../../core/interfaces/IAVACorrectionReview.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";

/// @notice Shared pure/view helpers inlined across request, decision, and challenge extensions.
library AVAExtensionHelpers {
    bytes32 private constant RECOGNITION_SCOPE_DOMAIN = keccak256("ava.recognition-scope.v1");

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
}
