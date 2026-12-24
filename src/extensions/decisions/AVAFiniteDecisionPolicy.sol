// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {IAVADecisionPolicy} from "../../core/interfaces/IAVADecisionPolicy.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";

/// @notice A closed, immutable decision catalogue for one application's declared workflow.
/// @dev Override the resolver for joint evidence, capacity limits or rules where extra evidence can change the result.
contract AVAFiniteDecisionPolicy is IAVADecisionPolicy, RuleModuleIdentity {
    bytes32 public immutable APP_ID;
    bytes32 public immutable WORKFLOW_KEY;
    bytes32 public immutable CONFIGURATION_HASH;
    address private immutable CATALOGUE_PTR;
    uint256 private immutable CATALOGUE_LEN;

    constructor(bytes32 appId, bytes32 workflowKey, Option[] memory catalogue_) {
        if (appId == bytes32(0) || workflowKey == bytes32(0)) revert AVACoreTypes.EmptyValue();
        APP_ID = appId;
        WORKFLOW_KEY = workflowKey;
        CONFIGURATION_HASH = keccak256(abi.encode(appId, workflowKey, catalogue_));
        bytes memory encoded = abi.encode(catalogue_);
        uint256 dataLen = encoded.length;
        if (dataLen >= 24_576) revert AVACoreTypes.InvalidState(dataLen);
        address ptr;
        assembly ("memory-safe") {
            let runtimeLen := add(dataLen, 1)
            let buf := mload(0x40)
            // 10-byte minimal initcode + leading 0x00 STOP byte:
            // PUSH2 runtimeLen | DUP1 | PUSH1 0x0a | RETURNDATASIZE | CODECOPY | RETURNDATASIZE | RETURN | STOP
            mstore(buf, or(or(shl(248, 0x61), shl(232, runtimeLen)), shl(168, 0x80600a3d393df300)))
            mcopy(add(buf, 11), add(encoded, 0x20), dataLen)
            ptr := create(0, buf, add(dataLen, 11))
        }
        if (ptr == address(0)) revert AVACoreTypes.InvalidState(dataLen);
        CATALOGUE_PTR = ptr;
        CATALOGUE_LEN = dataLen;
    }

    function catalogue(Request calldata) external view virtual returns (Option[] memory) {
        address ptr = CATALOGUE_PTR;
        uint256 len = CATALOGUE_LEN;
        assembly ("memory-safe") {
            let out := mload(0x40)
            extcodecopy(ptr, out, 1, len)
            return(out, len)
        }
    }

    function ruleValid(Request calldata request, uint64) external view virtual returns (bool) {
        return request.appId == APP_ID && request.workflowKey == WORKFLOW_KEY;
    }

    function allocationAllowed(Request calldata, Process calldata, Actor calldata, Option calldata)
        external
        view
        virtual
        returns (bool)
    {
        return true;
    }

    function witnessFor(Request calldata request, Option calldata, IAVARequestPolicy.Witness[] calldata eligible)
        external
        view
        virtual
        returns (uint256[] memory indices)
    {
        // This policy accepts one matching recognition as sufficient support.
        uint256 len = eligible.length;
        for (uint256 i; i < len;) {
            IAVARequestPolicy.RecognitionScope calldata scope = eligible[i].scope;
            if (
                scope.claimHash == request.requestHash && scope.useHash == request.responseClass
                    && scope.burdenHash == request.burdenHash
            ) {
                indices = new uint256[](1);
                indices[0] = i;
                return indices;
            }
            unchecked {
                ++i;
            }
        }
        return new uint256[](0);
    }

    function _moduleConfigurationHash() internal view virtual override returns (bytes32) {
        return CONFIGURATION_HASH;
    }
}
