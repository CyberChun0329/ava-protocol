// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {RequestAllocationFixture, RequestVm} from "./RequestAllocationFixture.sol";

/// @notice Shared helpers for RequestAllocationFixture-backed invariant handlers.
abstract contract RequestInvariantHandler is RequestAllocationFixture {
    function _bound(uint256 x, uint256 minVal, uint256 maxVal) internal pure returns (uint256) {
        if (minVal >= maxVal) return minVal;
        return minVal + (x % (maxVal - minVal + 1));
    }

    function _sign(uint256 pk, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = requestVm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }
}

/// @notice Shared single-handler Foundry invariant test harness.
abstract contract SingleHandlerInvariantTest {
    RequestVm internal constant invVm = RequestVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    address private invariantHandler;

    function _setHandler(address handler_) internal {
        invariantHandler = handler_;
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = invariantHandler;
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(invariantHandler, _handlerSelectors());
    }

    function _handlerSelectors() internal pure virtual returns (bytes4[] memory);
}
