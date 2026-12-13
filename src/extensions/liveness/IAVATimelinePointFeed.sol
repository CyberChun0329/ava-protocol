// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAEventTime} from "../../core/AVAEventTime.sol";

/// @notice Supplies a point for ordering events within the same block second.
/// @dev The application trusts the configured feed to report the order. The guard requires the current block
///      second and a nonzero timeline matching the request. A missing or mismatched point gives `Unknown`.
interface IAVATimelinePointFeed {
    function currentEventPoint(bytes32 timeline) external view returns (AVAEventTime.Point memory);
}
