// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAEventTime} from "../src/core/AVAEventTime.sol";

interface VmEventTime {
    function readFile(string calldata path) external view returns (string memory);
    function parseJson(string calldata json, string calldata key) external pure returns (bytes memory);
}

contract AVAEventTimeTest {
    VmEventTime private constant vm = VmEventTime(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testSharedVectors() public view {
        string memory json = vm.readFile("test/fixtures/ava-event-time.json");
        uint256[][] memory points = abi.decode(vm.parseJson(json, ".points"), (uint256[][]));
        uint256[][] memory cuts = abi.decode(vm.parseJson(json, ".cuts"), (uint256[][]));
        require(points.length > 0 && cuts.length > 0);
        for (uint256 i; i < points.length; ++i) {
            uint256[] memory row = points[i];
            require(row.length == 7);
            AVAEventTime.Point memory first = AVAEventTime.Point(row[0], row[1], bytes32(row[2]));
            AVAEventTime.Point memory second = AVAEventTime.Point(row[3], row[4], bytes32(row[5]));
            require(uint256(AVAEventTime.comparePoints(first, second)) == row[6], "point vector");
        }
        for (uint256 i; i < cuts.length; ++i) {
            uint256[] memory row = cuts[i];
            require(row.length == 7);
            require(
                uint256(
                        AVAEventTime.compareRecordedCut(
                            row[0], row[1], bytes32(row[2]), row[3], row[4], bytes32(row[5])
                        )
                    ) == row[6],
                "cut vector"
            );
        }
    }

    function testSameSecondRequiresSharedTimeline() public pure {
        AVAEventTime.Point memory first = AVAEventTime.Point(100, 0, bytes32(uint256(1)));
        AVAEventTime.Point memory second = AVAEventTime.Point(100, 1, bytes32(uint256(1)));
        require(AVAEventTime.comparePoints(first, second) == AVAEventTime.Relation.Before);
        require(AVAEventTime.comparePoints(second, first) == AVAEventTime.Relation.After);
        require(AVAEventTime.comparePoints(first, first) == AVAEventTime.Relation.SamePoint);
        second.timeline = bytes32(0);
        require(AVAEventTime.comparePoints(first, second) == AVAEventTime.Relation.Unknown);
    }

    function testRecordedCutRequiresSameStreamAndResolvesBoundary() public pure {
        bytes32 stream = bytes32(uint256(1));
        require(AVAEventTime.compareRecordedCut(99, 1, stream, 100, 2, stream) == AVAEventTime.Relation.Before);
        require(AVAEventTime.compareRecordedCut(101, 1, stream, 100, 2, stream) == AVAEventTime.Relation.After);
        require(AVAEventTime.compareRecordedCut(100, 1, stream, 100, 2, stream) == AVAEventTime.Relation.Before);
        require(AVAEventTime.compareRecordedCut(100, 2, stream, 100, 2, stream) == AVAEventTime.Relation.After);
        require(AVAEventTime.compareRecordedCut(100, 0, stream, 100, 2, stream) == AVAEventTime.Relation.Unknown);
        require(AVAEventTime.compareRecordedCut(100, 1, stream, 100, 0, stream) == AVAEventTime.Relation.Unknown);
        require(
            AVAEventTime.compareRecordedCut(99, 1, stream, 100, 2, bytes32(uint256(2))) == AVAEventTime.Relation.Unknown
        );
        require(AVAEventTime.compareRecordedCut(99, 1, bytes32(0), 100, 2, bytes32(0)) == AVAEventTime.Relation.Unknown);
    }

    function testLegacySemantics() public pure {
        require(AVAEventTime.compareSeconds(100, 100) == AVAEventTime.Relation.Unknown);
        require(AVAEventTime.compareVerified(100, 0, 100, 1, bytes32(0)) == AVAEventTime.Relation.Unknown);
        require(AVAEventTime.compareVerified(100, 0, 100, 1, bytes32(uint256(1))) == AVAEventTime.Relation.Before);
        require(AVAEventTime.by(AVAEventTime.Relation.SamePoint));
        require(!AVAEventTime.by(AVAEventTime.Relation.Unknown));
        require(AVAEventTime.beforeRecordedStep(100, 100));
        require(!AVAEventTime.beforeRecordedStep(0, 100));
        require(AVAEventTime.afterRecordedCut(100, 2, 100, 2));
        require(!AVAEventTime.afterRecordedCut(100, 1, 100, 2));
        require(!AVAEventTime.withinTimestampCutoff(100, 100, false));
        require(AVAEventTime.withinTimestampCutoff(100, 100, true));
    }
}
