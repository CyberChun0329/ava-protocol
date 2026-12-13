// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

/// @notice Stateless comparison of time points and native recording cuts.
/// @dev Callers establish the provenance and validity of timestamps, timelines and stream identifiers.
/// A log position only orders log writes; it does not establish when an external fact occurred.
library AVAEventTime {
    enum Relation {
        Unknown,
        Before,
        SamePoint,
        After
    }

    struct Moment {
        uint64 secondsSinceEpoch;
        uint64 orderInSecond;
    }

    /// @dev Set timeline to zero if the order is missing or unverified, even if the domain is known.
    /// A nonzero timeline attests that orderInSecond is valid in that domain. Zero is a valid order.
    struct Point {
        uint256 secondsSinceEpoch;
        uint256 orderInSecond;
        bytes32 timeline;
    }

    /// @dev Seconds can be compared across domains. Same-second order requires the same verified timeline.
    function comparePoints(Point memory first, Point memory second) internal pure returns (Relation) {
        Relation order = compareSeconds(first.secondsSinceEpoch, second.secondsSinceEpoch);
        if (order != Relation.Unknown) return order;
        if (first.timeline == bytes32(0) || first.timeline != second.timeline) return Relation.Unknown;
        if (first.orderInSecond == second.orderInSecond) return Relation.SamePoint;
        return first.orderInSecond < second.orderInSecond ? Relation.Before : Relation.After;
    }

    /// @dev The caller supplies the same verified native stream and its first not-yet-written
    /// ordinal at the cut. Ordinals and the cut checkpoint are one-based. An empty or
    /// mismatched stream is always unknown; the cut itself is not a recorded point.
    function compareRecordedCut(
        uint256 recordedAt,
        uint256 ordinal,
        bytes32 recordStream,
        uint256 cutTime,
        uint256 nextAtCut,
        bytes32 cutStream
    ) internal pure returns (Relation) {
        if (recordStream == bytes32(0) || recordStream != cutStream) return Relation.Unknown;
        Relation order = compareSeconds(recordedAt, cutTime);
        if (order != Relation.Unknown) return order;
        if (ordinal == 0 || nextAtCut == 0) return Relation.Unknown;
        return ordinal < nextAtCut ? Relation.Before : Relation.After;
    }

    function beforeSecond(uint256 first, uint256 second) internal pure returns (bool) {
        return first < second;
    }

    /// @dev The first transition is independently known to have written this prerequisite before the current step.
    function beforeRecordedStep(uint256 recordedAt, uint256 nextAt) internal pure returns (bool) {
        return recordedAt != 0 && recordedAt <= nextAt;
    }

    function compareSeconds(uint256 first, uint256 second) internal pure returns (Relation) {
        if (beforeSecond(first, second)) return Relation.Before;
        if (beforeSecond(second, first)) return Relation.After;
        return Relation.Unknown;
    }

    /// @dev The caller must establish that both order values refer to the same verified timeline.
    function compareOnTimeline(Moment memory first, Moment memory second) internal pure returns (Relation) {
        Relation order = compareSeconds(first.secondsSinceEpoch, second.secondsSinceEpoch);
        if (order != Relation.Unknown) return order;
        if (first.orderInSecond == second.orderInSecond) return Relation.SamePoint;
        return first.orderInSecond < second.orderInSecond ? Relation.Before : Relation.After;
    }

    /// @dev The caller binds the reference and positions to evidence on the same timeline.
    function compareVerified(uint64 first, uint64 firstOrder, uint64 second, uint64 secondOrder, bytes32 timelineRef)
        internal
        pure
        returns (Relation)
    {
        if (timelineRef == bytes32(0)) return compareSeconds(first, second);
        return compareOnTimeline(Moment(first, firstOrder), Moment(second, secondOrder));
    }

    function by(Relation order) internal pure returns (bool) {
        return order == Relation.Before || order == Relation.SamePoint;
    }

    /// @dev Caller supplies a record and cut on the same native stream; returns false for unknown ordering.
    function afterRecordedCut(uint64 atTime, uint256 ordinal, uint64 cutTime, uint256 nextAtCut)
        internal
        pure
        returns (bool)
    {
        Relation order = compareSeconds(atTime, cutTime);
        return order == Relation.After || (order == Relation.Unknown && nextAtCut != 0 && ordinal >= nextAtCut);
    }

    /// @dev Timestamp-second cutoff check; includesCutoffSecond controls boundary inclusivity.
    function withinTimestampCutoff(uint256 at, uint64 cutoff, bool includesCutoffSecond) internal pure returns (bool) {
        return at < cutoff || (includesCutoffSecond && at == cutoff);
    }
}
