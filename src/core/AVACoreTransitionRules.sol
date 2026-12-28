// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "./AVACoreTypes.sol";

/// @notice Non-delegable recognised-state graph shared by the kernel and its extensions.
library AVACoreTransitionRules {
    uint256 private constant INITIAL_MASK = (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Draft))
        | (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Registered))
        | (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Provisional))
        | (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Challengeable));
    uint256 private constant VESTING_SRC_MASK = (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Registered))
        | (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Provisional))
        | (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Challengeable));
    uint256 private constant CHALLENGE_TGT_MASK =
        (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Challengeable))
            | (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Vested))
            | (uint256(1) << uint256(AVACoreTypes.RecognisedStateStatus.Restored));
    // 16 bits per row indexed by (fromStatus * 16 + toStatus); max status is 9 (max bit 153 < 256).
    uint256 private constant GENERIC_TABLE = (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Draft) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Registered)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Registered) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Provisional)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Registered) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Challengeable)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Provisional) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Challengeable)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Challengeable) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Frozen)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Frozen) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Challengeable)));
    uint256 private constant RESTORATION_TABLE = (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Downgraded) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Challengeable)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Downgraded) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Restored)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Voided) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Challengeable)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Voided) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Restored)))
        | (uint256(1)
            << (uint256(AVACoreTypes.RecognisedStateStatus.Vested) * 16
                + uint256(AVACoreTypes.RecognisedStateStatus.Restored)));

    function isInitialStatus(AVACoreTypes.RecognisedStateStatus status) internal pure returns (bool) {
        return ((INITIAL_MASK >> uint256(status)) & 1) != 0;
    }

    function isGenericTransition(
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus
    ) internal pure returns (bool) {
        return ((GENERIC_TABLE >> (uint256(fromStatus) * 16 + uint256(toStatus))) & 1) != 0;
    }

    function isVestingSource(AVACoreTypes.RecognisedStateStatus status) internal pure returns (bool) {
        return ((VESTING_SRC_MASK >> uint256(status)) & 1) != 0;
    }

    function isChallengeTarget(AVACoreTypes.RecognisedStateStatus status) internal pure returns (bool) {
        return ((CHALLENGE_TGT_MASK >> uint256(status)) & 1) != 0;
    }

    function isSourceBoundTransition(
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind kind
    ) internal pure returns (bool) {
        if (kind == AVACoreTypes.TransitionKind.Generic) return isGenericTransition(fromStatus, toStatus);
        if (kind == AVACoreTypes.TransitionKind.Vesting) {
            return toStatus == AVACoreTypes.RecognisedStateStatus.Vested && isVestingSource(fromStatus);
        }
        if (kind == AVACoreTypes.TransitionKind.ChallengeCorrection) {
            return isChallengeTarget(fromStatus)
                && (toStatus == AVACoreTypes.RecognisedStateStatus.Downgraded
                    || toStatus == AVACoreTypes.RecognisedStateStatus.Voided);
        }
        if (kind == AVACoreTypes.TransitionKind.Restoration) {
            return ((RESTORATION_TABLE >> (uint256(fromStatus) * 16 + uint256(toStatus))) & 1) != 0;
        }
        return false;
    }
}
