// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEventTime} from "../../core/AVAEventTime.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {IAVATransitionRuleModule} from "../../core/interfaces/IAVACoreRuleModules.sol";
import {IAVATransitionGuard} from "../../core/interfaces/IAVATransitionGuard.sol";
import {IAVAApplicationModule} from "../../interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {IAVATimelinePointFeed} from "./IAVATimelinePointFeed.sol";

interface IAVAOpenChallengeQuery {
    function openChallengeCountByRecognisedState(uint256 recognisedStateId) external view returns (uint256);
}

/// @notice Applies a recognised state's deadline through the Core transition guard or rule module.
/// @dev Progression requires a strict `Before` result. A configured timeout requires `After` and no open challenge.
///      `Unknown` and `SamePoint` block both paths. Invalidation, correction and repair follow their own rules.
contract AVALivenessGuard is IAVATransitionGuard, IAVATransitionRuleModule, RuleModuleIdentity {
    enum TimeoutOutcome {
        None,
        RejectOnExpiry,
        DefaultFreezeOnExpiry,
        EscalateOnExpiry
    }

    struct DeadlineConfig {
        TimeoutOutcome outcome;
        AVACoreTypes.RecognisedStateStatus timeoutSourceStatus;
        AVACoreTypes.RecognisedStateStatus timeoutTargetStatus;
        uint64 deadlineSeconds;
        uint64 orderInSecond;
        bytes32 timeline;
        bytes32 escalationWorkflowKey;
        bytes32 escalationPolicyHash;
    }

    error NotDeadlineConfigurator(bytes32 appId, address caller);
    error DeadlineAlreadySet(uint256 recognisedStateId);
    error InvalidDeadline(uint256 recognisedStateId, uint256 deadlineSeconds, uint256 currentTimestamp);
    error InvalidTimeoutOutcome(TimeoutOutcome outcome);
    error ProgressionBlockedByDeadline(uint256 recognisedStateId, AVAEventTime.Relation relation);
    error TimeoutNotAfterDeadline(uint256 recognisedStateId, AVAEventTime.Relation relation);
    error TimeoutOutcomeDisabled(uint256 recognisedStateId);
    error TimeoutBlockedByOpenChallenge(uint256 recognisedStateId);
    error KeeperTransitionForbidden(
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus
    );

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    address public immutable INNER_TRANSITION_GUARD;
    bytes32 public immutable INNER_TRANSITION_GUARD_IDENTITY;
    bool private immutable INNER_GUARD_IS_CHALLENGE_QUERY;
    address public immutable INNER_TRANSITION_RULE;
    bytes32 public immutable INNER_TRANSITION_RULE_IDENTITY;
    bool private immutable INNER_RULE_IS_CHALLENGE_QUERY;
    address public immutable POINT_FEED;
    address public immutable CHALLENGE_EXTENSION;
    bytes32 private immutable MODULE_CONFIG_HASH;

    mapping(uint256 => DeadlineConfig) private deadlines;
    mapping(bytes32 => mapping(address => bool)) public workflowConfigurators;
    mapping(bytes32 => mapping(address => bool)) public isKeeperGateway;

    event WorkflowConfiguratorUpdated(bytes32 indexed appId, address indexed configurator, bool allowed);
    event KeeperGatewayUpdated(bytes32 indexed appId, address indexed gateway, bool allowed);
    event DeadlineConfigured(
        uint256 indexed recognisedStateId,
        bytes32 indexed appId,
        uint256 indexed governedObjectId,
        TimeoutOutcome outcome,
        uint64 deadlineSeconds,
        uint64 orderInSecond,
        bytes32 timeline,
        bytes32 escalationWorkflowKey,
        bytes32 escalationPolicyHash
    );

    constructor(
        AVAGovernanceKernel kernel_,
        address innerTransitionGuard_,
        address innerTransitionRule_,
        address pointFeed_,
        address challengeExtension_
    ) {
        if (!AVACoreTypes.hasContractCode(address(kernel_))) revert AVACoreTypes.EmptyValue();

        bytes32 innerGuardIdentity = _pinOptionalIdentity(innerTransitionGuard_);
        bytes32 innerRuleIdentity = _pinOptionalIdentity(innerTransitionRule_);

        if (pointFeed_ != address(0) && !AVACoreTypes.hasContractCode(pointFeed_)) {
            revert AVACoreTypes.EmptyValue();
        }
        if (challengeExtension_ != address(0) && !AVACoreTypes.hasContractCode(challengeExtension_)) {
            revert AVACoreTypes.EmptyValue();
        }

        GOVERNANCE_KERNEL = kernel_;
        APPLICATION_REGISTRY = kernel_.AUTHORITY_MATRIX().APPLICATION_REGISTRY();
        INNER_TRANSITION_GUARD = innerTransitionGuard_;
        INNER_TRANSITION_GUARD_IDENTITY = innerGuardIdentity;
        INNER_GUARD_IS_CHALLENGE_QUERY =
            innerTransitionGuard_ != challengeExtension_ && _supportsOpenChallengeQuery(innerTransitionGuard_);
        INNER_TRANSITION_RULE = innerTransitionRule_;
        INNER_TRANSITION_RULE_IDENTITY = innerRuleIdentity;
        INNER_RULE_IS_CHALLENGE_QUERY = innerTransitionRule_ != challengeExtension_
            && innerTransitionRule_ != innerTransitionGuard_ && _supportsOpenChallengeQuery(innerTransitionRule_);
        POINT_FEED = pointFeed_;
        CHALLENGE_EXTENSION = challengeExtension_;
        MODULE_CONFIG_HASH = keccak256(
            abi.encode(
                address(kernel_),
                innerTransitionGuard_,
                innerGuardIdentity,
                innerTransitionRule_,
                innerRuleIdentity,
                pointFeed_,
                challengeExtension_
            )
        );
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }

    /// @notice Grants or revokes an authorized workflow configurator for an application.
    function setWorkflowConfigurator(bytes32 appId, address configurator, bool allowed) external {
        if (appId == bytes32(0) || configurator == address(0)) revert AVACoreTypes.EmptyValue();
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        workflowConfigurators[appId][configurator] = allowed;
        emit WorkflowConfiguratorUpdated(appId, configurator, allowed);
    }

    /// @notice Sets whether the transition rule restricts this actor to configured timeout freezes.
    function setKeeperGateway(bytes32 appId, address gateway, bool allowed) external {
        if (appId == bytes32(0) || gateway == address(0)) revert AVACoreTypes.EmptyValue();
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        if (allowed && !AVACoreTypes.hasContractCode(gateway)) revert AVACoreTypes.EmptyValue();
        isKeeperGateway[appId][gateway] = allowed;
        emit KeeperGatewayUpdated(appId, gateway, allowed);
    }

    /// @notice Sets a recognised state's immutable deadline using block seconds.
    function setDeadline(
        uint256 recognisedStateId,
        uint64 deadlineSeconds,
        TimeoutOutcome outcome,
        bytes32 escalationWorkflowKey,
        bytes32 escalationPolicyHash
    ) external {
        _setDeadline(
            recognisedStateId,
            deadlineSeconds,
            0,
            bytes32(0),
            outcome,
            escalationWorkflowKey,
            escalationPolicyHash
        );
    }

    /// @notice Sets a recognised state's immutable deadline on a shared timeline.
    /// @dev A matching point from the configured feed can resolve order within the cutoff second.
    function setPointDeadline(
        uint256 recognisedStateId,
        AVAEventTime.Point calldata deadlinePoint,
        TimeoutOutcome outcome,
        bytes32 escalationWorkflowKey,
        bytes32 escalationPolicyHash
    ) external {
        if (
            deadlinePoint.timeline == bytes32(0) || deadlinePoint.secondsSinceEpoch > type(uint64).max
                || deadlinePoint.orderInSecond > type(uint64).max
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        _setDeadline(
            recognisedStateId,
            uint64(deadlinePoint.secondsSinceEpoch),
            uint64(deadlinePoint.orderInSecond),
            deadlinePoint.timeline,
            outcome,
            escalationWorkflowKey,
            escalationPolicyHash
        );
    }

    function _setDeadline(
        uint256 recognisedStateId,
        uint64 deadlineSeconds,
        uint64 orderInSecond,
        bytes32 timeline,
        TimeoutOutcome outcome,
        bytes32 escalationWorkflowKey,
        bytes32 escalationPolicyHash
    ) private {
        if (recognisedStateId == 0) revert AVACoreTypes.EmptyValue();
        (uint256 stateWord, bytes32 stateAppId,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(recognisedStateId);
        uint256 governedObjectId = stateWord & 0xffffffffff;
        AVACoreTypes.RecognisedStateStatus stateStatus = AVACoreTypes.RecognisedStateStatus(uint8(stateWord >> 248));
        _requireConfigurator(stateAppId, msg.sender);

        if (deadlines[recognisedStateId].outcome != TimeoutOutcome.None) {
            revert DeadlineAlreadySet(recognisedStateId);
        }
        if (outcome == TimeoutOutcome.None) revert InvalidTimeoutOutcome(outcome);
        if (deadlineSeconds <= block.timestamp) {
            revert InvalidDeadline(recognisedStateId, deadlineSeconds, block.timestamp);
        }
        // RecognisedStateStatus.Vested (5) through Restored (9) cover Vested, Frozen, Downgraded, Voided, and Restored.
        if (stateStatus >= AVACoreTypes.RecognisedStateStatus.Vested) {
            revert AVACoreTypes.InvalidState(recognisedStateId);
        }

        AVACoreTypes.RecognisedStateStatus sourceStatus = AVACoreTypes.RecognisedStateStatus.None;
        AVACoreTypes.RecognisedStateStatus targetStatus = AVACoreTypes.RecognisedStateStatus.None;

        if (outcome == TimeoutOutcome.EscalateOnExpiry) {
            if (escalationWorkflowKey == bytes32(0)) revert AVACoreTypes.EmptyValue();
            sourceStatus = AVACoreTypes.RecognisedStateStatus.Challengeable;
            targetStatus = AVACoreTypes.RecognisedStateStatus.Frozen;
        } else {
            if (escalationWorkflowKey != bytes32(0) || escalationPolicyHash != bytes32(0)) {
                revert AVACoreTypes.InvalidState(recognisedStateId);
            }
            if (outcome == TimeoutOutcome.DefaultFreezeOnExpiry) {
                sourceStatus = AVACoreTypes.RecognisedStateStatus.Challengeable;
                targetStatus = AVACoreTypes.RecognisedStateStatus.Frozen;
            }
        }

        DeadlineConfig storage cfg = deadlines[recognisedStateId];
        cfg.outcome = outcome;
        cfg.timeoutSourceStatus = sourceStatus;
        cfg.timeoutTargetStatus = targetStatus;
        cfg.deadlineSeconds = deadlineSeconds;
        cfg.orderInSecond = orderInSecond;
        if (timeline != bytes32(0)) cfg.timeline = timeline;
        if (escalationWorkflowKey != bytes32(0)) cfg.escalationWorkflowKey = escalationWorkflowKey;
        if (escalationPolicyHash != bytes32(0)) cfg.escalationPolicyHash = escalationPolicyHash;

        emit DeadlineConfigured(
            recognisedStateId,
            stateAppId,
            governedObjectId,
            outcome,
            deadlineSeconds,
            orderInSecond,
            timeline,
            escalationWorkflowKey,
            escalationPolicyHash
        );
    }

    function getDeadline(uint256 recognisedStateId) external view returns (DeadlineConfig memory) {
        return deadlines[recognisedStateId];
    }

    /// @notice Returns true if any bound challenge extension reports an open challenge for this recognised state.
    function hasOpenChallenge(uint256 recognisedStateId) public view returns (bool) {
        if (_hasDirectOpenChallenge(recognisedStateId)) return true;
        (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(recognisedStateId);
        return _hasProbedOpenChallenge((stateWord >> 120) & 0xffffffffff, recognisedStateId);
    }

    /// @notice Evaluates the deadline for a recognised state using current block time (and POINT_FEED if configured).
    function evaluateDeadline(uint256 recognisedStateId)
        public
        view
        returns (AVAEventTime.Relation relation, bool canProgress, bool canTriggerTimeout, TimeoutOutcome outcome)
    {
        DeadlineConfig storage cfg = deadlines[recognisedStateId];
        outcome = cfg.outcome;
        if (outcome == TimeoutOutcome.None) {
            return (AVAEventTime.Relation.Unknown, true, false, TimeoutOutcome.None);
        }
        return _finalizeEvaluation(recognisedStateId, outcome, _evaluateRelation(cfg));
    }

    /// @notice Evaluates a stored deadline against an explicit AVAEventTime.Point using AVAEventTime.comparePoints.
    function evaluateDeadlineWithPoint(uint256 recognisedStateId, AVAEventTime.Point calldata currentPoint)
        external
        view
        returns (AVAEventTime.Relation relation, bool canProgress, bool canTriggerTimeout, TimeoutOutcome outcome)
    {
        DeadlineConfig storage cfg = deadlines[recognisedStateId];
        outcome = cfg.outcome;
        if (outcome == TimeoutOutcome.None) {
            return (AVAEventTime.Relation.Unknown, true, false, TimeoutOutcome.None);
        }
        AVAEventTime.Point memory deadlinePoint =
            AVAEventTime.Point(cfg.deadlineSeconds, cfg.orderInSecond, cfg.timeline);
        return _finalizeEvaluation(recognisedStateId, outcome, AVAEventTime.comparePoints(currentPoint, deadlinePoint));
    }

    function _finalizeEvaluation(uint256 recognisedStateId, TimeoutOutcome outcome, AVAEventTime.Relation relation)
        private
        view
        returns (AVAEventTime.Relation, bool canProgress, bool canTriggerTimeout, TimeoutOutcome)
    {
        canProgress = (relation == AVAEventTime.Relation.Before);
        canTriggerTimeout = (relation == AVAEventTime.Relation.After)
            && (outcome == TimeoutOutcome.DefaultFreezeOnExpiry || outcome == TimeoutOutcome.EscalateOnExpiry)
            && !hasOpenChallenge(recognisedStateId);
        return (relation, canProgress, canTriggerTimeout, outcome);
    }

    /// @inheritdoc IAVATransitionGuard
    function validateTransition(
        uint256 packageId,
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind kind
    ) external view override {
        if (msg.sender != address(GOVERNANCE_KERNEL)) {
            _requireCanonicalSource(recognisedStateId, packageId, bytes32(0), bytes32(0), 0, false);
        }
        _enforceDeadline(packageId, recognisedStateId, fromStatus, toStatus, kind);

        if (INNER_TRANSITION_GUARD != address(0)) {
            _requirePinnedIdentity(INNER_TRANSITION_GUARD, INNER_TRANSITION_GUARD_IDENTITY, packageId);
            IAVATransitionGuard(INNER_TRANSITION_GUARD).validateTransition(
                packageId, recognisedStateId, fromStatus, toStatus, kind
            );
        }
    }

    /// @inheritdoc IAVATransitionRuleModule
    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata context)
        external
        view
        override
    {
        _requireCanonicalSource(
            context.recognisedStateId,
            context.packageId,
            context.appId,
            context.workflowKey,
            context.governedObjectId,
            true
        );
        if (isKeeperGateway[context.appId][context.actor]) {
            TimeoutOutcome outcome = deadlines[context.recognisedStateId].outcome;
            if (
                (outcome != TimeoutOutcome.DefaultFreezeOnExpiry && outcome != TimeoutOutcome.EscalateOnExpiry)
                    || context.transitionKind != AVACoreTypes.TransitionKind.Generic
                    || context.fromStatus != AVACoreTypes.RecognisedStateStatus.Challengeable
                    || context.toStatus != AVACoreTypes.RecognisedStateStatus.Frozen
            ) {
                revert KeeperTransitionForbidden(context.recognisedStateId, context.fromStatus, context.toStatus);
            }
        }

        _enforceDeadline(
            context.packageId, context.recognisedStateId, context.fromStatus, context.toStatus, context.transitionKind
        );

        if (INNER_TRANSITION_RULE != address(0)) {
            _requirePinnedIdentity(INNER_TRANSITION_RULE, INNER_TRANSITION_RULE_IDENTITY, context.packageId);
            IAVATransitionRuleModule(INNER_TRANSITION_RULE).validateTransition(context);
        }
    }

    function _requireCanonicalSource(
        uint256 recognisedStateId,
        uint256 packageId,
        bytes32 expectedAppId,
        bytes32 expectedWorkflowKey,
        uint256 expectedObjectId,
        bool checkContext
    ) private view {
        (uint256 stateWord, bytes32 stateAppId, bytes32 stateWorkflowKey) =
            GOVERNANCE_KERNEL.fetchSourceStateTuple(recognisedStateId);
        if (
            ((stateWord >> 120) & 0xffffffffff) != packageId
                || (
                    checkContext
                        && (
                            stateAppId != expectedAppId || stateWorkflowKey != expectedWorkflowKey
                                || (stateWord & 0xffffffffff) != expectedObjectId
                        )
                )
        ) {
            revert AVACoreTypes.InvalidState(recognisedStateId);
        }
    }

    /// @dev Core's generic freeze edge is `Challengeable -> Frozen`. A configured deadline permits it strictly
    ///      after the cutoff with no open challenges and a freeze or escalation outcome. Downgrade, voiding,
    ///      challenge correction, restoration and authorised repair bypass the deadline check.
    function _enforceDeadline(
        uint256 packageId,
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind kind
    ) private view {
        if (
            kind == AVACoreTypes.TransitionKind.ChallengeCorrection || kind == AVACoreTypes.TransitionKind.Restoration
                || kind == AVACoreTypes.TransitionKind.AuthorisedRepair
                || toStatus == AVACoreTypes.RecognisedStateStatus.Downgraded
                || toStatus == AVACoreTypes.RecognisedStateStatus.Voided
        ) {
            return;
        }
        DeadlineConfig storage cfg = deadlines[recognisedStateId];
        TimeoutOutcome outcome = cfg.outcome;
        if (outcome == TimeoutOutcome.None) {
            return;
        }

        AVAEventTime.Relation relation = _evaluateRelation(cfg);
        bool isFreezeTransition = kind == AVACoreTypes.TransitionKind.Generic
            && fromStatus == AVACoreTypes.RecognisedStateStatus.Challengeable
            && toStatus == AVACoreTypes.RecognisedStateStatus.Frozen;

        if (isFreezeTransition) {
            if (outcome == TimeoutOutcome.RejectOnExpiry) {
                revert TimeoutOutcomeDisabled(recognisedStateId);
            }
            if (relation != AVAEventTime.Relation.After) {
                revert TimeoutNotAfterDeadline(recognisedStateId, relation);
            }
            if (_hasOpenChallenge(packageId, recognisedStateId)) {
                revert TimeoutBlockedByOpenChallenge(recognisedStateId);
            }
        } else {
            if (relation != AVAEventTime.Relation.Before) {
                revert ProgressionBlockedByDeadline(recognisedStateId, relation);
            }
        }
    }

    function _evaluateRelation(DeadlineConfig storage cfg) private view returns (AVAEventTime.Relation) {
        uint64 deadlineSeconds = cfg.deadlineSeconds;
        AVAEventTime.Relation secRel = AVAEventTime.compareSeconds(block.timestamp, deadlineSeconds);
        if (secRel != AVAEventTime.Relation.Unknown) {
            return secRel;
        }
        bytes32 timeline = cfg.timeline;
        if (POINT_FEED == address(0) || timeline == bytes32(0)) {
            return AVAEventTime.Relation.Unknown;
        }
        try IAVATimelinePointFeed(POINT_FEED).currentEventPoint(timeline) returns (
            AVAEventTime.Point memory currentPt
        ) {
            if (currentPt.secondsSinceEpoch != block.timestamp) {
                return AVAEventTime.Relation.Unknown;
            }
            return AVAEventTime.comparePoints(
                currentPt, AVAEventTime.Point(deadlineSeconds, cfg.orderInSecond, timeline)
            );
        } catch {
            return AVAEventTime.Relation.Unknown;
        }
    }

    function _supportsOpenChallengeQuery(address target) private view returns (bool supported) {
        if (!AVACoreTypes.hasContractCode(target)) return false;
        bytes4 selector = IAVAOpenChallengeQuery.openChallengeCountByRecognisedState.selector;
        assembly ("memory-safe") {
            mstore(0x00, selector)
            mstore(0x04, 0)
            let ok := staticcall(gas(), target, 0x00, 0x24, 0x00, 0x20)
            // Treat any return or revert with data on stateId == 0 as implementing the selector
            // (matching _probeOpenChallenge's empty-revert convention for absent selectors)
            // so modules rejecting id == 0 or returning malformed data are queried directly at runtime.
            supported := or(ok, iszero(iszero(returndatasize())))
        }
    }

    function _queryDirectOpenChallenge(address target, uint256 recognisedStateId) private view returns (bool hasOpen) {
        bytes4 selector = IAVAOpenChallengeQuery.openChallengeCountByRecognisedState.selector;
        assembly ("memory-safe") {
            mstore(0x00, selector)
            mstore(0x04, recognisedStateId)
            let ok := staticcall(gas(), target, 0x00, 0x24, 0x00, 0x20)
            if iszero(ok) {
                let rds := returndatasize()
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, rds)
                revert(ptr, rds)
            }
            if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }
            hasOpen := iszero(iszero(mload(0x00)))
        }
    }

    function _hasDirectOpenChallenge(uint256 recognisedStateId) private view returns (bool) {
        if (CHALLENGE_EXTENSION != address(0) && _queryDirectOpenChallenge(CHALLENGE_EXTENSION, recognisedStateId)) {
            return true;
        }
        if (INNER_GUARD_IS_CHALLENGE_QUERY && _queryDirectOpenChallenge(INNER_TRANSITION_GUARD, recognisedStateId)) {
            return true;
        }
        if (INNER_RULE_IS_CHALLENGE_QUERY && _queryDirectOpenChallenge(INNER_TRANSITION_RULE, recognisedStateId)) {
            return true;
        }
        return false;
    }

    function _hasOpenChallenge(uint256 packageId, uint256 recognisedStateId) private view returns (bool) {
        return _hasDirectOpenChallenge(recognisedStateId) || _hasProbedOpenChallenge(packageId, recognisedStateId);
    }

    function _probeCandidate(address candidate, uint256 recognisedStateId) private view returns (bool) {
        if (
            candidate == address(0) || candidate == address(this) || candidate == CHALLENGE_EXTENSION
                || (INNER_GUARD_IS_CHALLENGE_QUERY && candidate == INNER_TRANSITION_GUARD)
                || (INNER_RULE_IS_CHALLENGE_QUERY && candidate == INNER_TRANSITION_RULE)
        ) {
            return false;
        }
        return _probeOpenChallenge(candidate, recognisedStateId);
    }

    function _hasProbedOpenChallenge(uint256 packageId, uint256 recognisedStateId) private view returns (bool) {
        // Constructor probes query stateId == 0, which may revert empty on modules that still serve
        // nonzero state IDs. Probe bound modules and unclassified inner modules with real IDs once per address.
        address c0 = GOVERNANCE_KERNEL.sourceBoundTransitionRequesterByPackage(packageId);
        if (_probeCandidate(c0, recognisedStateId)) return true;
        address c1 = address(GOVERNANCE_KERNEL.transitionGuardByPackage(packageId));
        if (c1 != c0 && _probeCandidate(c1, recognisedStateId)) return true;
        address c2 = INNER_GUARD_IS_CHALLENGE_QUERY ? address(0) : INNER_TRANSITION_GUARD;
        if (c2 != c0 && c2 != c1 && _probeCandidate(c2, recognisedStateId)) return true;
        address c3 = INNER_RULE_IS_CHALLENGE_QUERY ? address(0) : INNER_TRANSITION_RULE;
        return c3 != c0 && c3 != c1 && c3 != c2 && _probeCandidate(c3, recognisedStateId);
    }

    function _probeOpenChallenge(address target, uint256 recognisedStateId) private view returns (bool blocked) {
        if (!AVACoreTypes.hasContractCode(target)) return false;
        bytes4 selector = IAVAOpenChallengeQuery.openChallengeCountByRecognisedState.selector;
        assembly ("memory-safe") {
            mstore(0x00, selector)
            mstore(0x04, recognisedStateId)
            let gBefore := gas()
            let ok := staticcall(gas(), target, 0x00, 0x24, 0x00, 0x20)
            switch ok
            case 0 {
                // Treat an empty revert with normal remaining gas as an unsupported selector.
                // Propagate EIP-150 OOG failures (callee consumed ~63/64 of forwarded gas) so
                // dynamic probes revert instead of returning false.
                let rds := returndatasize()
                if iszero(rds) {
                    if lt(mul(gas(), 32), gBefore) { revert(0, 0) }
                }
                blocked := iszero(iszero(rds))
            }
            default {
                blocked := or(iszero(eq(returndatasize(), 0x20)), iszero(iszero(mload(0x00))))
            }
        }
    }

    function _requireConfigurator(bytes32 appId, address caller) private view {
        if (workflowConfigurators[appId][caller]) return;
        try APPLICATION_REGISTRY.requireApplicationAdmin(caller, appId) {}
        catch {
            revert NotDeadlineConfigurator(appId, caller);
        }
    }
}
