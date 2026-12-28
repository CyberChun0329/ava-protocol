// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "../../core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEventTime} from "../../core/AVAEventTime.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVALivenessGuard} from "./AVALivenessGuard.sol";

/// @notice Lets eligible external callers trigger a freeze after an application deadline.
/// @dev The application should grant the gateway a dedicated role with only transition permission. The gateway
///      checks for that permission and rejects six designated grants. Callers need no Core permissions and
///      can be subject to an application allowlist. The liveness guard must permit the timeout.
contract AVAKeeperGateway {
    struct AppGatewayConfig {
        bytes32 gatewayRoleKey;
        bytes32 gatewaySubjectId;
        bool allowlistOnly;
        bool configured;
    }

    struct TimeoutExecutionRecord {
        uint256 transitionId;
        address keeper;
        uint64 triggeredAt;
        AVALivenessGuard.TimeoutOutcome outcome;
        bytes32 transitionCommitment;
        bytes32 reasonHash;
        bytes32 escalationWorkflowKey;
        bytes32 escalationPolicyHash;
    }

    struct StoredTimeoutExecutionRecord {
        // Slot 0 (32B): 20 + 6 + 5 + 1
        address keeper;
        uint48 triggeredAt;
        uint40 transitionId;
        AVALivenessGuard.TimeoutOutcome outcome;
        // Slot 1 (32B)
        bytes32 transitionCommitment;
    }

    struct BatchMemo {
        bytes32 appId;
        bytes32 gatewayRoleKey;
        bytes32 gatewaySubjectId;
        uint256 packageId;
        bool enabled;
    }

    error GatewayNotConfigured(bytes32 appId);
    error GatewayRoleMissingTransitionPermission(bytes32 appId, bytes32 roleKey, bytes32 subjectId);
    error GatewayRoleOverPrivileged(bytes32 appId, bytes32 roleKey, bytes32 forbiddenActionKey);
    error KeeperNotAllowed(bytes32 appId, address caller);
    error GuardNotBoundToPackage(uint256 packageId, address boundGuard, address expectedGuard);
    error TimeoutNotTriggerable(
        uint256 recognisedStateId, AVAEventTime.Relation relation, AVALivenessGuard.TimeoutOutcome outcome
    );
    error ForbiddenTimeoutTransition(
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus
    );
    error InvalidTransitionCommitment(uint256 recognisedStateId, bytes32 expectedCommitment, bytes32 suppliedCommitment);
    error InvalidBatchSize(uint256 length, uint256 maxBatchSize);
    error BatchLengthMismatch(uint256 idsLength, uint256 commitmentsLength);

    uint256 public constant MAX_BATCH_SIZE = 32;
    bytes32 private constant COMMITMENT_DOMAIN = keccak256("ava.liveness.timeout-commitment.v1");
    uint256 private constant EXECUTION_LOCK_SLOT = 1;

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVALivenessGuard public immutable LIVENESS_GUARD;

    mapping(bytes32 => AppGatewayConfig) private appConfigs;
    mapping(bytes32 => mapping(address => bool)) public allowedKeepers;
    mapping(uint256 => StoredTimeoutExecutionRecord) private timeoutExecutions;

    event AppGatewayConfigured(
        bytes32 indexed appId, bytes32 indexed roleKey, bytes32 indexed subjectId, bool allowlistOnly
    );
    event KeeperAllowlistUpdated(bytes32 indexed appId, address indexed keeper, bool allowed);
    event TimeoutTriggered(
        uint256 indexed recognisedStateId,
        bytes32 indexed appId,
        uint256 indexed transitionId,
        address keeper,
        AVALivenessGuard.TimeoutOutcome outcome,
        bytes32 transitionCommitment,
        bytes32 reasonHash
    );
    event EscalationRecorded(
        uint256 indexed recognisedStateId,
        bytes32 indexed appId,
        uint256 indexed transitionId,
        bytes32 escalationWorkflowKey,
        bytes32 escalationPolicyHash,
        address keeper,
        bytes32 reasonHash
    );

    modifier nonReentrant() {
        uint256 entered;
        assembly ("memory-safe") {
            entered := tload(EXECUTION_LOCK_SLOT)
        }
        if (entered != 0) revert AVACoreTypes.InvalidState(0);
        assembly ("memory-safe") {
            tstore(EXECUTION_LOCK_SLOT, 1)
        }
        _;
        assembly ("memory-safe") {
            tstore(EXECUTION_LOCK_SLOT, 0)
        }
    }

    constructor(AVAGovernanceKernel kernel_, AVALivenessGuard livenessGuard_) {
        if (!AVACoreTypes.hasContractCode(address(kernel_)) || !AVACoreTypes.hasContractCode(address(livenessGuard_))) {
            revert AVACoreTypes.EmptyValue();
        }
        if (address(livenessGuard_.GOVERNANCE_KERNEL()) != address(kernel_)) {
            revert AVACoreTypes.InvalidState(0);
        }

        GOVERNANCE_KERNEL = kernel_;
        AUTHORITY_MATRIX = kernel_.AUTHORITY_MATRIX();
        APPLICATION_REGISTRY = AUTHORITY_MATRIX.APPLICATION_REGISTRY();
        RULE_PACKAGE_REGISTRY = kernel_.RULE_PACKAGE_REGISTRY();
        LIVENESS_GUARD = livenessGuard_;
    }

    /// @notice Sets the application's gateway role, subject and whether to require an allowlisted caller.
    function configureAppGateway(
        bytes32 appId,
        bytes32 gatewayRoleKey,
        bytes32 gatewaySubjectId,
        bool allowlistOnly
    ) external {
        if (appId == bytes32(0) || gatewayRoleKey == bytes32(0) || gatewaySubjectId == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        _assertLeastPrivilege(appId, gatewayRoleKey, gatewaySubjectId);

        appConfigs[appId] = AppGatewayConfig({
            gatewayRoleKey: gatewayRoleKey,
            gatewaySubjectId: gatewaySubjectId,
            allowlistOnly: allowlistOnly,
            configured: true
        });

        emit AppGatewayConfigured(appId, gatewayRoleKey, gatewaySubjectId, allowlistOnly);
    }

    function setKeeperAllowed(bytes32 appId, address keeper, bool allowed) external {
        if (appId == bytes32(0) || keeper == address(0)) revert AVACoreTypes.EmptyValue();
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        allowedKeepers[appId][keeper] = allowed;
        emit KeeperAllowlistUpdated(appId, keeper, allowed);
    }

    function getAppGatewayConfig(bytes32 appId) external view returns (AppGatewayConfig memory) {
        return appConfigs[appId];
    }

    function getTimeoutExecution(uint256 recognisedStateId) external view returns (TimeoutExecutionRecord memory) {
        StoredTimeoutExecutionRecord storage stored = timeoutExecutions[recognisedStateId];
        address keeper = stored.keeper;
        if (keeper == address(0)) {
            TimeoutExecutionRecord memory empty;
            return empty;
        }
        uint256 transitionId = stored.transitionId;
        AVALivenessGuard.TimeoutOutcome outcome = stored.outcome;
        bytes32 escalationWorkflowKey;
        bytes32 escalationPolicyHash;
        if (outcome == AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry) {
            AVALivenessGuard.DeadlineConfig memory deadlineCfg = LIVENESS_GUARD.getDeadline(recognisedStateId);
            escalationWorkflowKey = deadlineCfg.escalationWorkflowKey;
            escalationPolicyHash = deadlineCfg.escalationPolicyHash;
        }
        return TimeoutExecutionRecord({
            transitionId: transitionId,
            keeper: keeper,
            triggeredAt: stored.triggeredAt,
            outcome: outcome,
            transitionCommitment: stored.transitionCommitment,
            reasonHash: GOVERNANCE_KERNEL.getRecognisedStateTransitionReference(transitionId).reasonHash,
            escalationWorkflowKey: escalationWorkflowKey,
            escalationPolicyHash: escalationPolicyHash
        });
    }

    /// @notice Computes the commitment required to trigger a timeout for the current recognised state.
    function computeTransitionCommitment(uint256 recognisedStateId) external view returns (bytes32) {
        (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(recognisedStateId);
        AVALivenessGuard.DeadlineConfig memory cfg = LIVENESS_GUARD.getDeadline(recognisedStateId);
        return _computeTransitionCommitment(
            recognisedStateId,
            (stateWord >> 80) & 0xffffffffff,
            (stateWord >> 248) & 0xff,
            cfg.timeoutTargetStatus,
            cfg.outcome
        );
    }

    function _computeTransitionCommitment(
        uint256 recognisedStateId,
        uint256 lastTransitionId,
        uint256 statusVal,
        AVACoreTypes.RecognisedStateStatus timeoutTargetStatus,
        AVALivenessGuard.TimeoutOutcome outcome
    ) private view returns (bytes32 commitment) {
        bytes32 domain = COMMITMENT_DOMAIN;
        uint256 targetStatusVal = uint8(timeoutTargetStatus);
        uint256 outcomeVal = uint8(outcome);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), address())
            mstore(add(ptr, 0x60), recognisedStateId)
            mstore(add(ptr, 0x80), lastTransitionId)
            mstore(add(ptr, 0xa0), statusVal)
            mstore(add(ptr, 0xc0), targetStatusVal)
            mstore(add(ptr, 0xe0), outcomeVal)
            commitment := keccak256(ptr, 0x100)
        }
    }

    /// @notice Moves an eligible recognised state to Frozen after the deadline.
    function triggerTimeoutTransition(uint256 recognisedStateId, bytes32 transitionCommitment, bytes32 reasonHash)
        external
        nonReentrant
        returns (uint256 transitionId)
    {
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        BatchMemo memory memo;
        return _triggerTimeout(recognisedStateId, transitionCommitment, reasonHash, memo);
    }

    /// @notice Triggers up to MAX_BATCH_SIZE eligible timeouts in one transaction.
    function triggerTimeoutTransitionsBatch(
        uint256[] calldata recognisedStateIds,
        bytes32[] calldata transitionCommitments,
        bytes32 reasonHash
    ) external nonReentrant returns (uint256[] memory transitionIds) {
        uint256 len = recognisedStateIds.length;
        if (len == 0 || len > MAX_BATCH_SIZE) revert InvalidBatchSize(len, MAX_BATCH_SIZE);
        if (len != transitionCommitments.length) {
            revert BatchLengthMismatch(len, transitionCommitments.length);
        }
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();

        transitionIds = new uint256[](len);
        BatchMemo memory memo;
        memo.enabled = len > 1;
        for (uint256 i; i < len;) {
            if (i + 1 == len) memo.enabled = false;
            transitionIds[i] = _triggerTimeout(recognisedStateIds[i], transitionCommitments[i], reasonHash, memo);
            unchecked {
                ++i;
            }
        }
    }

    function _triggerTimeout(
        uint256 recognisedStateId,
        bytes32 transitionCommitment,
        bytes32 reasonHash,
        BatchMemo memory memo
    ) private returns (uint256 transitionId) {
        if (recognisedStateId == 0 || transitionCommitment == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }

        (uint256 stateWord, bytes32 stateAppId,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(recognisedStateId);
        uint256 statePackageId = (stateWord >> 120) & 0xffffffffff;
        uint256 stateLastTransitionId = (stateWord >> 80) & 0xffffffffff;
        uint256 stateStatusRaw = (stateWord >> 248) & 0xff;
        if (stateAppId != memo.appId) {
            AppGatewayConfig storage appCfg = appConfigs[stateAppId];
            if (!appCfg.configured) revert GatewayNotConfigured(stateAppId);
            if (appCfg.allowlistOnly && !allowedKeepers[stateAppId][msg.sender]) {
                revert KeeperNotAllowed(stateAppId, msg.sender);
            }
            bytes32 roleKey = appCfg.gatewayRoleKey;
            bytes32 subjectId = appCfg.gatewaySubjectId;
            _assertLeastPrivilege(stateAppId, roleKey, subjectId);
            memo.gatewayRoleKey = roleKey;
            memo.gatewaySubjectId = subjectId;
        }

        bool samePkg = statePackageId == memo.packageId;
        if (!samePkg) {
            address boundGuard = address(GOVERNANCE_KERNEL.transitionGuardByPackage(statePackageId));
            if (boundGuard != address(LIVENESS_GUARD)) {
                address boundRule =
                    RULE_PACKAGE_REGISTRY.getOptionalModule(statePackageId, AVACapabilityKeys.TRANSITION_RULE);
                if (boundRule != address(LIVENESS_GUARD)) {
                    revert GuardNotBoundToPackage(statePackageId, boundGuard, address(LIVENESS_GUARD));
                }
            }
        }

        (AVAEventTime.Relation relation,, bool canTriggerTimeout, AVALivenessGuard.TimeoutOutcome outcome) =
            LIVENESS_GUARD.evaluateDeadline(recognisedStateId);
        if (relation != AVAEventTime.Relation.After || !canTriggerTimeout) {
            revert TimeoutNotTriggerable(recognisedStateId, relation, outcome);
        }

        if (stateStatusRaw != uint256(AVACoreTypes.RecognisedStateStatus.Challengeable)) {
            revert ForbiddenTimeoutTransition(
                recognisedStateId,
                AVACoreTypes.RecognisedStateStatus(stateStatusRaw),
                AVACoreTypes.RecognisedStateStatus.Frozen
            );
        }

        bytes32 expectedCommitment = _computeTransitionCommitment(
            recognisedStateId,
            stateLastTransitionId,
            stateStatusRaw,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            outcome
        );
        if (transitionCommitment != expectedCommitment) {
            revert InvalidTransitionCommitment(recognisedStateId, expectedCommitment, transitionCommitment);
        }

        // Keep these checks for the next batch item only if this transition has no post-transition hook.
        bool canMemo = memo.enabled
            && (samePkg || address(GOVERNANCE_KERNEL.postTransitionHookByPackage(statePackageId)) == address(0));

        string memory reasonURI = outcome == AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry
            ? "ava:liveness:timeout-escalated"
            : "ava:liveness:timeout-frozen";

        transitionId = GOVERNANCE_KERNEL.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: recognisedStateId,
                roleKey: memo.gatewayRoleKey,
                authorityId: memo.gatewaySubjectId,
                toStatus: AVACoreTypes.RecognisedStateStatus.Frozen,
                reasonHash: reasonHash,
                reasonURI: reasonURI
            })
        );

        if (block.timestamp > type(uint48).max || transitionId > type(uint40).max) {
            revert AVACoreTypes.InvalidState(recognisedStateId);
        }

        timeoutExecutions[recognisedStateId] = StoredTimeoutExecutionRecord({
            keeper: msg.sender,
            triggeredAt: uint48(block.timestamp),
            transitionId: uint40(transitionId),
            outcome: outcome,
            transitionCommitment: transitionCommitment
        });

        emit TimeoutTriggered(
            recognisedStateId, stateAppId, transitionId, msg.sender, outcome, transitionCommitment, reasonHash
        );

        if (outcome == AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry) {
            AVALivenessGuard.DeadlineConfig memory deadlineCfg = LIVENESS_GUARD.getDeadline(recognisedStateId);
            emit EscalationRecorded(
                recognisedStateId,
                stateAppId,
                transitionId,
                deadlineCfg.escalationWorkflowKey,
                deadlineCfg.escalationPolicyHash,
                msg.sender,
                reasonHash
            );
        }

        if (canMemo) {
            memo.appId = stateAppId;
            memo.packageId = statePackageId;
        } else if (memo.enabled) {
            memo.appId = bytes32(0);
            memo.packageId = 0;
        }
    }

    function _assertLeastPrivilege(bytes32 appId, bytes32 roleKey, bytes32 subjectId) private view {
        if (
            !AUTHORITY_MATRIX.isAuthorisedSubject(
                address(this), appId, roleKey, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, subjectId
            )
        ) {
            revert GatewayRoleMissingTransitionPermission(appId, roleKey, subjectId);
        }
        bytes32[6] memory forbidden = [
            AVACoreTypes.ACTION_FORM_RECOGNISED_STATE,
            AVACoreTypes.ACTION_VEST_RECOGNISED_STATE,
            AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT,
            AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            AVACoreTypes.ACTION_RECORD_ALLOCATION,
            AVACoreTypes.ACTION_REVIEW_CORRECTION
        ];
        for (uint256 i; i < 6;) {
            bytes32 actionKey = forbidden[i];
            (bool allowed,) = AUTHORITY_MATRIX.permissionState(appId, roleKey, actionKey);
            if (allowed) {
                revert GatewayRoleOverPrivileged(appId, roleKey, actionKey);
            }
            unchecked {
                ++i;
            }
        }
    }
}
