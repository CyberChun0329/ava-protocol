// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVARequestSupport} from "./AVARequestSupport.sol";

interface IAVAExecutionOwner {
    function SUPPORT() external view returns (address);
}

/// @notice A declared local adapter must confine its effect to this helper's fenced call.
interface IAVAFencedSplitExecutor {
    function fencedSplitInterfaceVersion() external view returns (uint256);
    function fencedExecutionConfigurationHash() external view returns (bytes32);
    function executeFencedEffect(uint256 requestId, uint256 attemptId, bytes calldata parameters)
        external
        returns (bytes32 effectHash);
}

/// @notice Record execution attempts without reopening a consumed request.
/// @dev The request extension checks support and policy. This contract limits which attempt can act.
contract AVAExecutionLifecycle {
    enum ReportKind {
        None,
        FailedNoEffect,
        PartialEffect,
        OutcomeUnknown,
        ContradictoryEffect
    }

    struct Declaration {
        address executor;
        bytes32 codeHash;
        bytes32 configurationHash;
        bytes32 parametersHash;
        uint256 latestAttemptId;
        uint256 liveAttemptId;
        uint256 latestReportId;
        uint256 latestRecoveryId;
        bool frozen;
        bool completed;
    }

    struct Attempt {
        uint256 id;
        uint256 requestId;
        uint256 previousAttemptId;
        uint256 recoveryId;
        address triggeredBy;
        uint64 startedAt;
        uint64 endedAt;
        bool retired;
        bool completed;
        bytes32 effectHash;
    }

    struct AttemptReport {
        uint256 id;
        uint256 requestId;
        uint256 attemptId;
        uint256 previousReportId;
        ReportKind kind;
        bytes32 receiptHash;
        address reporter;
        uint64 reportedAt;
    }

    struct RecoveryInput {
        uint256 requestId;
        uint256 expectedReportId;
        uint256 decisionEvidenceId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
    }

    struct Recovery {
        uint256 id;
        RecoveryInput input;
        uint256 attemptId;
        uint256 previousRecoveryId;
        address actor;
        bytes32 decisionHash;
        uint64 authorisedAt;
        bool used;
    }

    struct StoredDeclaration {
        address executor;
        bool frozen;
        bool completed;
        bytes32 codeHash;
        bytes32 configurationHash;
        bytes32 parametersHash;
        uint64 latestAttemptId;
        uint64 liveAttemptId;
        uint64 latestReportId;
        uint64 latestRecoveryId;
    }

    struct StoredAttempt {
        // Packed writes in _start depend on this slot/bit layout.
        uint64 requestId;
        uint64 previousAttemptId;
        uint64 recoveryId;
        uint64 startedAt;
        address triggeredBy;
        uint64 endedAt;
        bool exists;
        bool retired;
        bool completed;
    }

    struct StoredAttemptReport {
        // Packed write in report depends on this slot/bit layout.
        uint48 requestId;
        uint48 attemptId;
        uint48 previousReportId;
        uint64 reportedAt;
        ReportKind kind;
        uint40 recoveryId;
        bytes32 receiptHash;
    }

    struct StoredRecovery {
        // Packed writes in authorise depend on this slot/bit layout.
        uint64 requestId;
        uint64 expectedReportId;
        uint64 decisionEvidenceId;
        uint64 previousRecoveryId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        bytes32 decisionHash;
        address actor;
        uint64 authorisedAt;
        bool used;
    }

    address public immutable REQUEST_ALLOCATION;
    mapping(uint256 => StoredDeclaration) private declarations;
    mapping(uint256 => StoredAttempt) private attempts;
    mapping(uint256 => StoredAttemptReport) private reports;
    mapping(uint256 => StoredRecovery) private recoveries;
    // Follow the previous-record links from each request's latest entry to read its history.
    uint256 private nextAttemptId = 1;
    uint256 private nextReportId = 1;
    uint256 private nextRecoveryId = 1;
    uint256 private constant EXECUTING_LOCK_SLOT = 1;

    event SplitModeDeclared(
        uint256 indexed requestId, address indexed executor, bytes32 codeHash, bytes32 configurationHash
    );
    event AttemptStarted(uint256 indexed requestId, uint256 indexed attemptId, uint256 recoveryId);
    event AttemptReported(
        uint256 indexed requestId, uint256 indexed attemptId, uint256 indexed reportId, ReportKind kind
    );
    event RecoveryAuthorised(
        uint256 indexed requestId, uint256 indexed recoveryId, uint256 indexed reportId, address actor
    );
    event AttemptCompleted(uint256 indexed requestId, uint256 indexed attemptId, bytes32 effectHash);

    constructor() {
        REQUEST_ALLOCATION = msg.sender;
    }

    modifier onlyAllocation() {
        _requireAllocationUnlocked();
        _;
    }

    function _requireAllocationUnlocked() private view {
        uint256 locked;
        assembly ("memory-safe") {
            locked := tload(EXECUTING_LOCK_SLOT)
        }
        if (msg.sender != REQUEST_ALLOCATION || locked != 0) revert AVACoreTypes.InvalidState(0);
    }

    function declareSplit(uint256 requestId, address executor, bytes32 parametersHash, bytes32 configurationHash)
        external
        onlyAllocation
    {
        StoredDeclaration storage declaration = declarations[requestId];
        if (
            declaration.executor != address(0) || configurationHash == bytes32(0)
                || !AVACoreTypes.hasContractCode(executor)
                || IAVAFencedSplitExecutor(executor).fencedSplitInterfaceVersion() != 1
                || IAVAFencedSplitExecutor(executor).fencedExecutionConfigurationHash() != configurationHash
        ) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        bytes32 codeHash = executor.codehash;
        declaration.executor = executor;
        declaration.codeHash = codeHash;
        declaration.parametersHash = parametersHash;
        declaration.configurationHash = configurationHash;
        emit SplitModeDeclared(requestId, executor, codeHash, configurationHash);
    }

    function isSplit(uint256 requestId) external view returns (bool) {
        return declarations[requestId].executor != address(0);
    }

    function begin(uint256 requestId, address triggeredBy) external onlyAllocation returns (uint256) {
        StoredDeclaration storage declaration = _declaration(requestId);
        if (declaration.latestAttemptId != 0) revert AVACoreTypes.InvalidState(requestId);
        _requireIdentity(declaration, requestId);
        return _start(requestId, declaration, 0, triggeredBy);
    }

    /// @notice The executor can report on a retired attempt even after authority or support lapses.
    ///         Partial, uncertain or contradictory effects freeze further attempts, as does any report after completion.
    function report(uint256 requestId, uint256 attemptId, ReportKind kind, bytes32 receiptHash, address actor)
        external
        onlyAllocation
        returns (uint256 id)
    {
        StoredDeclaration storage declaration = _declaration(requestId);
        StoredAttempt storage attempt = _attempt(attemptId);
        bool declarationCompleted = declaration.completed;
        if (
            actor != declaration.executor || attempt.requestId != requestId || kind == ReportKind.None
                || receiptHash == bytes32(0)
                || (!declarationCompleted && kind == ReportKind.FailedNoEffect && attempt.retired
                    && attemptId < declaration.latestAttemptId)
        ) {
            revert AVACoreTypes.InvalidState(attemptId);
        }
        id = nextReportId++;
        uint256 prevReportId = declaration.latestReportId;
        if ((id | requestId | attemptId | prevReportId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(attemptId);
        }
        uint64 nowTs = uint64(block.timestamp);
        StoredAttemptReport storage entry = reports[id];
        uint256 repSlot0 = requestId | (attemptId << 48) | (prevReportId << 96) | (uint256(nowTs) << 144)
            | (uint256(uint8(kind)) << 208);
        assembly ("memory-safe") {
            sstore(entry.slot, repSlot0)
        }
        entry.receiptHash = receiptHash;
        declaration.latestReportId = uint64(id);
        bool completed = attempt.completed;
        if (!completed && !attempt.retired) {
            attempt.retired = true;
            attempt.endedAt = nowTs;
            declaration.liveAttemptId = 0;
        }
        if (kind != ReportKind.FailedNoEffect || declarationCompleted) {
            declaration.frozen = true;
            uint256 live = declaration.liveAttemptId;
            if (live != 0) {
                attempts[live].retired = true;
                attempts[live].endedAt = nowTs;
                declaration.liveAttemptId = 0;
            }
        }
        emit AttemptReported(requestId, attemptId, id, kind);
    }

    function authorise(RecoveryInput calldata input, address actor, address allocator, bytes32 decisionHash)
        external
        onlyAllocation
        returns (uint256 id)
    {
        StoredDeclaration storage declaration = _declaration(input.requestId);
        StoredAttemptReport storage reportRecord = _report(input.expectedReportId);
        if (
            declaration.frozen || declaration.completed || declaration.liveAttemptId != 0
                || declaration.latestReportId != input.expectedReportId || reportRecord.requestId != input.requestId
                || reportRecord.attemptId != declaration.latestAttemptId
                || reportRecord.kind != ReportKind.FailedNoEffect || actor == allocator || actor == declaration.executor
                || actor == address(0) || input.decisionEvidenceId == 0 || input.reasonHash == bytes32(0)
                || reportRecord.recoveryId != 0
        ) revert AVACoreTypes.InvalidState(input.requestId);
        _validateRecovery(input, actor, decisionHash);
        id = nextRecoveryId++;
        uint256 prevRecoveryId = declaration.latestRecoveryId;
        if (
            id > type(uint40).max
                || (input.requestId | input.expectedReportId | input.decisionEvidenceId | prevRecoveryId)
                    > type(uint64).max
        ) {
            revert AVACoreTypes.InvalidState(input.requestId);
        }
        StoredRecovery storage entry = recoveries[id];
        uint256 recSlot0 = input.requestId | (input.expectedReportId << 64) | (input.decisionEvidenceId << 128)
            | (prevRecoveryId << 192);
        uint256 recSlot5 = uint256(uint160(actor)) | (uint256(uint64(block.timestamp)) << 160);
        assembly ("memory-safe") {
            let s := entry.slot
            sstore(s, recSlot0)
            sstore(add(s, 5), recSlot5)
        }
        entry.roleKey = input.roleKey;
        entry.authorityId = input.authorityId;
        entry.reasonHash = input.reasonHash;
        entry.decisionHash = decisionHash;
        declaration.latestRecoveryId = uint64(id);
        reportRecord.recoveryId = uint40(id);
        emit RecoveryAuthorised(input.requestId, id, input.expectedReportId, actor);
    }

    function recover(uint256 requestId, uint256 recoveryId, address triggeredBy)
        external
        onlyAllocation
        returns (uint256)
    {
        StoredDeclaration storage declaration = _declaration(requestId);
        StoredRecovery storage recovery = _recovery(recoveryId);
        uint256 expectedReportId = recovery.expectedReportId;
        if (
            declaration.frozen || declaration.completed || declaration.liveAttemptId != 0 || recovery.used
                || recovery.requestId != requestId || declaration.latestRecoveryId != recoveryId
                || declaration.latestReportId != expectedReportId
                || declaration.latestAttemptId != reports[expectedReportId].attemptId
        ) revert AVACoreTypes.InvalidState(recoveryId);
        _validateRecovery(_recoveryInput(recovery), recovery.actor, recovery.decisionHash);
        _requireIdentity(declaration, requestId);
        recovery.used = true;
        return _start(requestId, declaration, recoveryId, triggeredBy);
    }

    /// @notice A revert rolls back the adapter's on-chain changes and the completion record.
    function complete(uint256 requestId, uint256 attemptId, bytes calldata parameters)
        external
        onlyAllocation
        returns (bytes32 effectHash)
    {
        StoredDeclaration storage declaration = _declaration(requestId);
        StoredAttempt storage attempt = _attempt(attemptId);
        if (
            declaration.frozen || declaration.completed || declaration.liveAttemptId != attemptId
                || attempt.requestId != requestId || attempt.retired || attempt.completed
                || keccak256(parameters) != declaration.parametersHash
        ) revert AVACoreTypes.InvalidState(attemptId);
        uint256 recoveryId = attempt.recoveryId;
        if (recoveryId != 0) {
            StoredRecovery storage recovery = recoveries[recoveryId];
            _validateRecovery(_recoveryInput(recovery), recovery.actor, recovery.decisionHash);
        }
        _requireIdentity(declaration, requestId);
        assembly ("memory-safe") {
            tstore(EXECUTING_LOCK_SLOT, 1)
        }
        effectHash = IAVAFencedSplitExecutor(declaration.executor).executeFencedEffect(requestId, attemptId, parameters);
        if (effectHash == bytes32(0)) revert AVACoreTypes.InvalidState(attemptId);
        _requireIdentity(declaration, requestId);
        assembly ("memory-safe") {
            tstore(EXECUTING_LOCK_SLOT, 0)
        }
        attempt.completed = true;
        attempt.endedAt = uint64(block.timestamp);
        declaration.completed = true;
        declaration.liveAttemptId = 0;
        emit AttemptCompleted(requestId, attemptId, effectHash);
    }

    function getDeclaration(uint256 requestId) external view returns (Declaration memory) {
        StoredDeclaration storage stored = _declaration(requestId);
        return Declaration({
            executor: stored.executor,
            codeHash: stored.codeHash,
            configurationHash: stored.configurationHash,
            parametersHash: stored.parametersHash,
            latestAttemptId: stored.latestAttemptId,
            liveAttemptId: stored.liveAttemptId,
            latestReportId: stored.latestReportId,
            latestRecoveryId: stored.latestRecoveryId,
            frozen: stored.frozen,
            completed: stored.completed
        });
    }

    function getAttempt(uint256 id) external view returns (Attempt memory) {
        StoredAttempt storage stored = _attempt(id);
        uint256 requestId = stored.requestId;
        bool completed = stored.completed;
        return Attempt({
            id: id,
            requestId: requestId,
            previousAttemptId: stored.previousAttemptId,
            recoveryId: stored.recoveryId,
            triggeredBy: stored.triggeredBy,
            startedAt: stored.startedAt,
            endedAt: stored.endedAt,
            retired: stored.retired,
            completed: completed,
            effectHash: completed ? _readRequestEffectHash(requestId) : bytes32(0)
        });
    }

    function _readRequestEffectHash(uint256 requestId) private view returns (bytes32 effectHash) {
        address allocation = REQUEST_ALLOCATION;
        bytes4 getReqSel = bytes4(keccak256("getRequest(uint256)"));
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, getReqSel)
            mstore(add(ptr, 0x04), requestId)
            let ok := staticcall(gas(), allocation, ptr, 0x24, 0, 0)
            let rsize := returndatasize()
            if iszero(ok) {
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if iszero(eq(rsize, 0x3a0)) { revert(0, 0) }
            returndatacopy(0x00, 0x300, 0x20)
            effectHash := mload(0x00)
        }
    }

    function getReport(uint256 id) external view returns (AttemptReport memory) {
        StoredAttemptReport storage stored = _report(id);
        uint256 requestId = stored.requestId;
        return AttemptReport({
            id: id,
            requestId: requestId,
            attemptId: stored.attemptId,
            previousReportId: stored.previousReportId,
            kind: stored.kind,
            receiptHash: stored.receiptHash,
            reporter: declarations[requestId].executor,
            reportedAt: stored.reportedAt
        });
    }

    function getRecovery(uint256 id) external view returns (Recovery memory) {
        StoredRecovery storage stored = _recovery(id);
        return Recovery({
            id: id,
            input: _recoveryInput(stored),
            attemptId: reports[stored.expectedReportId].attemptId,
            previousRecoveryId: stored.previousRecoveryId,
            actor: stored.actor,
            decisionHash: stored.decisionHash,
            authorisedAt: stored.authorisedAt,
            used: stored.used
        });
    }

    function _recoveryInput(StoredRecovery storage stored) private view returns (RecoveryInput memory) {
        return RecoveryInput({
            requestId: stored.requestId,
            expectedReportId: stored.expectedReportId,
            decisionEvidenceId: stored.decisionEvidenceId,
            roleKey: stored.roleKey,
            authorityId: stored.authorityId,
            reasonHash: stored.reasonHash
        });
    }

    function _validateRecovery(RecoveryInput memory input, address actor, bytes32 decisionHash) private view {
        AVARequestSupport(IAVAExecutionOwner(REQUEST_ALLOCATION).SUPPORT())
            .validateRecovery(
                input.requestId,
                AVARequestSupport.CorrectionInput({
                    actionKey: AVACoreTypes.ACTION_AUTHORISE_REQUEST_RECOVERY,
                    roleKey: input.roleKey,
                    authorityId: input.authorityId,
                    evidenceId: input.decisionEvidenceId,
                    decisionHash: decisionHash,
                    challengeId: input.expectedReportId,
                    outcomeKey: bytes32(0),
                    validateDisclosure: false,
                    actor: actor
                })
            );
    }

    function _start(uint256 requestId, StoredDeclaration storage declaration, uint256 recoveryId, address triggeredBy)
        private
        returns (uint256 id)
    {
        id = nextAttemptId++;
        uint256 prevAttemptId = declaration.latestAttemptId;
        if ((id | requestId | prevAttemptId | recoveryId) > type(uint64).max) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        StoredAttempt storage entry = attempts[id];
        uint256 attSlot0 = requestId | (prevAttemptId << 64) | (recoveryId << 128)
            | (uint256(uint64(block.timestamp)) << 192);
        uint256 attSlot1 = uint256(uint160(triggeredBy)) | (uint256(1) << 224);
        assembly ("memory-safe") {
            let s := entry.slot
            sstore(s, attSlot0)
            sstore(add(s, 1), attSlot1)
        }
        declaration.latestAttemptId = uint64(id);
        declaration.liveAttemptId = uint64(id);
        emit AttemptStarted(requestId, id, recoveryId);
    }

    function _requireIdentity(StoredDeclaration storage declaration, uint256 id) private view {
        address executor = declaration.executor;
        if (
            executor.codehash != declaration.codeHash
                || IAVAFencedSplitExecutor(executor).fencedSplitInterfaceVersion() != 1
                || IAVAFencedSplitExecutor(executor).fencedExecutionConfigurationHash() != declaration.configurationHash
        ) revert AVACoreTypes.InvalidState(id);
    }

    function _declaration(uint256 id) private view returns (StoredDeclaration storage value) {
        value = declarations[id];
        if (value.executor == address(0)) revert AVACoreTypes.UnknownReference(id);
    }

    function _attempt(uint256 id) private view returns (StoredAttempt storage value) {
        value = attempts[id];
        if (!value.exists) revert AVACoreTypes.UnknownReference(id);
    }

    function _report(uint256 id) private view returns (StoredAttemptReport storage value) {
        value = reports[id];
        if (value.kind == ReportKind.None) revert AVACoreTypes.UnknownReference(id);
    }

    function _recovery(uint256 id) private view returns (StoredRecovery storage value) {
        value = recoveries[id];
        if (value.actor == address(0)) revert AVACoreTypes.UnknownReference(id);
    }
}
