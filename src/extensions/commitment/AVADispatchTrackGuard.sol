// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVACommitmentRuleLib} from "./AVACommitmentRuleLib.sol";

/// @title AVADispatchTrackGuard
/// @notice On-chain single-dispatch mutual-exclusion guard across execution tracks
///         (direct Core dispatch, batch commitment settlement, and external proof settlement),
///         with append-only corrections that preserve original produced records.
/// @dev Enforces atomic track consumption bound to a monotonic `handoffEpoch`, preventing stale
///      pre-signed batches or cross-track races from double-dispatching an obligation.
contract AVADispatchTrackGuard {
    uint8 public constant TRACK_NONE = 0;
    /// @notice Direct Core dispatch track.
    uint8 public constant TRACK_DIRECT = 1;
    /// @notice Batch commitment settlement track (paired with `AVABatchCommitmentExtension`).
    uint8 public constant TRACK_BATCH_COMMITMENT = 2;
    /// @notice External proof-settlement track.
    uint8 public constant TRACK_PROOF_SETTLEMENT = 3;

    uint8 public constant STAGE_NONE = 0;
    uint8 public constant STAGE_CLAIMED = 1;
    uint8 public constant STAGE_DISPATCHED = 2;
    uint8 public constant STAGE_PRODUCED = 3;

    enum ProducedCorrectionKind {
        None,
        AmendEffect,
        DisputeProduced,
        VoidAndReopen
    }

    /// @notice Packed 1-slot dispatch ownership and handoff state (16 bytes).
    struct DispatchState {
        uint8 track;
        uint8 stage;
        uint48 updatedAt;
        uint64 handoffEpoch;
    }

    /// @notice Immutable append-only correction record for a produced obligation report.
    struct ProducedCorrectionRecord {
        uint64 correctionId;
        uint64 previousCorrectionId;
        uint64 handoffEpoch;
        uint48 recordedAt;
        ProducedCorrectionKind kind;
        bytes32 effectiveEffectHash;
        uint48 effectiveOccurredAt;
        bytes32 reasonHash;
        address recordedBy;
    }

    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    bytes32 public immutable APP_ID;
    bytes32 public immutable RESOLVER_ROLE_KEY;
    bytes32 public immutable STAY_ACTION_KEY;

    uint64 public nextProducedCorrectionId = 1;

    mapping(bytes32 => DispatchState) public dispatchStates;
    mapping(address => uint8) public authorizedTrackContract;
    mapping(address => bool) public producers;
    /// @notice Immutable first recorded effect hash for an obligation (never overwritten).
    mapping(bytes32 => bytes32) public obligationEffectHash;
    /// @notice Immutable first recorded occurrence timestamp for an obligation (never overwritten).
    mapping(bytes32 => uint48) public obligationProducedAt;
    /// @notice Per-epoch produced effect hashes recorded after a prior produced report was voided and reopened.
    mapping(bytes32 => mapping(uint64 => bytes32)) public producedEffectHashByEpoch;
    /// @notice Per-epoch produced occurrence timestamps recorded after a prior produced report was voided and reopened.
    mapping(bytes32 => mapping(uint64 => uint48)) public producedAtByEpoch;
    mapping(uint256 => ProducedCorrectionRecord) public producedCorrections;
    mapping(bytes32 => uint64) public latestProducedCorrectionId;

    error EmptyValue();
    error InvalidCoreBinding();
    error NotAuthorisedAdmin(address caller);
    error NotAuthorisedActor(address caller);
    error NotAuthorisedProducer(address caller);
    error NotAuthorisedTrackContract(address caller);
    error InvalidDispatchTrack(uint8 trackId);
    error AlreadyProduced(bytes32 obligationId);
    error NotProduced(bytes32 obligationId);
    error AlreadyDispatched(bytes32 obligationId, uint8 activeTrack);
    error DispatchTrackConflict(bytes32 obligationId, uint8 activeTrack, uint8 requestedTrack);
    error StaleHandoffEpoch(bytes32 obligationId, uint64 currentEpoch, uint64 expectedEpoch);
    error DispatchTrackNotClaimed(bytes32 obligationId);
    error NotDispatched(bytes32 obligationId);
    error InvalidCorrectionKind(uint8 kind);

    event TrackContractConfigured(address indexed trackContract, uint8 trackId);
    event ProducerConfigured(address indexed producer, bool allowed);
    event DispatchTrackClaimed(bytes32 indexed obligationId, uint8 trackId, uint64 handoffEpoch, address indexed actor);
    event ObligationDispatchedForTrack(
        bytes32 indexed obligationId, uint8 trackId, uint64 handoffEpoch, address indexed trackContract
    );
    event DispatchTrackReleased(
        bytes32 indexed obligationId, uint8 previousTrack, uint64 newHandoffEpoch, bytes32 reasonHash, address indexed actor
    );
    event DispatchedAttemptExcluded(
        bytes32 indexed obligationId, uint8 previousTrack, uint64 newHandoffEpoch, bytes32 reasonHash, address indexed actor
    );
    event ObligationProduced(
        bytes32 indexed obligationId, uint8 trackId, bytes32 effectHash, uint48 occurredAt, address indexed actor
    );
    event ProducedCorrectionRecorded(
        bytes32 indexed obligationId,
        uint64 indexed correctionId,
        uint64 previousCorrectionId,
        uint64 handoffEpoch,
        ProducedCorrectionKind kind,
        bytes32 effectiveEffectHash,
        uint48 effectiveOccurredAt,
        bytes32 reasonHash,
        address indexed actor
    );

    constructor(
        AVAAuthorityMatrix authorityMatrix_,
        bytes32 appId_,
        bytes32 resolverRoleKey_,
        bytes32 stayActionKey_
    ) {
        if (
            address(authorityMatrix_) == address(0) || appId_ == bytes32(0) || resolverRoleKey_ == bytes32(0)
                || stayActionKey_ == bytes32(0)
        ) {
            revert EmptyValue();
        }
        if (!AVACoreTypes.hasContractCode(address(authorityMatrix_))) {
            revert InvalidCoreBinding();
        }
        AUTHORITY_MATRIX = authorityMatrix_;
        APPLICATION_REGISTRY = authorityMatrix_.APPLICATION_REGISTRY();
        APP_ID = appId_;
        RESOLVER_ROLE_KEY = resolverRoleKey_;
        STAY_ACTION_KEY = stayActionKey_;
    }

    function setTrackContract(address trackContract, uint8 trackId) external {
        _requireAdmin();
        if (trackContract == address(0)) revert EmptyValue();
        if (trackId > TRACK_PROOF_SETTLEMENT) revert InvalidDispatchTrack(trackId);
        if (trackId != TRACK_NONE && !AVACoreTypes.hasContractCode(trackContract)) {
            revert InvalidCoreBinding();
        }
        authorizedTrackContract[trackContract] = trackId;
        emit TrackContractConfigured(trackContract, trackId);
    }

    function setProducer(address producer, bool allowed) external {
        _requireAdmin();
        if (producer == address(0)) revert EmptyValue();
        producers[producer] = allowed;
        emit ProducerConfigured(producer, allowed);
    }

    /// @notice Claims single-dispatch track ownership for `obligationId`. Idempotent on the same track.
    function claimDispatchTrack(bytes32 obligationId, uint8 trackId) external {
        _requireOperator();
        if (obligationId == bytes32(0)) revert EmptyValue();
        if (trackId < TRACK_DIRECT || trackId > TRACK_PROOF_SETTLEMENT) revert InvalidDispatchTrack(trackId);

        (uint8 curTrack, uint8 stage, uint64 epoch) = _loadState(obligationId);
        if (stage == STAGE_PRODUCED) revert AlreadyProduced(obligationId);
        if (stage == STAGE_DISPATCHED) revert AlreadyDispatched(obligationId, curTrack);
        if (stage == STAGE_CLAIMED) {
            if (curTrack == trackId) return;
            revert DispatchTrackConflict(obligationId, curTrack, trackId);
        }

        _storeState(obligationId, trackId, STAGE_CLAIMED, uint48(block.timestamp), epoch);
        emit DispatchTrackClaimed(obligationId, trackId, epoch, msg.sender);
    }

    /// @notice Atomically consumes `obligationId` for the caller's authorised track contract,
    ///         enforcing track ownership, non-replay, and exact `expectedHandoffEpoch`.
    function consumeForTrack(bytes32 obligationId, uint64 expectedHandoffEpoch) external {
        uint8 trackId = authorizedTrackContract[msg.sender];
        if (trackId == TRACK_NONE) revert NotAuthorisedTrackContract(msg.sender);
        if (obligationId == bytes32(0)) revert EmptyValue();

        (uint8 curTrack, uint8 stage, uint64 epoch) = _loadState(obligationId);
        if (stage == STAGE_PRODUCED) revert AlreadyProduced(obligationId);
        if (stage == STAGE_DISPATCHED) revert AlreadyDispatched(obligationId, curTrack);
        if (stage == STAGE_CLAIMED && curTrack != trackId) {
            revert DispatchTrackConflict(obligationId, curTrack, trackId);
        }
        if (epoch != expectedHandoffEpoch) {
            revert StaleHandoffEpoch(obligationId, epoch, expectedHandoffEpoch);
        }

        _storeState(obligationId, trackId, STAGE_DISPATCHED, uint48(block.timestamp), epoch);
        emit ObligationDispatchedForTrack(obligationId, trackId, epoch, msg.sender);
    }

    /// @notice Releases an un-dispatched track claim for cross-track handoff, incrementing `handoffEpoch`.
    function releaseDispatchTrackForHandoff(bytes32 obligationId, bytes32 reasonHash) external {
        _requireAdminOrResolver();
        if (obligationId == bytes32(0) || reasonHash == bytes32(0)) revert EmptyValue();

        (uint8 prevTrack, uint8 stage, uint64 epoch) = _loadState(obligationId);
        if (stage == STAGE_PRODUCED) revert AlreadyProduced(obligationId);
        if (stage == STAGE_DISPATCHED) revert AlreadyDispatched(obligationId, prevTrack);
        if (stage != STAGE_CLAIMED) revert DispatchTrackNotClaimed(obligationId);

        uint64 nextEpoch = epoch + 1;
        _storeState(obligationId, TRACK_NONE, STAGE_NONE, uint48(block.timestamp), nextEpoch);
        emit DispatchTrackReleased(obligationId, prevTrack, nextEpoch, reasonHash, msg.sender);
    }

    /// @notice Formally excludes a dispatched attempt proven not to have produced an effect,
    ///         releasing the obligation back to `STAGE_NONE` with an incremented `handoffEpoch`.
    function recordFormalExclusion(bytes32 obligationId, bytes32 reasonHash) external {
        _requireAdminOrResolver();
        if (obligationId == bytes32(0) || reasonHash == bytes32(0)) revert EmptyValue();

        (uint8 prevTrack, uint8 stage, uint64 epoch) = _loadState(obligationId);
        if (stage == STAGE_PRODUCED) revert AlreadyProduced(obligationId);
        if (stage != STAGE_DISPATCHED) revert NotDispatched(obligationId);

        uint64 nextEpoch = epoch + 1;
        _storeState(obligationId, TRACK_NONE, STAGE_NONE, uint48(block.timestamp), nextEpoch);
        emit DispatchedAttemptExcluded(obligationId, prevTrack, nextEpoch, reasonHash, msg.sender);
    }

    /// @notice Records `obligationId` as `STAGE_PRODUCED` across all tracks without overwriting
    ///         an earlier immutable produced report if this obligation was previously reopened.
    function markObligationProduced(bytes32 obligationId, bytes32 effectHash, uint48 occurredAt) external {
        _requireAdminOrProducer();
        uint48 nowTs = uint48(block.timestamp);
        if (obligationId == bytes32(0) || effectHash == bytes32(0) || occurredAt == 0 || occurredAt > nowTs) {
            revert EmptyValue();
        }

        (uint8 curTrack, uint8 stage, uint64 epoch) = _loadState(obligationId);
        if (stage == STAGE_PRODUCED) revert AlreadyProduced(obligationId);

        _storeState(obligationId, curTrack, STAGE_PRODUCED, nowTs, epoch);
        if (obligationProducedAt[obligationId] == 0) {
            obligationEffectHash[obligationId] = effectHash;
            obligationProducedAt[obligationId] = occurredAt;
        } else {
            producedEffectHashByEpoch[obligationId][epoch] = effectHash;
            producedAtByEpoch[obligationId][epoch] = occurredAt;
        }
        emit ObligationProduced(obligationId, curTrack, effectHash, occurredAt, msg.sender);
    }

    /// @notice Appends an independent correction record for a produced obligation without overwriting
    ///         the original `obligationEffectHash` or `obligationProducedAt` history.
    function recordProducedCorrection(
        bytes32 obligationId,
        ProducedCorrectionKind kind,
        bytes32 correctedEffectHash,
        uint48 correctedOccurredAt,
        bytes32 reasonHash
    ) external returns (uint64 correctionId) {
        _requireAdminOrResolver();
        if (obligationId == bytes32(0) || reasonHash == bytes32(0)) revert EmptyValue();
        if (kind == ProducedCorrectionKind.None) revert InvalidCorrectionKind(uint8(kind));

        (uint8 curTrack, uint8 stage, uint64 epoch) = _loadState(obligationId);
        if (stage != STAGE_PRODUCED) revert NotProduced(obligationId);

        uint48 nowTs = uint48(block.timestamp);
        uint64 prevCorrId = latestProducedCorrectionId[obligationId];

        bytes32 effHash;
        uint48 effAt;
        uint64 recordedEpoch = epoch;
        if (kind == ProducedCorrectionKind.AmendEffect) {
            if (correctedEffectHash == bytes32(0) || correctedOccurredAt == 0 || correctedOccurredAt > nowTs) {
                revert EmptyValue();
            }
            effHash = correctedEffectHash;
            effAt = correctedOccurredAt;
            _storeState(obligationId, curTrack, STAGE_PRODUCED, nowTs, epoch);
        } else if (kind == ProducedCorrectionKind.DisputeProduced) {
            (,, effHash, effAt,) = _effectiveProduced(obligationId, stage, epoch, prevCorrId);
            _storeState(obligationId, curTrack, STAGE_PRODUCED, nowTs, epoch);
        } else {
            // VoidAndReopen: preserve original report & correction chain, advance handoffEpoch, and reopen dispatch.
            effHash = bytes32(0);
            effAt = 0;
            _storeState(obligationId, TRACK_NONE, STAGE_NONE, nowTs, epoch + 1);
        }

        correctionId = nextProducedCorrectionId++;
        producedCorrections[correctionId] = ProducedCorrectionRecord({
            correctionId: correctionId,
            previousCorrectionId: prevCorrId,
            handoffEpoch: recordedEpoch,
            recordedAt: nowTs,
            kind: kind,
            effectiveEffectHash: effHash,
            effectiveOccurredAt: effAt,
            reasonHash: reasonHash,
            recordedBy: msg.sender
        });
        latestProducedCorrectionId[obligationId] = correctionId;

        emit ProducedCorrectionRecorded(
            obligationId, correctionId, prevCorrId, recordedEpoch, kind, effHash, effAt, reasonHash, msg.sender
        );
    }

    /// @notice Returns the effective produced state for `obligationId`, incorporating any append-only corrections.
    function effectiveProducedRecord(bytes32 obligationId)
        external
        view
        returns (bool produced, bool disputed, bytes32 effectHash, uint48 occurredAt, uint64 latestCorrectionId)
    {
        if (obligationId == bytes32(0)) return (false, false, bytes32(0), 0, 0);
        (, uint8 stage, uint64 epoch) = _loadState(obligationId);
        uint64 corrId = latestProducedCorrectionId[obligationId];
        return _effectiveProduced(obligationId, stage, epoch, corrId);
    }

    function _effectiveProduced(bytes32 obligationId, uint8 stage, uint64 epoch, uint64 corrId)
        private
        view
        returns (bool produced, bool disputed, bytes32 effectHash, uint48 occurredAt, uint64 latestCorrectionId)
    {
        latestCorrectionId = corrId;
        if (stage != STAGE_PRODUCED) {
            return (false, false, bytes32(0), 0, corrId);
        }
        if (corrId != 0) {
            ProducedCorrectionRecord storage corr = producedCorrections[corrId];
            if (corr.handoffEpoch == epoch && corr.kind != ProducedCorrectionKind.VoidAndReopen) {
                return (
                    true,
                    corr.kind == ProducedCorrectionKind.DisputeProduced,
                    corr.effectiveEffectHash,
                    corr.effectiveOccurredAt,
                    corrId
                );
            }
        }
        bytes32 epochHash = producedEffectHashByEpoch[obligationId][epoch];
        if (epochHash != bytes32(0)) {
            return (true, false, epochHash, producedAtByEpoch[obligationId][epoch], corrId);
        }
        return (true, false, obligationEffectHash[obligationId], obligationProducedAt[obligationId], corrId);
    }

    function _loadState(bytes32 obligationId) private view returns (uint8 track, uint8 stage, uint64 handoffEpoch) {
        DispatchState storage st = dispatchStates[obligationId];
        return (st.track, st.stage, st.handoffEpoch);
    }

    function _storeState(bytes32 obligationId, uint8 track, uint8 stage, uint48 updatedAt, uint64 handoffEpoch) private {
        DispatchState storage st = dispatchStates[obligationId];
        st.track = track;
        st.stage = stage;
        st.updatedAt = updatedAt;
        st.handoffEpoch = handoffEpoch;
    }

    function canDispatchOnTrack(bytes32 obligationId, uint8 trackId, uint64 expectedHandoffEpoch)
        external
        view
        returns (bool allowed, uint8 activeTrack, uint8 stage, uint64 currentHandoffEpoch)
    {
        DispatchState storage st = dispatchStates[obligationId];
        activeTrack = st.track;
        stage = st.stage;
        currentHandoffEpoch = st.handoffEpoch;
        allowed = obligationId != bytes32(0) && trackId >= TRACK_DIRECT && trackId <= TRACK_PROOF_SETTLEMENT
            && currentHandoffEpoch == expectedHandoffEpoch
            && (stage == STAGE_NONE || (stage == STAGE_CLAIMED && activeTrack == trackId));
    }

    function isObligationProduced(bytes32 obligationId) external view returns (bool) {
        return obligationId != bytes32(0) && dispatchStates[obligationId].stage == STAGE_PRODUCED;
    }

    function _isAdmin() private view returns (bool) {
        return AVACommitmentRuleLib.isAppAdmin(APPLICATION_REGISTRY, APP_ID, msg.sender);
    }

    function _isResolver() private view returns (bool) {
        return AVACommitmentRuleLib.isResolver(AUTHORITY_MATRIX, APP_ID, RESOLVER_ROLE_KEY, STAY_ACTION_KEY, msg.sender);
    }

    function _requireAdmin() private view {
        if (!_isAdmin()) revert NotAuthorisedAdmin(msg.sender);
    }

    function _requireAdminOrResolver() private view {
        if (!_isAdmin() && !_isResolver()) revert NotAuthorisedActor(msg.sender);
    }

    function _requireAdminOrProducer() private view {
        if (!producers[msg.sender] && !_isAdmin()) revert NotAuthorisedProducer(msg.sender);
    }

    function _requireOperator() private view {
        if (!producers[msg.sender] && !_isAdmin() && !_isResolver()) revert NotAuthorisedActor(msg.sender);
    }
}
