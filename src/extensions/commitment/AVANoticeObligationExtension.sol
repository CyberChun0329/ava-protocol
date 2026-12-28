// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVARecognitionDependencies} from "../../core/AVARecognitionDependencies.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";
import {AVACommitmentRuleLib} from "./AVACommitmentRuleLib.sol";

/// @title AVANoticeObligationExtension
/// @notice Optional extension tracking durable notice obligations with separated
///         `actualDeliveredAt` and `closedAt` timestamps, per-state Core Kernel transition
///         chain derivation (three-state: NOT_TRIGGERED / TRIGGERED / UNKNOWN), and
///         append-only corrections that never overwrite the original notice record.
contract AVANoticeObligationExtension {
    uint8 public constant FLAG_EXISTS = 0x01;
    uint8 public constant FLAG_CLOSED = 0x02;

    uint8 public constant DERIVATION_NOT_TRIGGERED = 0;
    uint8 public constant DERIVATION_TRIGGERED = 1;
    uint8 public constant DERIVATION_UNKNOWN = 2;

    uint8 private constant READ_OK = 0;
    uint8 private constant READ_FAILED = 2;

    uint256 public constant MAX_STATE_TRANSITION_HOPS = 64;

    enum NoticeCorrectionKind {
        None,
        AmendDetails,
        AmendDelivery,
        VoidNotice
    }

    /// @notice Packed 1-slot immutable initial notice record (25 bytes).
    /// @dev Packed writes in `_writePackedNotice` depend on this slot/bit layout.
    struct NoticeRecord {
        uint48 triggeredAt;
        uint48 dueAt;
        uint48 actualDeliveredAt;
        uint48 closedAt;
        uint8 flags; // bit0 = EXISTS, bit1 = CLOSED
    }

    /// @notice Provenance metadata separated from the 1-slot notice record (2 storage slots).
    /// @dev Packed writes in `_writePackedNotice` depend on this slot/bit layout.
    struct NoticeProvenance {
        uint64 originStateId;
        uint64 originTransitionId;
        uint64 triggerTransitionId;
        bytes32 recipientHash;
    }

    /// @notice Immutable append-only correction record preserving the complete effective state at that revision.
    struct NoticeCorrectionRecord {
        uint64 correctionId;
        uint64 previousCorrectionId;
        uint48 recordedAt;
        NoticeCorrectionKind kind;
        uint48 triggeredAt;
        uint48 dueAt;
        uint48 actualDeliveredAt;
        uint48 closedAt;
        bool closed;
        bool voided;
        bytes32 recipientHash;
        bytes32 deliveryRef;
        bytes32 reasonHash;
        address recordedBy;
    }

    /// @notice 1-slot (20-byte) policy revision entry recording the notice window causally effective
    ///         from Kernel transition id `effectiveFromTransitionId` (even within the same timestamp);
    ///         unused revisions updated at the same `effectiveFromTransitionId` coalesce in-place.
    struct NoticeWindowRevision {
        uint64 effectiveFromTransitionId;
        uint48 effectiveAt;
        uint48 window;
    }

    struct EffectiveNotice {
        bool exists;
        bool closed;
        bool voided;
        uint48 triggeredAt;
        uint48 dueAt;
        uint48 actualDeliveredAt;
        uint48 closedAt;
        bytes32 recipientHash;
        bytes32 deliveryRef;
        uint64 latestCorrectionId;
    }

    AVAGovernanceKernel public immutable KERNEL;
    AVAEvidenceRegistry private immutable EVIDENCE;
    AVARecognitionDependencies private immutable DEPENDENCIES;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    bytes32 public immutable APP_ID;
    bytes32 public immutable RESOLVER_ROLE_KEY;
    bytes32 public immutable STAY_ACTION_KEY;

    uint48 public activeNoticeWindow;
    uint64 public nextNoticeCorrectionId = 1;

    /// @notice Immutable initial notice record (never overwritten once closed or corrected).
    mapping(bytes32 => NoticeRecord) public notices;
    mapping(bytes32 => NoticeProvenance) public noticeProvenance;
    mapping(bytes32 => bytes32) public noticeDeliveryRef;
    mapping(uint256 => NoticeCorrectionRecord) public noticeCorrections;
    mapping(bytes32 => uint64) public latestNoticeCorrectionId;
    mapping(address => bool) public producers;
    NoticeWindowRevision[] public noticeWindowRevisions;

    error EmptyValue();
    error InvalidCoreBinding();
    error NotAuthorisedAdmin(address caller);
    error NotAuthorisedActor(address caller);
    error NoticeAlreadyRecorded(bytes32 obligationId);
    error NoticeNotFound(bytes32 obligationId);
    error NoticeAlreadyClosed(bytes32 obligationId);
    error NoticeVoided(bytes32 obligationId);
    error NoticeNotTriggered(bytes32 obligationId);
    error NoticeDerivationUnknown(bytes32 obligationId);
    error NoticeWindowNotConfigured();
    error InvalidNoticeBounds(uint48 lowerBound, uint48 upperBound);
    error InvalidCorrectionKind(uint8 kind);
    error ArrayLengthMismatch(uint256 obligationCount, uint256 recipientCount);

    event NoticeWindowConfigured(uint48 noticeWindow);
    event ProducerConfigured(address indexed producer, bool allowed);
    event NoticeObligationRecorded(
        bytes32 indexed obligationId,
        uint48 triggeredAt,
        uint48 dueAt,
        bytes32 recipientHash,
        address indexed actor
    );
    event NoticeDelivered(
        bytes32 indexed obligationId,
        uint48 actualDeliveredAt,
        uint48 closedAt,
        uint48 dueAt,
        bool onTime,
        bytes32 deliveryRef,
        address indexed actor
    );
    event NoticeCorrectionRecorded(
        bytes32 indexed obligationId,
        uint64 indexed correctionId,
        uint64 previousCorrectionId,
        NoticeCorrectionKind kind,
        uint48 triggeredAt,
        uint48 dueAt,
        bool closed,
        bool voided,
        bytes32 reasonHash,
        address indexed actor
    );

    constructor(
        AVAGovernanceKernel kernel_,
        AVAAuthorityMatrix authorityMatrix_,
        bytes32 appId_,
        bytes32 resolverRoleKey_,
        bytes32 stayActionKey_
    ) {
        if (
            address(kernel_) == address(0) || address(authorityMatrix_) == address(0) || appId_ == bytes32(0)
                || resolverRoleKey_ == bytes32(0) || stayActionKey_ == bytes32(0)
        ) {
            revert EmptyValue();
        }
        if (
            !AVACoreTypes.hasContractCode(address(kernel_))
                || !AVACoreTypes.hasContractCode(address(authorityMatrix_))
        ) {
            revert InvalidCoreBinding();
        }
        if (address(kernel_.AUTHORITY_MATRIX()) != address(authorityMatrix_)) {
            revert InvalidCoreBinding();
        }
        if (
            !AVAExtensionHelpers.supportsZeroUnknownRefProbe(
                address(kernel_), AVAGovernanceKernel.getRecognisedStateReference.selector
            )
                || !AVAExtensionHelpers.supportsZeroUnknownRefProbe(
                    address(kernel_), AVAGovernanceKernel.getRecognisedStateTransitionLink.selector
                )
        ) {
            revert InvalidCoreBinding();
        }
        AVAEvidenceRegistry evidence_ = AVAEvidenceRegistry(address(0));
        AVARecognitionDependencies dependencies_ = AVARecognitionDependencies(address(0));
        if (
            AVAExtensionHelpers.supportsZeroUnknownRefProbe(
                address(kernel_), AVAGovernanceKernel.fetchSourceStateTuple.selector
            )
        ) {
            try kernel_.EVIDENCE_REGISTRY() returns (AVAEvidenceRegistry e) {
                if (AVACoreTypes.hasContractCode(address(e))) evidence_ = e;
            } catch {}
            try kernel_.DEPENDENCIES() returns (AVARecognitionDependencies d) {
                if (AVACoreTypes.hasContractCode(address(d))) dependencies_ = d;
            } catch {}
            if (address(evidence_) == address(0) || address(dependencies_) == address(0)) {
                revert InvalidCoreBinding();
            }
        }
        KERNEL = kernel_;
        EVIDENCE = evidence_;
        DEPENDENCIES = dependencies_;
        AUTHORITY_MATRIX = authorityMatrix_;
        APPLICATION_REGISTRY = authorityMatrix_.APPLICATION_REGISTRY();
        APP_ID = appId_;
        RESOLVER_ROLE_KEY = resolverRoleKey_;
        STAY_ACTION_KEY = stayActionKey_;
    }

    function setNoticeWindow(uint48 noticeWindow) external {
        _requireAdmin();
        uint256 len = noticeWindowRevisions.length;
        if (len == 0 && noticeWindow == 0) {
            emit NoticeWindowConfigured(0);
            return;
        }
        uint256 nextTx = KERNEL.nextTransitionId();
        if (nextTx > type(uint64).max) revert InvalidNoticeBounds(0, 0);
        uint64 fromTx = uint64(nextTx);
        uint48 nowTs = uint48(block.timestamp);
        if (len > 0) {
            NoticeWindowRevision storage tail = noticeWindowRevisions[len - 1];
            if (tail.window == noticeWindow) {
                emit NoticeWindowConfigured(noticeWindow);
                return;
            }
            activeNoticeWindow = noticeWindow;
            if (tail.effectiveFromTransitionId == fromTx) {
                tail.window = noticeWindow;
                tail.effectiveAt = nowTs;
                emit NoticeWindowConfigured(noticeWindow);
                return;
            }
        } else {
            activeNoticeWindow = noticeWindow;
        }
        noticeWindowRevisions.push(
            NoticeWindowRevision({effectiveFromTransitionId: fromTx, effectiveAt: nowTs, window: noticeWindow})
        );
        emit NoticeWindowConfigured(noticeWindow);
    }

    function noticeWindowRevisionCount() external view returns (uint256) {
        return noticeWindowRevisions.length;
    }

    /// @notice Returns the notice window policy revision causally effective at Kernel `transitionId`
    ///         in O(1) tail / O(log N) binary search over strictly-increasing `effectiveFromTransitionId`.
    function noticeWindowForTransition(uint64 transitionId) public view returns (uint48 window, bool configured) {
        return _lookupNoticeWindow(transitionId, true);
    }

    /// @notice Informational timestamp view returning the latest retained notice window policy revision
    ///         with `effectiveAt <= timestamp`.
    function noticeWindowAt(uint48 timestamp) public view returns (uint48 window, bool configured) {
        return _lookupNoticeWindow(timestamp, false);
    }

    function setProducer(address producer, bool allowed) external {
        _requireAdmin();
        if (producer == address(0)) revert EmptyValue();
        producers[producer] = allowed;
        emit ProducerConfigured(producer, allowed);
    }

    /// @notice Records a durable initial notice obligation in 1 storage slot.
    function recordNoticeObligation(bytes32 obligationId, uint48 triggeredAt, uint48 dueAt, bytes32 recipientHash)
        external
    {
        _requireAdminOrResolver();
        if (obligationId == bytes32(0)) revert EmptyValue();
        if (triggeredAt == 0 || dueAt < triggeredAt) revert InvalidNoticeBounds(triggeredAt, dueAt);
        if ((notices[obligationId].flags & FLAG_EXISTS) != 0) revert NoticeAlreadyRecorded(obligationId);

        notices[obligationId] = NoticeRecord({
            triggeredAt: triggeredAt,
            dueAt: dueAt,
            actualDeliveredAt: 0,
            closedAt: 0,
            flags: FLAG_EXISTS
        });
        if (recipientHash != bytes32(0)) {
            noticeProvenance[obligationId].recipientHash = recipientHash;
        }
        emit NoticeObligationRecorded(obligationId, triggeredAt, dueAt, recipientHash, msg.sender);
    }

    /// @notice Appends an independent correction record for an existing notice without overwriting
    ///         the initial `notices[obligationId]` record.
    function recordNoticeCorrection(
        bytes32 obligationId,
        NoticeCorrectionKind kind,
        uint48 correctedTriggeredAt,
        uint48 correctedDueAt,
        bytes32 correctedRecipientHash,
        uint48 correctedActualDeliveredAt,
        bool correctedClosed,
        bytes32 correctedDeliveryRef,
        bytes32 reasonHash
    ) external returns (uint64 correctionId) {
        _requireAdminOrResolver();
        if (obligationId == bytes32(0) || reasonHash == bytes32(0)) revert EmptyValue();
        if (kind == NoticeCorrectionKind.None) revert InvalidCorrectionKind(uint8(kind));

        EffectiveNotice memory cur = _effectiveNotice(obligationId);
        if (!cur.exists) revert NoticeNotFound(obligationId);
        if (cur.voided) revert NoticeVoided(obligationId);

        uint48 nowTs = uint48(block.timestamp);
        EffectiveNotice memory next = cur;

        if (kind == NoticeCorrectionKind.AmendDetails) {
            if (correctedTriggeredAt == 0 || correctedDueAt < correctedTriggeredAt) {
                revert InvalidNoticeBounds(correctedTriggeredAt, correctedDueAt);
            }
            if (cur.closed && cur.actualDeliveredAt < correctedTriggeredAt) {
                revert InvalidNoticeBounds(cur.actualDeliveredAt, correctedTriggeredAt);
            }
            next.triggeredAt = correctedTriggeredAt;
            next.dueAt = correctedDueAt;
            next.recipientHash = correctedRecipientHash;
        } else if (kind == NoticeCorrectionKind.AmendDelivery) {
            if (correctedClosed) {
                if (correctedActualDeliveredAt < cur.triggeredAt || correctedActualDeliveredAt > nowTs) {
                    revert InvalidNoticeBounds(correctedActualDeliveredAt, nowTs);
                }
                next.closed = true;
                next.actualDeliveredAt = correctedActualDeliveredAt;
                next.closedAt = (cur.closed && cur.closedAt >= correctedActualDeliveredAt) ? cur.closedAt : nowTs;
                next.deliveryRef = correctedDeliveryRef;
            } else {
                if (correctedActualDeliveredAt != 0 || correctedDeliveryRef != bytes32(0)) {
                    revert InvalidNoticeBounds(correctedActualDeliveredAt, 0);
                }
                next.closed = false;
                next.actualDeliveredAt = 0;
                next.closedAt = 0;
                next.deliveryRef = bytes32(0);
            }
        } else {
            // VoidNotice: formally void an erroneously recorded notice obligation while preserving history.
            next.voided = true;
            next.closed = false;
            next.actualDeliveredAt = 0;
            next.closedAt = 0;
            next.deliveryRef = bytes32(0);
        }

        correctionId = _appendNoticeCorrection(obligationId, cur.latestCorrectionId, kind, next, reasonHash, nowTs);
    }

    /// @notice Derives notice state from stored/corrected record or trustlessly along the single-state
    ///         Core Kernel transition chain (`getRecognisedStateTransitionLink`).
    /// @dev Completely immune to transitions on unrelated states/applications. Distinguishes:
    ///      - `DERIVATION_NOT_TRIGGERED` (0): origin state remains at `originTransitionId` (`Vested`)
    ///      - `DERIVATION_TRIGGERED` (1): earliest post-origin `Downgraded` or `Voided` transition found
    ///        (including multi-hop chains through `Frozen` or `Restored`)
    ///      - `DERIVATION_UNKNOWN` (2): origin state transitioned into a non-narrowing state (e.g. `Frozen`,
    ///        `Challengeable`, `Restored`) without narrowing, or exceeded `MAX_STATE_TRANSITION_HOPS`
    function deriveNoticeFromKernel(
        bytes32 obligationId,
        uint256 originStateId,
        uint256 originTransitionId,
        uint48 atTimestamp
    )
        external
        view
        returns (
            uint8 derivationStatus,
            bool triggered,
            bool recorded,
            bool windowConfigured,
            bool owed,
            bool closed,
            bool canDefer,
            bool onTime,
            uint48 triggeredAt,
            uint48 dueAt,
            uint48 actualDeliveredAt,
            uint48 closedAt
        )
    {
        if ((notices[obligationId].flags & FLAG_EXISTS) != 0) {
            return _storedNotice(obligationId, atTimestamp);
        }
        (uint8 status, uint256 triggerTxId, uint48 triggerCreatedAt) =
            _discoverFirstTrigger(originStateId, originTransitionId);
        if (status != DERIVATION_TRIGGERED) {
            return (status, false, false, false, false, false, false, false, 0, 0, 0, 0);
        }
        return _deriveFromVerifiedTrigger(triggerTxId, triggerCreatedAt, atTimestamp);
    }

    /// @notice Derives notice state for an explicit verified Core Kernel narrowing `triggerTransitionId`.
    function deriveNoticeForTransition(
        bytes32 obligationId,
        uint256 originStateId,
        uint256 originTransitionId,
        uint256 triggerTransitionId,
        uint48 atTimestamp
    )
        public
        view
        returns (
            uint8 derivationStatus,
            bool triggered,
            bool recorded,
            bool windowConfigured,
            bool owed,
            bool closed,
            bool canDefer,
            bool onTime,
            uint48 triggeredAt,
            uint48 dueAt,
            uint48 actualDeliveredAt,
            uint48 closedAt
        )
    {
        if ((notices[obligationId].flags & FLAG_EXISTS) != 0) {
            return _storedNotice(obligationId, atTimestamp);
        }
        (uint8 status, uint48 triggerCreatedAt) =
            _verifyFirstNarrowingTrigger(originStateId, originTransitionId, triggerTransitionId);
        if (status != DERIVATION_TRIGGERED) {
            return (status, false, false, false, false, false, false, false, 0, 0, 0, 0);
        }
        return _deriveFromVerifiedTrigger(triggerTransitionId, triggerCreatedAt, atTimestamp);
    }

    /// @notice Materializes a notice obligation directly from verified Core Kernel per-state transition history.
    function materializeNoticeFromKernel(
        bytes32 obligationId,
        uint256 originStateId,
        uint256 originTransitionId,
        bytes32 recipientHash
    ) external {
        _requireOperator();
        if (obligationId == bytes32(0)) revert EmptyValue();
        if ((notices[obligationId].flags & FLAG_EXISTS) != 0) revert NoticeAlreadyRecorded(obligationId);
        (uint8 status, uint256 triggerTxId, uint48 triggerCreatedAt) =
            _discoverFirstTrigger(originStateId, originTransitionId);
        if (status == DERIVATION_UNKNOWN) revert NoticeDerivationUnknown(obligationId);
        if (status != DERIVATION_TRIGGERED) revert NoticeNotTriggered(obligationId);
        _materializeVerifiedTrigger(
            obligationId, originStateId, originTransitionId, triggerTxId, triggerCreatedAt, recipientHash
        );
    }

    /// @notice Materializes a notice obligation for an explicit verified narrowing `triggerTransitionId`.
    function materializeNoticeForTransition(
        bytes32 obligationId,
        uint256 originStateId,
        uint256 originTransitionId,
        uint256 triggerTransitionId,
        bytes32 recipientHash
    ) external {
        _requireOperator();
        if (obligationId == bytes32(0)) revert EmptyValue();
        if ((notices[obligationId].flags & FLAG_EXISTS) != 0) revert NoticeAlreadyRecorded(obligationId);
        (uint8 status, uint48 triggerCreatedAt) =
            _verifyFirstNarrowingTrigger(originStateId, originTransitionId, triggerTransitionId);
        if (status == DERIVATION_UNKNOWN) revert NoticeDerivationUnknown(obligationId);
        if (status != DERIVATION_TRIGGERED) revert NoticeNotTriggered(obligationId);
        _materializeVerifiedTrigger(
            obligationId, originStateId, originTransitionId, triggerTransitionId, triggerCreatedAt, recipientHash
        );
    }

    /// @notice Single-pass discovery and initial materialization for producer hot paths.
    function tryMaterializeNoticeFromKernel(
        bytes32 obligationId,
        uint256 originStateId,
        uint256 originTransitionId,
        bytes32 recipientHash
    ) external returns (bool materialized) {
        _requireOperator();
        if (
            obligationId == bytes32(0) || !_hasPotentialNoticeWindow(originTransitionId)
                || (notices[obligationId].flags & FLAG_EXISTS) != 0
        ) {
            return false;
        }
        (bool ok, uint256 triggerTxId, uint48 triggeredAt, uint48 dueAt) =
            _resolveMaterializableTrigger(originStateId, originTransitionId);
        if (!ok) return false;
        _writeMaterializedNotice(
            obligationId, originStateId, originTransitionId, triggerTxId, triggeredAt, dueAt, recipientHash
        );
        return true;
    }

    /// @notice Batch single-discovery initial materialization for obligations sharing one origin.
    function tryMaterializeNoticesForOrigin(
        uint256 originStateId,
        uint256 originTransitionId,
        bytes32[] calldata obligationIds,
        bytes32[] calldata recipientHashes
    ) external returns (uint256 materializedCount) {
        _requireOperator();
        uint256 count = obligationIds.length;
        if (count == 0) revert EmptyValue();
        if (count != recipientHashes.length) revert ArrayLengthMismatch(count, recipientHashes.length);
        if (!_hasPotentialNoticeWindow(originTransitionId)) return 0;

        (bool ok, uint256 triggerTxId, uint48 triggeredAt, uint48 dueAt) =
            _resolveMaterializableTrigger(originStateId, originTransitionId);
        if (!ok) return 0;

        (uint256 noticeWord, uint256 provWord0) =
            _packNoticeWords(originStateId, originTransitionId, triggerTxId, triggeredAt, dueAt);

        for (uint256 i = 0; i < count;) {
            bytes32 obligationId = obligationIds[i];
            if (obligationId != bytes32(0) && (notices[obligationId].flags & FLAG_EXISTS) == 0) {
                _writePackedNotice(obligationId, triggeredAt, dueAt, noticeWord, provWord0, recipientHashes[i]);
                unchecked {
                    ++materializedCount;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Closes an open notice obligation with `actualDeliveredAt == closedAt == block.timestamp`.
    function deliverNotice(bytes32 obligationId) external {
        _deliverNotice(obligationId, uint48(block.timestamp), bytes32(0));
    }

    /// @notice Closes an open notice obligation with verified off-chain `actualDeliveredAt` and proof digest.
    function deliverNoticeWithProof(bytes32 obligationId, uint48 actualDeliveredAt, bytes32 deliveryRef) external {
        if (deliveryRef == bytes32(0)) revert EmptyValue();
        _deliverNotice(obligationId, actualDeliveredAt, deliveryRef);
    }

    /// @notice Returns the effective notice lifecycle state evaluated at `atTimestamp`, incorporating corrections.
    function getNoticeState(bytes32 obligationId, uint48 atTimestamp)
        external
        view
        returns (
            bool exists,
            bool owed,
            bool closed,
            bool voided,
            bool canDefer,
            bool onTime,
            uint48 triggeredAt,
            uint48 dueAt,
            uint48 actualDeliveredAt,
            uint48 closedAt,
            uint64 latestCorrectionId
        )
    {
        (
            exists,
            closed,
            voided,
            triggeredAt,
            dueAt,
            actualDeliveredAt,
            closedAt,
            latestCorrectionId
        ) = _effectiveNoticeCore(obligationId);
        owed = exists && !closed && !voided;
        canDefer = owed && atTimestamp < dueAt;
        onTime = exists && closed && !voided && actualDeliveredAt <= dueAt;
    }

    /// @notice Returns the complete effective notice record for `obligationId`, incorporating any append-only corrections.
    function effectiveNotice(bytes32 obligationId) external view returns (EffectiveNotice memory) {
        return _effectiveNotice(obligationId);
    }

    function _effectiveNoticeCore(bytes32 obligationId)
        private
        view
        returns (
            bool exists,
            bool closed,
            bool voided,
            uint48 triggeredAt,
            uint48 dueAt,
            uint48 actualDeliveredAt,
            uint48 closedAt,
            uint64 latestCorrectionId
        )
    {
        NoticeRecord memory rec = notices[obligationId];
        if ((rec.flags & FLAG_EXISTS) == 0) return (false, false, false, 0, 0, 0, 0, 0);

        uint64 corrId = latestNoticeCorrectionId[obligationId];
        if (corrId != 0) {
            NoticeCorrectionRecord storage corr = noticeCorrections[corrId];
            return (
                true,
                corr.closed,
                corr.voided,
                corr.triggeredAt,
                corr.dueAt,
                corr.actualDeliveredAt,
                corr.closedAt,
                corrId
            );
        }

        return (
            true,
            (rec.flags & FLAG_CLOSED) != 0,
            false,
            rec.triggeredAt,
            rec.dueAt,
            rec.actualDeliveredAt,
            rec.closedAt,
            0
        );
    }

    function _effectiveNotice(bytes32 obligationId) private view returns (EffectiveNotice memory eff) {
        (
            eff.exists,
            eff.closed,
            eff.voided,
            eff.triggeredAt,
            eff.dueAt,
            eff.actualDeliveredAt,
            eff.closedAt,
            eff.latestCorrectionId
        ) = _effectiveNoticeCore(obligationId);
        if (!eff.exists) return eff;

        if (eff.latestCorrectionId != 0) {
            NoticeCorrectionRecord storage corr = noticeCorrections[eff.latestCorrectionId];
            eff.recipientHash = corr.recipientHash;
            eff.deliveryRef = corr.deliveryRef;
        } else {
            eff.recipientHash = noticeProvenance[obligationId].recipientHash;
            eff.deliveryRef = noticeDeliveryRef[obligationId];
        }
    }

    function _appendNoticeCorrection(
        bytes32 obligationId,
        uint64 prevCorrId,
        NoticeCorrectionKind kind,
        EffectiveNotice memory next,
        bytes32 reasonHash,
        uint48 nowTs
    ) private returns (uint64 correctionId) {
        correctionId = nextNoticeCorrectionId++;
        noticeCorrections[correctionId] = NoticeCorrectionRecord({
            correctionId: correctionId,
            previousCorrectionId: prevCorrId,
            recordedAt: nowTs,
            kind: kind,
            triggeredAt: next.triggeredAt,
            dueAt: next.dueAt,
            actualDeliveredAt: next.actualDeliveredAt,
            closedAt: next.closedAt,
            closed: next.closed,
            voided: next.voided,
            recipientHash: next.recipientHash,
            deliveryRef: next.deliveryRef,
            reasonHash: reasonHash,
            recordedBy: msg.sender
        });
        latestNoticeCorrectionId[obligationId] = correctionId;

        emit NoticeCorrectionRecorded(
            obligationId,
            correctionId,
            prevCorrId,
            kind,
            next.triggeredAt,
            next.dueAt,
            next.closed,
            next.voided,
            reasonHash,
            msg.sender
        );
    }

    function _lookupNoticeWindow(uint64 key, bool byTransitionId)
        private
        view
        returns (uint48 window, bool configured)
    {
        uint256 len = noticeWindowRevisions.length;
        if (len == 0) return (0, false);

        NoticeWindowRevision storage tail = noticeWindowRevisions[len - 1];
        uint64 tailKey = byTransitionId ? tail.effectiveFromTransitionId : tail.effectiveAt;
        if (key >= tailKey) {
            uint48 w = tail.window;
            return (w, w > 0);
        }

        NoticeWindowRevision storage head = noticeWindowRevisions[0];
        uint64 headKey = byTransitionId ? head.effectiveFromTransitionId : head.effectiveAt;
        if (key < headKey) {
            return (0, false);
        }

        uint256 lo = 0;
        uint256 hi;
        unchecked {
            hi = len - 1;
            while (lo + 1 < hi) {
                uint256 mid = (lo + hi) >> 1;
                NoticeWindowRevision storage rev = noticeWindowRevisions[mid];
                uint64 midKey = byTransitionId ? rev.effectiveFromTransitionId : rev.effectiveAt;
                if (midKey <= key) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
        }
        uint48 resolved = noticeWindowRevisions[lo].window;
        return (resolved, resolved > 0);
    }

    function _hasPotentialNoticeWindow(uint256 originTransitionId) private view returns (bool) {
        uint256 len = noticeWindowRevisions.length;
        if (len == 0) return false;
        NoticeWindowRevision storage tail = noticeWindowRevisions[len - 1];
        if (tail.window == 0 && originTransitionId >= tail.effectiveFromTransitionId) {
            return false;
        }
        return true;
    }

    function _resolveMaterializableTrigger(uint256 originStateId, uint256 originTransitionId)
        private
        view
        returns (bool ok, uint256 triggerTxId, uint48 triggeredAt, uint48 dueAt)
    {
        uint8 status;
        (status, triggerTxId, triggeredAt) = _discoverFirstTrigger(originStateId, originTransitionId);
        if (status != DERIVATION_TRIGGERED || (originStateId | originTransitionId | triggerTxId) > type(uint64).max) {
            return (false, 0, 0, 0);
        }
        (uint48 win, bool hasWin) = noticeWindowForTransition(uint64(triggerTxId));
        if (!hasWin || triggeredAt == 0 || uint256(triggeredAt) + uint256(win) > type(uint48).max) {
            return (false, 0, 0, 0);
        }
        return (true, triggerTxId, triggeredAt, triggeredAt + win);
    }

    function _isNarrowingStatus(AVACoreTypes.RecognisedStateStatus toStatus) private pure returns (bool) {
        return toStatus == AVACoreTypes.RecognisedStateStatus.Downgraded
            || toStatus == AVACoreTypes.RecognisedStateStatus.Voided;
    }

    function _storedNotice(bytes32 obligationId, uint48 atTimestamp)
        private
        view
        returns (
            uint8 derivationStatus,
            bool triggered,
            bool recorded,
            bool windowConfigured,
            bool owed,
            bool closed,
            bool canDefer,
            bool onTime,
            uint48 triggeredAt,
            uint48 dueAt,
            uint48 actualDeliveredAt,
            uint48 closedAt
        )
    {
        bool voided;
        (, closed, voided, triggeredAt, dueAt, actualDeliveredAt, closedAt,) = _effectiveNoticeCore(obligationId);
        if (voided) {
            return (
                DERIVATION_NOT_TRIGGERED,
                false,
                true,
                true,
                false,
                false,
                false,
                false,
                triggeredAt,
                dueAt,
                0,
                0
            );
        }
        owed = !closed;
        canDefer = owed && atTimestamp < dueAt;
        onTime = closed && actualDeliveredAt <= dueAt;
        return (
            DERIVATION_TRIGGERED,
            true,
            true,
            true,
            owed,
            closed,
            canDefer,
            onTime,
            triggeredAt,
            dueAt,
            actualDeliveredAt,
            closedAt
        );
    }

    function _deriveFromVerifiedTrigger(uint256 triggerTransitionId, uint48 triggeredAt, uint48 atTimestamp)
        private
        view
        returns (
            uint8 derivationStatus,
            bool triggered,
            bool recorded,
            bool windowConfigured,
            bool owed,
            bool closed,
            bool canDefer,
            bool onTime,
            uint48 outTriggeredAt,
            uint48 dueAt,
            uint48 actualDeliveredAt,
            uint48 closedAt
        )
    {
        outTriggeredAt = triggeredAt;
        if (triggeredAt == 0 || triggerTransitionId > type(uint64).max) {
            return (DERIVATION_TRIGGERED, true, false, false, true, false, false, false, triggeredAt, 0, 0, 0);
        }
        (uint48 win, bool hasWin) = noticeWindowForTransition(uint64(triggerTransitionId));
        if (!hasWin || uint256(triggeredAt) + uint256(win) > type(uint48).max) {
            return (DERIVATION_TRIGGERED, true, false, false, true, false, false, false, triggeredAt, 0, 0, 0);
        }
        dueAt = triggeredAt + win;
        return (
            DERIVATION_TRIGGERED,
            true,
            false,
            true,
            true,
            false,
            atTimestamp < dueAt,
            false,
            triggeredAt,
            dueAt,
            0,
            0
        );
    }

    function _readTransitionLink(uint256 txId)
        private
        view
        returns (
            uint8 readStatus,
            uint256 stateId,
            uint256 prevTxId,
            AVACoreTypes.RecognisedStateStatus toStatus,
            uint48 createdAt
        )
    {
        address kernelAddr = address(KERNEL);
        bytes4 sel = AVAGovernanceKernel.getRecognisedStateTransitionLink.selector;
        bytes4 unknownRefSel = AVACoreTypes.UnknownReference.selector;
        uint256 maxStatus = uint256(type(AVACoreTypes.RecognisedStateStatus).max);
        uint256 toStRaw;
        uint256 tsRaw;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            mstore(0x04, txId)
            let success := staticcall(gas(), kernelAddr, 0x00, 0x24, 0x00, 0x00)
            switch success
            case 1 {
                switch lt(returndatasize(), 0xa0)
                case 0 {
                    let ptr := mload(0x40)
                    returndatacopy(ptr, 0x00, 0xa0)
                    stateId := mload(ptr)
                    prevTxId := mload(add(ptr, 0x20))
                    let fromStRaw := mload(add(ptr, 0x40))
                    toStRaw := mload(add(ptr, 0x60))
                    tsRaw := mload(add(ptr, 0x80))
                    switch or(
                        or(iszero(stateId), iszero(toStRaw)),
                        or(or(gt(fromStRaw, maxStatus), gt(toStRaw, maxStatus)), gt(tsRaw, 0xffffffffffff))
                    )
                    case 0 {
                        readStatus := 0 // READ_OK
                    }
                    default {
                        readStatus := 2 // READ_FAILED
                    }
                }
                default {
                    readStatus := 2 // READ_FAILED (truncated response)
                }
            }
            default {
                readStatus := 2 // READ_FAILED (missing interface / transient / unexpected revert)
                if eq(returndatasize(), 0x24) {
                    returndatacopy(0x00, 0x00, 0x24)
                    if and(eq(and(mload(0x00), shl(224, 0xffffffff)), unknownRefSel), eq(mload(0x04), txId)) {
                        readStatus := 1 // READ_INVALID_REF (verified UnknownReference(txId))
                    }
                }
            }
        }
        if (readStatus == READ_OK) {
            toStatus = AVACoreTypes.RecognisedStateStatus(toStRaw);
            createdAt = uint48(tsRaw);
        } else {
            stateId = 0;
            prevTxId = 0;
        }
    }

    function _validateOriginTransition(uint256 originStateId, uint256 originTransitionId)
        private
        view
        returns (bool valid, uint8 failStatus)
    {
        (uint8 origStatus, uint256 origStateId,, AVACoreTypes.RecognisedStateStatus origToStatus,) =
            _readTransitionLink(originTransitionId);
        if (origStatus == READ_FAILED) return (false, DERIVATION_UNKNOWN);
        if (
            origStatus != READ_OK || origStateId != originStateId
                || origToStatus != AVACoreTypes.RecognisedStateStatus.Vested
        ) {
            return (false, DERIVATION_NOT_TRIGGERED);
        }
        return (true, 0);
    }

    function _verifyFirstNarrowingTrigger(
        uint256 originStateId,
        uint256 originTransitionId,
        uint256 triggerTransitionId
    ) private view returns (uint8 status, uint48 triggerCreatedAt) {
        if (originStateId == 0 || originTransitionId == 0 || triggerTransitionId <= originTransitionId) {
            return (DERIVATION_NOT_TRIGGERED, 0);
        }

        (uint8 stateStatus, uint256 lastTxId,) = _readStateHead(originStateId);
        if (stateStatus == READ_FAILED) return (DERIVATION_UNKNOWN, 0);
        if (stateStatus != READ_OK || triggerTransitionId > lastTxId) return (DERIVATION_NOT_TRIGGERED, 0);

        (uint8 trigStatus, uint256 trigStateId, uint256 cur, AVACoreTypes.RecognisedStateStatus trigToStatus, uint48 trigTs)
        = _readTransitionLink(triggerTransitionId);
        if (trigStatus == READ_FAILED) return (DERIVATION_UNKNOWN, 0);
        if (trigStatus != READ_OK || trigStateId != originStateId || !_isNarrowingStatus(trigToStatus)) {
            return (DERIVATION_NOT_TRIGGERED, 0);
        }
        if (cur >= triggerTransitionId) return (DERIVATION_UNKNOWN, 0);

        (bool origOk, uint8 origFailStatus) = _validateOriginTransition(originStateId, originTransitionId);
        if (!origOk) return (origFailStatus, 0);

        for (uint256 hops = 1; hops <= MAX_STATE_TRANSITION_HOPS;) {
            if (cur == originTransitionId) {
                return (DERIVATION_TRIGGERED, trigTs);
            }
            if (hops == MAX_STATE_TRANSITION_HOPS) {
                return (DERIVATION_UNKNOWN, 0);
            }
            if (cur == 0 || cur < originTransitionId) {
                return (DERIVATION_NOT_TRIGGERED, 0);
            }
            (uint8 hopStatus, uint256 stId, uint256 prevTx, AVACoreTypes.RecognisedStateStatus toStatus,) =
                _readTransitionLink(cur);
            if (hopStatus != READ_OK || stId != originStateId || prevTx >= cur) {
                return (DERIVATION_UNKNOWN, 0);
            }
            if (_isNarrowingStatus(toStatus)) {
                return (DERIVATION_NOT_TRIGGERED, 0);
            }
            cur = prevTx;
            unchecked {
                ++hops;
            }
        }
        return (DERIVATION_UNKNOWN, 0);
    }

    function _discoverFirstTrigger(uint256 originStateId, uint256 originTransitionId)
        private
        view
        returns (uint8 status, uint256 triggerTransitionId, uint48 triggerCreatedAt)
    {
        if (originStateId == 0 || originTransitionId == 0) return (DERIVATION_NOT_TRIGGERED, 0, 0);

        (uint8 stateStatus, uint256 lastTxId, uint256 stateWord) = _readStateHead(originStateId);
        if (stateStatus == READ_FAILED) return (DERIVATION_UNKNOWN, 0, 0);
        if (stateStatus != READ_OK || lastTxId < originTransitionId) return (DERIVATION_NOT_TRIGGERED, 0, 0);
        if (lastTxId == originTransitionId) {
            if (address(EVIDENCE) != address(0) && !_isStateWordEvidenceAndDepsCurrent(stateWord)) {
                return (DERIVATION_UNKNOWN, 0, 0);
            }
            return (DERIVATION_NOT_TRIGGERED, 0, 0);
        }

        (bool origOk, uint8 origFailStatus) = _validateOriginTransition(originStateId, originTransitionId);
        if (!origOk) return (origFailStatus, 0, 0);

        uint256 cur = lastTxId;
        uint256 earliestNarrowingTx;
        uint48 earliestNarrowingTs;

        for (uint256 hops = 0; hops <= MAX_STATE_TRANSITION_HOPS;) {
            if (cur == originTransitionId) {
                if (earliestNarrowingTx != 0) {
                    return (DERIVATION_TRIGGERED, earliestNarrowingTx, earliestNarrowingTs);
                }
                // State transitioned away from Vested@originTransitionId without reaching Downgraded/Voided
                // (e.g. Frozen, Challengeable, or Restored): report UNKNOWN rather than claiming NOT_TRIGGERED.
                return (DERIVATION_UNKNOWN, 0, 0);
            }
            if (hops == MAX_STATE_TRANSITION_HOPS) {
                return (DERIVATION_UNKNOWN, 0, 0);
            }
            if (cur == 0 || cur < originTransitionId) {
                return (DERIVATION_NOT_TRIGGERED, 0, 0);
            }
            (uint8 hopStatus, uint256 stId, uint256 prevTx, AVACoreTypes.RecognisedStateStatus toStatus, uint48 ts) =
                _readTransitionLink(cur);
            if (hopStatus != READ_OK || stId != originStateId || prevTx >= cur) {
                return (DERIVATION_UNKNOWN, 0, 0);
            }
            if (_isNarrowingStatus(toStatus)) {
                earliestNarrowingTx = cur;
                earliestNarrowingTs = ts;
            }
            cur = prevTx;
            unchecked {
                ++hops;
            }
        }
        return (DERIVATION_UNKNOWN, 0, 0);
    }

    /// @dev Returns true only when a `Vested` state's evidence and upstream dependencies report current;
    ///      returns false on revocation, downgrade, or failed subcalls.
    function _isStateWordEvidenceAndDepsCurrent(uint256 stateWord) private view returns (bool current) {
        if (((stateWord >> 248) & 0xff) != uint256(AVACoreTypes.RecognisedStateStatus.Vested)) {
            return true;
        }
        address evAddr = address(EVIDENCE);
        address depsAddr = address(DEPENDENCIES);
        bytes32 expectedAppId = APP_ID;
        bytes4 evAvailSel = AVAEvidenceRegistry.isEvidenceAvailableForPackage.selector;
        bytes4 depsCurSel = AVARecognitionDependencies.dependenciesCurrentForVerifiedObject.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, evAvailSel)
            mstore(add(ptr, 0x04), and(shr(160, stateWord), 0xffffffffff))
            mstore(add(ptr, 0x24), and(shr(120, stateWord), 0xffffffffff))
            let evOk := staticcall(gas(), evAddr, ptr, 0x44, 0x00, 0x20)
            if and(and(evOk, eq(returndatasize(), 0x20)), eq(mload(0x00), 1)) {
                mstore(ptr, depsCurSel)
                mstore(add(ptr, 0x04), and(stateWord, 0xffffffffff))
                mstore(add(ptr, 0x24), expectedAppId)
                let depOk := staticcall(gas(), depsAddr, ptr, 0x44, 0x00, 0x20)
                if and(and(depOk, eq(returndatasize(), 0x20)), eq(mload(0x00), 1)) {
                    current := 1
                }
            }
        }
    }

    /// @dev Reads state head from `fetchSourceStateTuple` when supported by `KERNEL` (constructor-verified
    ///      via non-zero `EVIDENCE`), falling back to `getRecognisedStateReference` otherwise.
    function _readStateHead(uint256 stateId)
        private
        view
        returns (uint8 readStatus, uint256 lastTxId, uint256 stateWord)
    {
        address kernelAddr = address(KERNEL);
        bytes32 expectedAppId = APP_ID;
        bool useTuple = address(EVIDENCE) != address(0);
        bytes4 sel = useTuple
            ? AVAGovernanceKernel.fetchSourceStateTuple.selector
            : AVAGovernanceKernel.getRecognisedStateReference.selector;
        bytes4 unknownRefSel = AVACoreTypes.UnknownReference.selector;
        uint256 maxStage = uint256(type(AVACoreTypes.Stage).max);
        uint256 maxStatus = uint256(type(AVACoreTypes.RecognisedStateStatus).max);
        assembly ("memory-safe") {
            mstore(0x00, sel)
            mstore(0x04, stateId)
            let success := staticcall(gas(), kernelAddr, 0x00, 0x24, 0x00, 0x00)
            readStatus := 2 // READ_FAILED
            switch success
            case 1 {
                switch useTuple
                case 1 {
                    if eq(returndatasize(), 0x60) {
                        let ptr := mload(0x40)
                        returndatacopy(ptr, 0x00, 0x60)
                        let word := mload(ptr)
                        let gotAppId := mload(add(ptr, 0x20))
                        let gotWorkflowKey := mload(add(ptr, 0x40))
                        let gId := and(word, 0xffffffffff)
                        let firstTx := and(shr(40, word), 0xffffffffff)
                        let lastTx := and(shr(80, word), 0xffffffffff)
                        let pId := and(shr(120, word), 0xffffffffff)
                        let eId := and(shr(160, word), 0xffffffffff)
                        let discId := and(shr(200, word), 0xffffffffff)
                        let stStage := and(shr(240, word), 0xff)
                        let stStatus := and(shr(248, word), 0xff)
                        let malformed := or(
                            or(or(iszero(gId), iszero(firstTx)), or(lt(lastTx, firstTx), iszero(pId))),
                            or(
                                or(or(iszero(eId), iszero(discId)), or(iszero(gotAppId), iszero(gotWorkflowKey))),
                                or(
                                    or(iszero(stStage), gt(stStage, maxStage)),
                                    or(iszero(stStatus), gt(stStatus, maxStatus))
                                )
                            )
                        )
                        if iszero(malformed) {
                            switch eq(gotAppId, expectedAppId)
                            case 1 {
                                stateWord := word
                                lastTxId := lastTx
                                readStatus := 0 // READ_OK
                            }
                            default {
                                readStatus := 1 // READ_INVALID_REF (verified wrong application)
                            }
                        }
                    }
                }
                default {
                    if iszero(lt(returndatasize(), 0x160)) {
                        returndatacopy(0x00, 0x00, 0x20)
                        if eq(mload(0x00), stateId) {
                            returndatacopy(0x00, 0x40, 0x20)
                            let gotAppId := mload(0x00)
                            if iszero(iszero(gotAppId)) {
                                switch eq(gotAppId, expectedAppId)
                                case 1 {
                                    returndatacopy(0x00, 0x140, 0x20)
                                    let gotLastTx := mload(0x00)
                                    if iszero(iszero(gotLastTx)) {
                                        lastTxId := gotLastTx
                                        readStatus := 0 // READ_OK
                                    }
                                }
                                default {
                                    readStatus := 1 // READ_INVALID_REF (verified wrong application)
                                }
                            }
                        }
                    }
                }
            }
            default {
                if eq(returndatasize(), 0x24) {
                    returndatacopy(0x00, 0x00, 0x24)
                    if and(eq(and(mload(0x00), shl(224, 0xffffffff)), unknownRefSel), eq(mload(0x04), stateId)) {
                        readStatus := 1 // READ_INVALID_REF (verified UnknownReference(stateId))
                    }
                }
            }
        }
    }

    function _materializeVerifiedTrigger(
        bytes32 obligationId,
        uint256 originStateId,
        uint256 originTransitionId,
        uint256 triggerTransitionId,
        uint48 triggeredAt,
        bytes32 recipientHash
    ) private {
        if ((originStateId | originTransitionId | triggerTransitionId) > type(uint64).max) {
            revert InvalidNoticeBounds(0, 0);
        }
        (uint48 win, bool hasWin) = noticeWindowForTransition(uint64(triggerTransitionId));
        if (!hasWin) revert NoticeWindowNotConfigured();
        if (triggeredAt == 0 || uint256(triggeredAt) + uint256(win) > type(uint48).max) {
            revert InvalidNoticeBounds(triggeredAt, 0);
        }
        uint48 dueAt = triggeredAt + win;
        _writeMaterializedNotice(
            obligationId, originStateId, originTransitionId, triggerTransitionId, triggeredAt, dueAt, recipientHash
        );
    }

    function _packNoticeWords(
        uint256 originStateId,
        uint256 originTransitionId,
        uint256 triggerTransitionId,
        uint48 triggeredAt,
        uint48 dueAt
    ) private pure returns (uint256 noticeWord, uint256 provWord0) {
        noticeWord = uint256(triggeredAt) | (uint256(dueAt) << 48) | (uint256(FLAG_EXISTS) << 192);
        provWord0 = uint256(uint64(originStateId)) | (uint256(uint64(originTransitionId)) << 64)
            | (uint256(uint64(triggerTransitionId)) << 128);
    }

    function _writeMaterializedNotice(
        bytes32 obligationId,
        uint256 originStateId,
        uint256 originTransitionId,
        uint256 triggerTransitionId,
        uint48 triggeredAt,
        uint48 dueAt,
        bytes32 recipientHash
    ) private {
        (uint256 noticeWord, uint256 provWord0) =
            _packNoticeWords(originStateId, originTransitionId, triggerTransitionId, triggeredAt, dueAt);
        _writePackedNotice(obligationId, triggeredAt, dueAt, noticeWord, provWord0, recipientHash);
    }

    function _writePackedNotice(
        bytes32 obligationId,
        uint48 triggeredAt,
        uint48 dueAt,
        uint256 noticeWord,
        uint256 provWord0,
        bytes32 recipientHash
    ) private {
        NoticeRecord storage rec = notices[obligationId];
        NoticeProvenance storage prov = noticeProvenance[obligationId];
        assembly ("memory-safe") {
            sstore(rec.slot, noticeWord)
            sstore(prov.slot, provWord0)
            sstore(add(prov.slot, 1), recipientHash)
        }
        emit NoticeObligationRecorded(obligationId, triggeredAt, dueAt, recipientHash, msg.sender);
    }

    function _deliverNotice(bytes32 obligationId, uint48 actualDeliveredAt, bytes32 deliveryRef) private {
        _requireOperator();
        if (obligationId == bytes32(0)) revert EmptyValue();

        (bool exists, bool closed, bool voided, uint48 triggeredAt, uint48 dueAt,,, uint64 latestCorrectionId) =
            _effectiveNoticeCore(obligationId);
        if (!exists) revert NoticeNotFound(obligationId);
        if (voided) revert NoticeVoided(obligationId);
        if (closed) revert NoticeAlreadyClosed(obligationId);

        uint48 closedAt = uint48(block.timestamp);
        if (actualDeliveredAt < triggeredAt || actualDeliveredAt > closedAt) {
            revert InvalidNoticeBounds(actualDeliveredAt, closedAt);
        }

        NoticeRecord storage rec = notices[obligationId];
        if (latestCorrectionId == 0) {
            rec.actualDeliveredAt = actualDeliveredAt;
            rec.closedAt = closedAt;
            rec.flags = FLAG_EXISTS | FLAG_CLOSED;
            if (deliveryRef != bytes32(0)) {
                noticeDeliveryRef[obligationId] = deliveryRef;
            }
        } else {
            EffectiveNotice memory eff;
            eff.closed = true;
            eff.triggeredAt = triggeredAt;
            eff.dueAt = dueAt;
            eff.actualDeliveredAt = actualDeliveredAt;
            eff.closedAt = closedAt;
            eff.recipientHash = noticeCorrections[latestCorrectionId].recipientHash;
            eff.deliveryRef = deliveryRef;
            _appendNoticeCorrection(
                obligationId,
                latestCorrectionId,
                NoticeCorrectionKind.AmendDelivery,
                eff,
                deliveryRef != bytes32(0) ? deliveryRef : keccak256("ava.notice.redelivery.v1"),
                closedAt
            );
        }

        emit NoticeDelivered(
            obligationId, actualDeliveredAt, closedAt, dueAt, actualDeliveredAt <= dueAt, deliveryRef, msg.sender
        );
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

    function _requireOperator() private view {
        if (!_isAdmin() && !producers[msg.sender] && !_isResolver()) revert NotAuthorisedActor(msg.sender);
    }
}
