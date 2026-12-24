// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../src/AVAApplicationRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAIdentityRegistry} from "../../src/core/AVAIdentityRegistry.sol";
import {AVAAuthorityMatrix} from "../../src/core/AVAAuthorityMatrix.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {AVACommitmentRuleLib} from "../../src/extensions/commitment/AVACommitmentRuleLib.sol";
import {AVADispatchTrackGuard} from "../../src/extensions/commitment/AVADispatchTrackGuard.sol";
import {AVANoticeObligationExtension} from "../../src/extensions/commitment/AVANoticeObligationExtension.sol";
import {AVABatchCommitmentExtension} from "../../src/extensions/commitment/AVABatchCommitmentExtension.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestInvariantHandler, SingleHandlerInvariantTest} from "../helpers/InvariantHarness.sol";

// =============================================================================
// 1. AVAAuthorityMatrix Revocation-Epoch Stateful Invariant Handler & Suite
// =============================================================================

contract AuthorityMatrixEpochHandler {
    bytes32 private constant APP = keccak256("ava.inv.epoch.app.v1");
    uint256 private constant ROLE_COUNT = 3;
    uint256 private constant ACTION_COUNT = 3;

    address private constant PRIMARY_ACTOR = address(0xE101);
    address private constant SECONDARY_ACTOR = address(0xE102);
    address private constant UNASSIGNED_ACTOR = address(0xE103);

    AVAApplicationRegistry public apps;
    AVAIdentityRegistry public identities;
    AVAAuthorityMatrix public matrix;

    bytes32[ROLE_COUNT] private roles;
    bytes32[ACTION_COUNT] private actions;

    bool[ACTION_COUNT][ROLE_COUNT] private ghostAllowed;
    uint64[ACTION_COUNT][ROLE_COUNT] private ghostEpoch;
    uint64[ACTION_COUNT][ROLE_COUNT] private minEpochSeen;

    bool[ROLE_COUNT] private secondaryActive;
    bytes32[ROLE_COUNT] private secondarySubject;
    uint256 private subjectNonce;

    uint256 public singleCalls;
    uint256 public batchCalls;
    uint256 public sameCellBatchCycles;
    uint256 public grants;
    uint256 public revocations;
    uint256 public restores;
    uint256 public trueNoOps;
    uint256 public falseNoOps;
    uint256 public subjectToggles;

    constructor() {
        apps = new AVAApplicationRegistry(address(this));
        apps.registerApplication(APP, keccak256("epoch.inv.id"), keccak256("epoch.inv.auth"), address(this), "inv:epoch");
        identities = new AVAIdentityRegistry(apps);
        matrix = new AVAAuthorityMatrix(apps, identities);

        for (uint256 r; r < ROLE_COUNT; ++r) {
            roles[r] = keccak256(abi.encode("epoch.inv.role", r));
            identities.assignSubject(
                PRIMARY_ACTOR, APP, roles[r], keccak256(abi.encode("epoch.inv.primary", r)), "inv:primary"
            );
            bytes32 secSubj = keccak256(abi.encode("epoch.inv.secondary", r, ++subjectNonce));
            identities.assignSubject(SECONDARY_ACTOR, APP, roles[r], secSubj, "inv:secondary");
            secondaryActive[r] = true;
            secondarySubject[r] = secSubj;
        }
        for (uint256 a; a < ACTION_COUNT; ++a) {
            actions[a] = keccak256(abi.encode("epoch.inv.action", a));
        }
    }

    function setSinglePermission(uint8 roleSeed, uint8 actionSeed, bool allowed) public {
        uint256 r = roleSeed % ROLE_COUNT;
        uint256 a = actionSeed % ACTION_COUNT;

        uint64 epochBefore = matrix.revocationEpochOf(APP, roles[r], actions[a]);
        bool wasAllowed = ghostAllowed[r][a];

        matrix.setPermission(APP, roles[r], actions[a], allowed);
        ++singleCalls;

        _applyGhostTransition(r, a, allowed);
        _assertImmediateCellTransition(r, a, wasAllowed, allowed, epochBefore);
    }

    function setBatchPermissions(uint256 seed, uint8 lenRaw) public {
        uint256 len = (uint256(lenRaw) % 4) + 1;
        AVAAuthorityMatrix.PermissionUpdate[] memory updates = new AVAAuthorityMatrix.PermissionUpdate[](len);

        uint64[ACTION_COUNT][ROLE_COUNT] memory epochsBefore;
        for (uint256 r; r < ROLE_COUNT; ++r) {
            for (uint256 a; a < ACTION_COUNT; ++a) {
                epochsBefore[r][a] = ghostEpoch[r][a];
            }
        }

        uint256 cur = seed;
        for (uint256 i; i < len; ++i) {
            uint256 r = cur % ROLE_COUNT;
            cur /= ROLE_COUNT;
            uint256 a = cur % ACTION_COUNT;
            cur /= ACTION_COUNT;
            bool allowed = (cur & 1) == 1;
            cur >>= 1;

            updates[i] = AVAAuthorityMatrix.PermissionUpdate({
                roleKey: roles[r],
                actionKey: actions[a],
                allowed: allowed
            });
            _applyGhostTransition(r, a, allowed);
        }

        matrix.setPermissions(APP, updates);
        ++batchCalls;

        for (uint256 r; r < ROLE_COUNT; ++r) {
            for (uint256 a; a < ACTION_COUNT; ++a) {
                (bool liveAllowed, uint64 liveEpoch) = matrix.permissionState(APP, roles[r], actions[a]);
                require(liveAllowed == ghostAllowed[r][a], "batch allowed mismatch");
                require(liveEpoch == ghostEpoch[r][a], "batch epoch mismatch");
                require(liveEpoch >= epochsBefore[r][a], "batch epoch regressed");
            }
        }
    }

    /// @notice Exercises same-batch [true->false, false->true] or [false->true, true->false] on one cell.
    function batchRevokeAndRestoreCell(uint8 roleSeed, uint8 actionSeed) public {
        uint256 r = roleSeed % ROLE_COUNT;
        uint256 a = actionSeed % ACTION_COUNT;
        uint64 epochBefore = ghostEpoch[r][a];
        bool startAllowed = ghostAllowed[r][a];

        AVAAuthorityMatrix.PermissionUpdate[] memory updates = new AVAAuthorityMatrix.PermissionUpdate[](2);
        updates[0] = AVAAuthorityMatrix.PermissionUpdate(roles[r], actions[a], !startAllowed);
        updates[1] = AVAAuthorityMatrix.PermissionUpdate(roles[r], actions[a], startAllowed);

        _applyGhostTransition(r, a, !startAllowed);
        _applyGhostTransition(r, a, startAllowed);

        matrix.setPermissions(APP, updates);
        ++batchCalls;
        ++sameCellBatchCycles;

        (bool liveAllowed, uint64 liveEpoch) = matrix.permissionState(APP, roles[r], actions[a]);
        require(liveAllowed == startAllowed, "cycle final allowed mismatch");
        require(liveEpoch == epochBefore + 1, "same-batch cycle must bump epoch by exactly 1");
    }

    /// @notice Subject lifecycle changes must never mutate revocationEpoch while updating isAuthorised.
    function toggleSecondarySubject(uint8 roleSeed, bool active) public {
        uint256 r = roleSeed % ROLE_COUNT;
        if (secondaryActive[r] == active) {
            active = !active;
        }
        if (active) {
            bytes32 nextSubj = keccak256(abi.encode("epoch.inv.secondary", r, ++subjectNonce));
            identities.assignSubject(SECONDARY_ACTOR, APP, roles[r], nextSubj, "inv:secondary");
            secondarySubject[r] = nextSubj;
            secondaryActive[r] = true;
        } else {
            identities.deactivateSubject(secondarySubject[r]);
            secondaryActive[r] = false;
        }
        ++subjectToggles;

        for (uint256 a; a < ACTION_COUNT; ++a) {
            require(
                matrix.revocationEpochOf(APP, roles[r], actions[a]) == ghostEpoch[r][a],
                "subject toggle mutated revocationEpoch"
            );
            require(
                matrix.isAuthorised(SECONDARY_ACTOR, APP, roles[r], actions[a])
                    == (ghostAllowed[r][a] && secondaryActive[r]),
                "secondary isAuthorised diverged"
            );
        }
    }

    function assertInvariants() external view {
        for (uint256 r; r < ROLE_COUNT; ++r) {
            for (uint256 a; a < ACTION_COUNT; ++a) {
                (bool liveAllowed, uint64 liveEpoch) = matrix.permissionState(APP, roles[r], actions[a]);
                require(liveAllowed == ghostAllowed[r][a], "permissionState allowed diverged");
                require(liveEpoch == ghostEpoch[r][a], "permissionState epoch diverged");
                require(liveEpoch >= minEpochSeen[r][a], "revocationEpoch regressed");
                require(
                    matrix.revocationEpochOf(APP, roles[r], actions[a]) == liveEpoch,
                    "revocationEpochOf diverged from permissionState"
                );
                require(
                    matrix.isAuthorised(PRIMARY_ACTOR, APP, roles[r], actions[a]) == liveAllowed,
                    "primary isAuthorised diverged"
                );
                require(
                    matrix.isAuthorised(SECONDARY_ACTOR, APP, roles[r], actions[a])
                        == (liveAllowed && secondaryActive[r]),
                    "secondary isAuthorised diverged"
                );
                require(
                    !matrix.isAuthorised(UNASSIGNED_ACTOR, APP, roles[r], actions[a]),
                    "unassigned actor authorised"
                );
            }
        }
    }

    function _applyGhostTransition(uint256 r, uint256 a, bool nextAllowed) private {
        bool prevAllowed = ghostAllowed[r][a];
        if (!prevAllowed && !nextAllowed) {
            ++falseNoOps;
        } else if (prevAllowed && nextAllowed) {
            ++trueNoOps;
        } else if (!prevAllowed && nextAllowed) {
            ghostAllowed[r][a] = true;
            if (ghostEpoch[r][a] > 0) ++restores;
            else ++grants;
        } else {
            ghostAllowed[r][a] = false;
            ghostEpoch[r][a] += 1;
            minEpochSeen[r][a] = ghostEpoch[r][a];
            ++revocations;
        }
    }

    function _assertImmediateCellTransition(
        uint256 r,
        uint256 a,
        bool wasAllowed,
        bool nowAllowed,
        uint64 epochBefore
    ) private view {
        (bool liveAllowed, uint64 liveEpoch) = matrix.permissionState(APP, roles[r], actions[a]);
        require(liveAllowed == nowAllowed, "single allowed mismatch");
        require(liveEpoch >= epochBefore, "single epoch regressed");
        if (wasAllowed && !nowAllowed) {
            require(liveEpoch == epochBefore + 1, "true->false must increment epoch by 1");
        } else {
            require(liveEpoch == epochBefore, "non-revocation mutated epoch");
        }
    }
}

contract AuthorityMatrixEpochInvariantTest is SingleHandlerInvariantTest {
    AuthorityMatrixEpochHandler private handler;

    function setUp() public {
        handler = new AuthorityMatrixEpochHandler();
        _setHandler(address(handler));
    }

    function _handlerSelectors() internal pure override returns (bytes4[] memory selectors) {
        selectors = new bytes4[](4);
        selectors[0] = AuthorityMatrixEpochHandler.setSinglePermission.selector;
        selectors[1] = AuthorityMatrixEpochHandler.setBatchPermissions.selector;
        selectors[2] = AuthorityMatrixEpochHandler.batchRevokeAndRestoreCell.selector;
        selectors[3] = AuthorityMatrixEpochHandler.toggleSecondarySubject.selector;
    }

    function invariantAuthorityMatrixEpochParityAndMonotonicity() public view {
        handler.assertInvariants();
    }

    function testWitnessEpochTransitionsRestoresNoOpsAndBatches() public {
        // false -> false (no-op)
        handler.setSinglePermission(0, 0, false);
        // false -> true (grant)
        handler.setSinglePermission(0, 0, true);
        // true -> true (no-op)
        handler.setSinglePermission(0, 0, true);
        // true -> false (revocation -> epoch 1)
        handler.setSinglePermission(0, 0, false);
        // false -> false (no-op at epoch 1)
        handler.setSinglePermission(0, 0, false);
        // false -> true (restore -> stays epoch 1)
        handler.setSinglePermission(0, 0, true);
        // same-batch [true -> false, false -> true] (epoch 1 -> 2, final allowed == true)
        handler.batchRevokeAndRestoreCell(0, 0);
        // multi-item batch across roles/actions
        handler.setBatchPermissions(0x12345678, 3);
        // subject lifecycle toggle leaves revocationEpoch untouched
        handler.toggleSecondarySubject(0, false);
        handler.toggleSecondarySubject(0, true);

        require(handler.grants() > 0, "no grant witnessed");
        require(handler.revocations() >= 2, "revocations missing");
        require(handler.restores() >= 2, "restores missing");
        require(handler.trueNoOps() > 0 && handler.falseNoOps() > 0, "no-ops missing");
        require(handler.batchCalls() >= 2 && handler.sameCellBatchCycles() == 1, "batch paths missing");
        require(handler.subjectToggles() == 2, "subject toggles missing");
        handler.assertInvariants();
    }
}

// =============================================================================
// 2. Commitment Extensions Stateful Invariant Handler & Suite
//    (AVADispatchTrackGuard + AVABatchCommitmentExtension + AVANoticeObligationExtension)
// =============================================================================

contract InvariantProofSettlementTrack {
    AVADispatchTrackGuard public immutable GUARD;

    constructor(AVADispatchTrackGuard guard_) {
        GUARD = guard_;
    }

    function dispatch(bytes32 obligationId, uint64 expectedHandoffEpoch) external {
        GUARD.consumeForTrack(obligationId, expectedHandoffEpoch);
    }
}

contract CommitmentExtensionsHandler is RequestInvariantHandler {
    bytes32 private constant APP = keccak256("ava.inv.commitment.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.inv.commitment.object.v1");

    bytes32 private constant ROLE_RESOLVER = keccak256("ava.inv.commitment.role.resolver.v1");
    bytes32 private constant ROLE_BRIDGE = keccak256("ava.inv.commitment.role.bridge.v1");
    bytes32 private constant ROLE_AUTHORISER = keccak256("ava.inv.commitment.role.authoriser.v1");
    bytes32 private constant ROLE_ACTOR = keccak256("ava.inv.commitment.role.actor.v1");

    bytes32 private constant ACTION_STAY = keccak256("ava.inv.commitment.action.stay.v1");
    bytes32 private constant ACTION_AUTHORISE_BATCH = keccak256("ava.inv.commitment.action.authorise-batch.v1");
    bytes32 private constant ACTION_FULFILL = keccak256("ava.inv.commitment.action.fulfill.v1");

    bytes32 private constant SUBJ_RESOLVER = keccak256("ava.inv.commitment.subj.resolver.v1");
    bytes32 private constant SUBJ_BRIDGE = keccak256("ava.inv.commitment.subj.bridge.v1");
    bytes32 private constant SUBJ_AUTHORISER = keccak256("ava.inv.commitment.subj.authoriser.v1");
    bytes32 private constant SUBJ_ACTOR = keccak256("ava.inv.commitment.subj.actor.v1");

    address private constant RESOLVER_ADDR = address(0xD101);
    address private constant PRODUCER_ADDR = address(0xD102);
    address private constant ACTOR_ADDR = address(0xD103);
    uint256 private constant AUTHORISER_PK = 0xC0AA1701;

    uint256 private constant OBLIGATION_COUNT = 4;
    uint256 private constant SCOPE_COUNT = 2;
    uint256 private constant STAY_COUNT = 2;
    uint256 private constant MAX_EXTRA_KERNEL_TXS = 10;

    AVADispatchTrackGuard public trackGuard;
    AVANoticeObligationExtension public noticeExt;
    AVABatchCommitmentExtension public batchExt;
    InvariantProofSettlementTrack public proofTrack;

    address private authoriserAddr;
    uint64 private originStateId;
    uint64 private originTransitionId;
    uint256 private reusableEvidenceId;
    uint256 private extraKernelTxs;
    uint256 private nextBatchId;
    uint256 private nonce;

    bytes32[OBLIGATION_COUNT] private obligations;
    bytes32[SCOPE_COUNT] private scopes;
    bytes32[STAY_COUNT] private stays;

    // --- Ghost state: AVADispatchTrackGuard ---
    struct GhostDispatch {
        uint8 track;
        uint8 stage;
        uint64 epoch;
        uint64 minEpochSeen;
        bool everProduced;
        bytes32 originalEffectHash;
        uint48 originalProducedAt;
        bool effProduced;
        bool effDisputed;
        bytes32 effHash;
        uint48 effAt;
        uint64 latestProdCorrId;
    }

    GhostDispatch[OBLIGATION_COUNT] private ghostDispatch;
    mapping(uint256 => mapping(uint64 => bool)) private ghostAttemptConsumed;

    // --- Ghost state: AVABatchCommitmentExtension & live AVAAuthorityMatrix ---
    bool[STAY_COUNT][SCOPE_COUNT] private ghostScopeStay;
    uint256[SCOPE_COUNT] private ghostScopeStayCount;
    bool[STAY_COUNT][OBLIGATION_COUNT] private ghostObStay;
    uint256[OBLIGATION_COUNT] private ghostObStayCount;
    bool[SCOPE_COUNT] private ghostScopeCancelled;
    bool[OBLIGATION_COUNT] private ghostObCancelled;

    uint8 private ghostApprovalRule;
    bool private ghostRequireActiveOnS;
    bool private ghostActorAllowed;
    uint64 private ghostActorRevocationEpoch;

    // --- Ghost state: AVANoticeObligationExtension ---
    struct GhostWindowRev {
        uint64 effectiveFromTransitionId;
        uint48 effectiveAt;
        uint48 window;
    }

    struct GhostNotice {
        bool exists;
        // Slot-1 exact expected tuple (immutable after first delivery or any correction)
        uint48 slot1TriggeredAt;
        uint48 slot1DueAt;
        uint48 slot1DeliveredAt;
        uint48 slot1ClosedAt;
        uint8 slot1Flags;
        // Effective state
        bool closed;
        bool voided;
        uint48 effTriggeredAt;
        uint48 effDueAt;
        uint48 effDeliveredAt;
        uint48 effClosedAt;
        bytes32 effRecipientHash;
        bytes32 effDeliveryRef;
        uint64 latestCorrId;
    }

    GhostWindowRev[] private ghostWindowRevs;
    GhostNotice[OBLIGATION_COUNT] private ghostNotices;

    // --- Reachability & coverage counters ---
    uint256 public trackClaims;
    uint256 public trackReleases;
    uint256 public proofDispatches;
    uint256 public batchSettlements;
    uint256 public formalExclusions;
    uint256 public producedMarks;
    uint256 public prodAmendCorrections;
    uint256 public prodDisputeCorrections;
    uint256 public prodVoidReopenCorrections;
    uint256 public scopeStaysImposed;
    uint256 public scopeStaysLifted;
    uint256 public obStaysImposed;
    uint256 public obStaysLifted;
    uint256 public scopeCancellations;
    uint256 public obCancellations;
    uint256 public ruleSwitches;
    uint256 public ruleSets;
    uint256 public permissionToggles;
    uint256 public verifiedRuleRefusals;
    uint256 public verifiedAuthRevokedRefusals;
    uint256 public verifiedAuthInterruptedRefusals;
    uint256 public verifiedCrossTrackConflicts;
    uint256 public noticeWindowUpdates;
    uint256 public noticesRecorded;
    uint256 public noticesDelivered;
    uint256 public noticeAmendDetailsCount;
    uint256 public noticeAmendDeliveryCount;
    uint256 public noticeVoidCount;

    constructor() {
        requestVm.warp(1_000);
        authoriserAddr = requestVm.addr(AUTHORISER_PK);

        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), OBJECT_TYPE);

        identityRegistry.assignSubject(RESOLVER_ADDR, APP, ROLE_RESOLVER, SUBJ_RESOLVER, "inv:resolver");
        identityRegistry.assignSubject(authoriserAddr, APP, ROLE_AUTHORISER, SUBJ_AUTHORISER, "inv:authoriser");
        identityRegistry.assignSubject(ACTOR_ADDR, APP, ROLE_ACTOR, SUBJ_ACTOR, "inv:actor");

        authorityMatrix.setPermission(APP, ROLE_RESOLVER, ACTION_STAY, true);
        authorityMatrix.setPermission(APP, ROLE_AUTHORISER, ACTION_AUTHORISE_BATCH, true);
        authorityMatrix.setPermission(APP, ROLE_ACTOR, ACTION_FULFILL, true);
        ghostActorAllowed = true;
        ghostActorRevocationEpoch = 0;

        noticeExt = new AVANoticeObligationExtension(kernel, authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);
        trackGuard = new AVADispatchTrackGuard(authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);
        batchExt = new AVABatchCommitmentExtension(
            kernel,
            trackGuard,
            noticeExt,
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        proofTrack = new InvariantProofSettlementTrack(trackGuard);

        identityRegistry.assignSubject(address(batchExt), APP, ROLE_BRIDGE, SUBJ_BRIDGE, "inv:bridge");
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);

        batchExt.bindCoreConfig(requestPackageId, requestPolicyId);
        trackGuard.setTrackContract(address(batchExt), trackGuard.TRACK_BATCH_COMMITMENT());
        trackGuard.setTrackContract(address(proofTrack), trackGuard.TRACK_PROOF_SETTLEMENT());
        trackGuard.setProducer(PRODUCER_ADDR, true);
        noticeExt.setProducer(PRODUCER_ADDR, true);
        noticeExt.setProducer(address(batchExt), true);

        // Seed one live Vested origin assessment for batch settlements.
        uint256 stId = _createStateForCommitment(keccak256("ava.inv.commitment.origin.v1"));
        AVAGovernanceKernel.RecognisedStateReference memory stRef = kernel.getRecognisedStateReference(stId);
        originStateId = uint64(stId);
        originTransitionId = uint64(stRef.lastTransitionId);
        reusableEvidenceId = stRef.evidenceReceiptId;

        // Seed active rule (RULE_UNINTERRUPTED, ASSESSMENT_AT_SELECTION, requireActiveSubjectOnS = true).
        batchExt.setActiveRule(
            AVACommitmentRuleLib.RULE_UNINTERRUPTED, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, true
        );
        ghostApprovalRule = AVACommitmentRuleLib.RULE_UNINTERRUPTED;
        ghostRequireActiveOnS = true;

        // Seed initial notice window revision.
        _setNoticeWindowInternal(300);

        for (uint256 i; i < OBLIGATION_COUNT; ++i) {
            obligations[i] = keccak256(abi.encode("ava.inv.commitment.ob", i));
        }
        for (uint256 i; i < SCOPE_COUNT; ++i) {
            scopes[i] = keccak256(abi.encode("ava.inv.commitment.scope", i));
        }
        for (uint256 i; i < STAY_COUNT; ++i) {
            stays[i] = keccak256(abi.encode("ava.inv.commitment.stay", i));
        }
    }

    // -------------------------------------------------------------------------
    // AVADispatchTrackGuard Handlers
    // -------------------------------------------------------------------------

    function claimTrack(uint8 obSeed, bool useProofTrack) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostDispatch storage gd = ghostDispatch[idx];
        uint8 trackId = useProofTrack ? trackGuard.TRACK_PROOF_SETTLEMENT() : trackGuard.TRACK_BATCH_COMMITMENT();

        if (gd.stage == trackGuard.STAGE_NONE()) {
            requestVm.prank(RESOLVER_ADDR);
            trackGuard.claimDispatchTrack(ob, trackId);
            gd.track = trackId;
            gd.stage = trackGuard.STAGE_CLAIMED();
            ++trackClaims;
        } else if (gd.stage == trackGuard.STAGE_CLAIMED() && gd.track == trackId) {
            // Idempotent re-claim on the same track must succeed without mutating epoch.
            requestVm.prank(RESOLVER_ADDR);
            trackGuard.claimDispatchTrack(ob, trackId);
            ++trackClaims;
        } else {
            bytes4 expectedSel = gd.stage == trackGuard.STAGE_PRODUCED()
                ? AVADispatchTrackGuard.AlreadyProduced.selector
                : (
                    gd.stage == trackGuard.STAGE_DISPATCHED()
                        ? AVADispatchTrackGuard.AlreadyDispatched.selector
                        : AVADispatchTrackGuard.DispatchTrackConflict.selector
                );
            requestVm.prank(RESOLVER_ADDR);
            (bool ok, bytes memory ret) =
                address(trackGuard).call(abi.encodeCall(AVADispatchTrackGuard.claimDispatchTrack, (ob, trackId)));
            require(!ok && _selector(ret) == expectedSel, "unexpected claimTrack outcome");
            if (expectedSel == AVADispatchTrackGuard.DispatchTrackConflict.selector) {
                ++verifiedCrossTrackConflicts;
            }
        }
    }

    function releaseTrack(uint8 obSeed) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostDispatch storage gd = ghostDispatch[idx];
        bytes32 reason = keccak256(abi.encode("release", idx, ++nonce));

        if (gd.stage == trackGuard.STAGE_CLAIMED()) {
            uint64 oldEpoch = gd.epoch;
            requestVm.prank(RESOLVER_ADDR);
            trackGuard.releaseDispatchTrackForHandoff(ob, reason);
            gd.track = trackGuard.TRACK_NONE();
            gd.stage = trackGuard.STAGE_NONE();
            gd.epoch = oldEpoch + 1;
            gd.minEpochSeen = gd.epoch;
            ++trackReleases;

            // Stale epoch dispatch attempt MUST fail StaleHandoffEpoch immediately.
            (bool ok, bytes memory ret) = address(proofTrack)
                .call(abi.encodeCall(InvariantProofSettlementTrack.dispatch, (ob, oldEpoch)));
            require(
                !ok && _selector(ret) == AVADispatchTrackGuard.StaleHandoffEpoch.selector,
                "stale handoff epoch not rejected"
            );
        } else {
            bytes4 expectedSel = gd.stage == trackGuard.STAGE_PRODUCED()
                ? AVADispatchTrackGuard.AlreadyProduced.selector
                : (
                    gd.stage == trackGuard.STAGE_DISPATCHED()
                        ? AVADispatchTrackGuard.AlreadyDispatched.selector
                        : AVADispatchTrackGuard.DispatchTrackNotClaimed.selector
                );
            requestVm.prank(RESOLVER_ADDR);
            (bool ok, bytes memory ret) = address(trackGuard)
                .call(abi.encodeCall(AVADispatchTrackGuard.releaseDispatchTrackForHandoff, (ob, reason)));
            require(!ok && _selector(ret) == expectedSel, "unexpected releaseTrack outcome");
        }
    }

    function dispatchProofTrack(uint8 obSeed) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostDispatch storage gd = ghostDispatch[idx];
        uint8 proofTrackId = trackGuard.TRACK_PROOF_SETTLEMENT();

        if (gd.stage == trackGuard.STAGE_NONE() || (gd.stage == trackGuard.STAGE_CLAIMED() && gd.track == proofTrackId))
        {
            proofTrack.dispatch(ob, gd.epoch);
            gd.track = proofTrackId;
            gd.stage = trackGuard.STAGE_DISPATCHED();
            ++proofDispatches;
            require(batchExt.consumed(ob), "dispatched obligation not consumed");
        } else {
            bytes4 expectedSel = gd.stage == trackGuard.STAGE_PRODUCED()
                ? AVADispatchTrackGuard.AlreadyProduced.selector
                : (
                    gd.stage == trackGuard.STAGE_DISPATCHED()
                        ? AVADispatchTrackGuard.AlreadyDispatched.selector
                        : AVADispatchTrackGuard.DispatchTrackConflict.selector
                );
            (bool ok, bytes memory ret) =
                address(proofTrack).call(abi.encodeCall(InvariantProofSettlementTrack.dispatch, (ob, gd.epoch)));
            require(!ok && _selector(ret) == expectedSel, "unexpected dispatchProofTrack outcome");
            if (expectedSel == AVADispatchTrackGuard.DispatchTrackConflict.selector) {
                ++verifiedCrossTrackConflicts;
            }
        }
    }

    function excludeDispatched(uint8 obSeed) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostDispatch storage gd = ghostDispatch[idx];
        bytes32 reason = keccak256(abi.encode("exclude", idx, ++nonce));

        if (gd.stage == trackGuard.STAGE_DISPATCHED()) {
            requestVm.prank(RESOLVER_ADDR);
            trackGuard.recordFormalExclusion(ob, reason);
            gd.track = trackGuard.TRACK_NONE();
            gd.stage = trackGuard.STAGE_NONE();
            gd.epoch += 1;
            gd.minEpochSeen = gd.epoch;
            ++formalExclusions;
            require(!batchExt.consumed(ob), "excluded obligation still reports consumed");
        } else {
            bytes4 expectedSel = gd.stage == trackGuard.STAGE_PRODUCED()
                ? AVADispatchTrackGuard.AlreadyProduced.selector
                : AVADispatchTrackGuard.NotDispatched.selector;
            requestVm.prank(RESOLVER_ADDR);
            (bool ok, bytes memory ret) = address(trackGuard)
                .call(abi.encodeCall(AVADispatchTrackGuard.recordFormalExclusion, (ob, reason)));
            require(!ok && _selector(ret) == expectedSel, "unexpected excludeDispatched outcome");
        }
    }

    function markProduced(uint8 obSeed) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostDispatch storage gd = ghostDispatch[idx];
        bytes32 effectHash = keccak256(abi.encode("produced.effect", idx, gd.epoch, ++nonce));
        uint48 occurredAt = uint48(block.timestamp);

        if (gd.stage != trackGuard.STAGE_PRODUCED()) {
            requestVm.prank(PRODUCER_ADDR);
            trackGuard.markObligationProduced(ob, effectHash, occurredAt);
            gd.stage = trackGuard.STAGE_PRODUCED();
            if (!gd.everProduced) {
                gd.everProduced = true;
                gd.originalEffectHash = effectHash;
                gd.originalProducedAt = occurredAt;
            }
            gd.effProduced = true;
            gd.effDisputed = false;
            gd.effHash = effectHash;
            gd.effAt = occurredAt;
            ++producedMarks;
        } else {
            requestVm.prank(PRODUCER_ADDR);
            (bool ok, bytes memory ret) = address(trackGuard)
                .call(abi.encodeCall(AVADispatchTrackGuard.markObligationProduced, (ob, effectHash, occurredAt)));
            require(!ok && _selector(ret) == AVADispatchTrackGuard.AlreadyProduced.selector, "duplicate produced");
        }
    }

    function correctProduced(uint8 obSeed, uint8 kindRaw) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostDispatch storage gd = ghostDispatch[idx];
        AVADispatchTrackGuard.ProducedCorrectionKind kind =
            AVADispatchTrackGuard.ProducedCorrectionKind(1 + (kindRaw % 3));
        bytes32 newHash = keccak256(abi.encode("corr.effect", idx, ++nonce));
        uint48 newAt = uint48(block.timestamp);
        bytes32 reason = keccak256(abi.encode("corr.reason", idx, nonce));

        if (gd.stage == trackGuard.STAGE_PRODUCED()) {
            requestVm.prank(RESOLVER_ADDR);
            uint64 corrId = trackGuard.recordProducedCorrection(ob, kind, newHash, newAt, reason);
            gd.latestProdCorrId = corrId;
            if (kind == AVADispatchTrackGuard.ProducedCorrectionKind.AmendEffect) {
                gd.effProduced = true;
                gd.effDisputed = false;
                gd.effHash = newHash;
                gd.effAt = newAt;
                ++prodAmendCorrections;
            } else if (kind == AVADispatchTrackGuard.ProducedCorrectionKind.DisputeProduced) {
                gd.effProduced = true;
                gd.effDisputed = true;
                ++prodDisputeCorrections;
            } else {
                // VoidAndReopen
                gd.track = trackGuard.TRACK_NONE();
                gd.stage = trackGuard.STAGE_NONE();
                gd.epoch += 1;
                gd.minEpochSeen = gd.epoch;
                gd.effProduced = false;
                gd.effDisputed = false;
                gd.effHash = bytes32(0);
                gd.effAt = 0;
                ++prodVoidReopenCorrections;
            }
            // Original immutable report must never be overwritten.
            require(trackGuard.obligationEffectHash(ob) == gd.originalEffectHash, "originalEffectHash mutated");
            require(trackGuard.obligationProducedAt(ob) == gd.originalProducedAt, "originalProducedAt mutated");
        } else {
            requestVm.prank(RESOLVER_ADDR);
            (bool ok, bytes memory ret) = address(trackGuard)
                .call(
                    abi.encodeCall(
                        AVADispatchTrackGuard.recordProducedCorrection, (ob, kind, newHash, newAt, reason)
                    )
                );
            require(!ok && _selector(ret) == AVADispatchTrackGuard.NotProduced.selector, "non-produced corrected");
        }
    }

    // -------------------------------------------------------------------------
    // AVABatchCommitmentExtension & Live AuthorityMatrix Handlers
    // -------------------------------------------------------------------------

    function toggleScopeStay(uint8 scopeSeed, uint8 staySeed, bool impose) public {
        uint256 sIdx = scopeSeed % SCOPE_COUNT;
        uint256 kIdx = staySeed % STAY_COUNT;
        bytes32 scopeId = scopes[sIdx];
        bytes32 stayId = stays[kIdx];

        if (impose) {
            bytes32 reason = keccak256(abi.encode("scope.stay", sIdx, kIdx, ++nonce));
            if (!ghostScopeStay[sIdx][kIdx]) {
                requestVm.prank(RESOLVER_ADDR);
                batchExt.imposeStay(scopeId, stayId, reason);
                ghostScopeStay[sIdx][kIdx] = true;
                ghostScopeStayCount[sIdx] += 1;
                ++scopeStaysImposed;
            } else {
                requestVm.prank(RESOLVER_ADDR);
                (bool ok, bytes memory ret) = address(batchExt)
                    .call(abi.encodeCall(AVABatchCommitmentExtension.imposeStay, (scopeId, stayId, reason)));
                require(
                    !ok && _selector(ret) == AVABatchCommitmentExtension.StayAlreadyActive.selector,
                    "duplicate scope stay"
                );
            }
        } else {
            if (ghostScopeStay[sIdx][kIdx]) {
                requestVm.prank(RESOLVER_ADDR);
                batchExt.liftStay(scopeId, stayId);
                ghostScopeStay[sIdx][kIdx] = false;
                ghostScopeStayCount[sIdx] -= 1;
                ++scopeStaysLifted;
            } else {
                requestVm.prank(RESOLVER_ADDR);
                (bool ok, bytes memory ret) =
                    address(batchExt).call(abi.encodeCall(AVABatchCommitmentExtension.liftStay, (scopeId, stayId)));
                require(
                    !ok && _selector(ret) == AVABatchCommitmentExtension.StayNotActive.selector,
                    "inactive scope stay lifted"
                );
            }
        }
    }

    function toggleObligationStay(uint8 obSeed, uint8 staySeed, bool impose) public {
        uint256 oIdx = obSeed % OBLIGATION_COUNT;
        uint256 kIdx = staySeed % STAY_COUNT;
        bytes32 ob = obligations[oIdx];
        bytes32 stayId = stays[kIdx];

        if (impose) {
            bytes32 reason = keccak256(abi.encode("ob.stay", oIdx, kIdx, ++nonce));
            if (batchExt.consumed(ob)) {
                requestVm.prank(RESOLVER_ADDR);
                (bool ok, bytes memory ret) = address(batchExt)
                    .call(abi.encodeCall(AVABatchCommitmentExtension.imposeObligationStay, (ob, stayId, reason)));
                require(
                    !ok && _selector(ret) == AVABatchCommitmentExtension.ObligationAlreadyConsumed.selector,
                    "consumed obligation stay allowed"
                );
            } else if (!ghostObStay[oIdx][kIdx]) {
                requestVm.prank(RESOLVER_ADDR);
                batchExt.imposeObligationStay(ob, stayId, reason);
                ghostObStay[oIdx][kIdx] = true;
                ghostObStayCount[oIdx] += 1;
                ++obStaysImposed;
            } else {
                requestVm.prank(RESOLVER_ADDR);
                (bool ok, bytes memory ret) = address(batchExt)
                    .call(abi.encodeCall(AVABatchCommitmentExtension.imposeObligationStay, (ob, stayId, reason)));
                require(
                    !ok && _selector(ret) == AVABatchCommitmentExtension.StayAlreadyActive.selector,
                    "duplicate obligation stay"
                );
            }
        } else {
            if (ghostObStay[oIdx][kIdx]) {
                requestVm.prank(RESOLVER_ADDR);
                batchExt.liftObligationStay(ob, stayId);
                ghostObStay[oIdx][kIdx] = false;
                ghostObStayCount[oIdx] -= 1;
                ++obStaysLifted;
            } else {
                requestVm.prank(RESOLVER_ADDR);
                (bool ok, bytes memory ret) = address(batchExt)
                    .call(abi.encodeCall(AVABatchCommitmentExtension.liftObligationStay, (ob, stayId)));
                require(
                    !ok && _selector(ret) == AVABatchCommitmentExtension.StayNotActive.selector,
                    "inactive obligation stay lifted"
                );
            }
        }
    }

    /// @notice Exercises irreversible cancelScope on scopes[1] and cancelObligation on obligations[3],
    ///         preserving scopes[0] and obligations[0..1] for continuous batch settlement coverage.
    function cancelTarget(bool cancelScopeOne) public {
        bytes32 reason = keccak256(abi.encode("cancel", cancelScopeOne, ++nonce));
        if (cancelScopeOne) {
            requestVm.prank(RESOLVER_ADDR);
            batchExt.cancelScope(scopes[1], reason);
            ghostScopeCancelled[1] = true;
            ++scopeCancellations;
            require(batchExt.scopeCancelled(scopes[1]), "cancelScope did not persist");
        } else {
            bytes32 ob = obligations[3];
            if (batchExt.consumed(ob)) {
                requestVm.prank(RESOLVER_ADDR);
                (bool ok, bytes memory ret) =
                    address(batchExt).call(abi.encodeCall(AVABatchCommitmentExtension.cancelObligation, (ob, reason)));
                require(
                    !ok && _selector(ret) == AVABatchCommitmentExtension.ObligationAlreadyConsumed.selector,
                    "consumed obligation cancelled"
                );
            } else {
                requestVm.prank(RESOLVER_ADDR);
                batchExt.cancelObligation(ob, reason);
                ghostObCancelled[3] = true;
                ++obCancellations;
                require(batchExt.obligationCancelled(ob), "cancelObligation did not persist");
            }
        }
    }

    function updateApprovalRule(uint8 ruleRaw, bool useSwitch, bool requireActiveOnS) public {
        uint8 newRule = ruleRaw % 3;
        if (useSwitch) {
            bool prevRequireActive = ghostRequireActiveOnS;
            batchExt.switchApprovalRule(newRule);
            ghostApprovalRule = newRule;
            ++ruleSwitches;
            (uint8 liveAppRule, uint8 liveAssessRule, bool liveReqActive) = batchExt.activeRule();
            require(liveAppRule == newRule, "switchApprovalRule did not update approvalRule");
            require(liveAssessRule == AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, "assessmentRule mutated");
            require(liveReqActive == prevRequireActive, "switchApprovalRule mutated requireActiveSubjectOnS");
        } else {
            batchExt.setActiveRule(newRule, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, requireActiveOnS);
            ghostApprovalRule = newRule;
            ghostRequireActiveOnS = requireActiveOnS;
            ++ruleSets;
        }

        // Invalid enum value 3 must always revert InvalidRuleConfig.
        (bool ok, bytes memory ret) =
            address(batchExt).call(abi.encodeCall(AVABatchCommitmentExtension.switchApprovalRule, (uint8(3))));
        require(!ok && _selector(ret) == AVABatchCommitmentExtension.InvalidRuleConfig.selector, "invalid rule accepted");
    }

    function toggleActorPermission(bool allowed) public {
        bool wasAllowed = ghostActorAllowed;
        authorityMatrix.setPermission(APP, ROLE_ACTOR, ACTION_FULFILL, allowed);
        if (wasAllowed && !allowed) {
            ghostActorRevocationEpoch += 1;
        }
        ghostActorAllowed = allowed;
        ++permissionToggles;
    }

    function settleBatchObligation(uint8 obSeed, bool useStaleSelectionEpoch) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostDispatch storage gd = ghostDispatch[idx];
        uint64 expectedEpoch = gd.epoch;
        uint64 selEpoch = (useStaleSelectionEpoch && ghostActorRevocationEpoch > 0)
            ? ghostActorRevocationEpoch - 1
            : ghostActorRevocationEpoch;

        bytes32 caseScope = _caseScopeFor(idx);
        bytes32 enclosingScope = _enclosingScopeFor(idx);

        AVACommitmentRuleLib.RefusalCode expectedRefusal =
            _predictRefusal(idx, expectedEpoch, selEpoch, caseScope, enclosingScope);

        uint256 batchId = ++nextBatchId;
        bytes memory da = _encodeSingleDa(ob, caseScope, enclosingScope, selEpoch);
        uint64[] memory epochs = new uint64[](1);
        epochs[0] = expectedEpoch;
        (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig) = _signBatch(batchId, da, epochs);

        if (expectedRefusal != AVACommitmentRuleLib.RefusalCode.PERMITTED) {
            (bool ok, bytes memory ret) = address(batchExt)
                .call(abi.encodeCall(AVABatchCommitmentExtension.settleBatch, (batchId, da, epochs, auth, sig)));
            require(!ok, "forbidden batch settled");
            bytes memory expectedErr = abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector, uint16(0), uint8(expectedRefusal)
            );
            require(keccak256(ret) == keccak256(expectedErr), "unexpected RuleViolation refusal code");
            ++verifiedRuleRefusals;
            if (expectedRefusal == AVACommitmentRuleLib.RefusalCode.AUTHORITY_REVOKED) {
                ++verifiedAuthRevokedRefusals;
            } else if (expectedRefusal == AVACommitmentRuleLib.RefusalCode.AUTHORITY_INTERRUPTED) {
                ++verifiedAuthInterruptedRefusals;
            }
        } else if (gd.stage == trackGuard.STAGE_CLAIMED() && gd.track != trackGuard.TRACK_BATCH_COMMITMENT()) {
            (bool ok, bytes memory ret) = address(batchExt)
                .call(abi.encodeCall(AVABatchCommitmentExtension.settleBatch, (batchId, da, epochs, auth, sig)));
            require(
                !ok && _selector(ret) == AVADispatchTrackGuard.DispatchTrackConflict.selector,
                "cross-track batch settlement not blocked"
            );
            ++verifiedCrossTrackConflicts;
        } else {
            batchExt.settleBatch(batchId, da, epochs, auth, sig);
            ghostAttemptConsumed[idx][expectedEpoch] = true;
            gd.track = trackGuard.TRACK_BATCH_COMMITMENT();
            gd.stage = trackGuard.STAGE_DISPATCHED();
            ++batchSettlements;
            require(batchExt.attemptConsumed(ob, expectedEpoch), "attemptConsumed not set");
            require(batchExt.consumed(ob), "consumed not set after settleBatch");
        }
    }

    // -------------------------------------------------------------------------
    // AVANoticeObligationExtension Handlers
    // -------------------------------------------------------------------------

    function configureNoticeWindow(uint16 windowRaw, bool advanceKernelTx) public {
        if (advanceKernelTx && extraKernelTxs < MAX_EXTRA_KERNEL_TXS) {
            _advanceKernelTransition();
        }
        uint48 win = (windowRaw % 6 == 0) ? 0 : uint48(60 + (uint256(windowRaw) % 3_600));
        _setNoticeWindowInternal(win);
        ++noticeWindowUpdates;
    }

    function recordOrDeliverNotice(uint8 obSeed, bool withProof, uint16 dueDeltaRaw) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostNotice storage gn = ghostNotices[idx];
        uint48 nowTs = uint48(block.timestamp);

        if (!gn.exists) {
            uint48 triggeredAt = nowTs;
            uint48 dueAt = triggeredAt + uint48(10 + (uint256(dueDeltaRaw) % 600));
            bytes32 recip = keccak256(abi.encode("notice.recip", idx, ++nonce));
            requestVm.prank(RESOLVER_ADDR);
            noticeExt.recordNoticeObligation(ob, triggeredAt, dueAt, recip);

            gn.exists = true;
            gn.slot1TriggeredAt = triggeredAt;
            gn.slot1DueAt = dueAt;
            gn.slot1DeliveredAt = 0;
            gn.slot1ClosedAt = 0;
            gn.slot1Flags = noticeExt.FLAG_EXISTS();
            gn.closed = false;
            gn.voided = false;
            gn.effTriggeredAt = triggeredAt;
            gn.effDueAt = dueAt;
            gn.effDeliveredAt = 0;
            gn.effClosedAt = 0;
            gn.effRecipientHash = recip;
            gn.effDeliveryRef = bytes32(0);
            gn.latestCorrId = 0;
            ++noticesRecorded;
        } else if (gn.voided) {
            requestVm.prank(PRODUCER_ADDR);
            (bool ok, bytes memory ret) =
                address(noticeExt).call(abi.encodeCall(AVANoticeObligationExtension.deliverNotice, (ob)));
            require(!ok && _selector(ret) == AVANoticeObligationExtension.NoticeVoided.selector, "voided notice delivered");
        } else if (gn.closed) {
            requestVm.prank(PRODUCER_ADDR);
            (bool ok, bytes memory ret) =
                address(noticeExt).call(abi.encodeCall(AVANoticeObligationExtension.deliverNotice, (ob)));
            require(
                !ok && _selector(ret) == AVANoticeObligationExtension.NoticeAlreadyClosed.selector,
                "closed notice redelivered"
            );
        } else {
            uint48 deliveredAt;
            bytes32 dRef;
            if (withProof) {
                uint48 span = nowTs - gn.effTriggeredAt;
                deliveredAt = gn.effTriggeredAt + (span / 2);
                dRef = keccak256(abi.encode("notice.proof", idx, ++nonce));
                requestVm.prank(PRODUCER_ADDR);
                noticeExt.deliverNoticeWithProof(ob, deliveredAt, dRef);
            } else {
                deliveredAt = nowTs;
                dRef = bytes32(0);
                requestVm.prank(PRODUCER_ADDR);
                noticeExt.deliverNotice(ob);
            }

            if (gn.latestCorrId == 0) {
                // Initial delivery before any correction populates slot-1 closure fields once.
                gn.slot1DeliveredAt = deliveredAt;
                gn.slot1ClosedAt = nowTs;
                gn.slot1Flags = noticeExt.FLAG_EXISTS() | noticeExt.FLAG_CLOSED();
            } else {
                // Post-correction delivery appends a correction without touching slot 1.
                gn.latestCorrId = noticeExt.latestNoticeCorrectionId(ob);
            }
            gn.closed = true;
            gn.effDeliveredAt = deliveredAt;
            gn.effClosedAt = nowTs;
            gn.effDeliveryRef = dRef;
            ++noticesDelivered;
        }
    }

    function correctNotice(uint8 obSeed, uint8 kindRaw, bool closeOnAmendDelivery) public {
        uint256 idx = obSeed % OBLIGATION_COUNT;
        bytes32 ob = obligations[idx];
        GhostNotice storage gn = ghostNotices[idx];
        uint48 nowTs = uint48(block.timestamp);

        AVANoticeObligationExtension.NoticeCorrectionKind kind =
            AVANoticeObligationExtension.NoticeCorrectionKind(1 + (kindRaw % 3));
        // Keep obligation 0 un-voided so AmendDetails/AmendDelivery remain continuously reachable,
        // while obligations 1..3 exercise VoidNotice finality.
        if (kind == AVANoticeObligationExtension.NoticeCorrectionKind.VoidNotice && idx == 0) {
            kind = AVANoticeObligationExtension.NoticeCorrectionKind.AmendDetails;
        }

        bytes32 reason = keccak256(abi.encode("notice.corr", idx, ++nonce));
        if (!gn.exists) {
            requestVm.prank(RESOLVER_ADDR);
            (bool ok, bytes memory ret) = address(noticeExt)
                .call(
                    abi.encodeCall(
                        AVANoticeObligationExtension.recordNoticeCorrection,
                        (ob, kind, nowTs, nowTs + 100, bytes32(0), 0, false, bytes32(0), reason)
                    )
                );
            require(!ok && _selector(ret) == AVANoticeObligationExtension.NoticeNotFound.selector, "missing notice corrected");
            return;
        }
        if (gn.voided) {
            requestVm.prank(RESOLVER_ADDR);
            (bool ok, bytes memory ret) = address(noticeExt)
                .call(
                    abi.encodeCall(
                        AVANoticeObligationExtension.recordNoticeCorrection,
                        (ob, kind, gn.effTriggeredAt, gn.effDueAt, gn.effRecipientHash, 0, false, bytes32(0), reason)
                    )
                );
            require(!ok && _selector(ret) == AVANoticeObligationExtension.NoticeVoided.selector, "voided notice mutated");
            return;
        }

        uint48 newTrig = gn.effTriggeredAt;
        uint48 newDue = newTrig + uint48(30 + (uint256(kindRaw) % 500));
        bytes32 newRecip = keccak256(abi.encode("notice.recip.amended", idx, nonce));
        uint48 newDeliv = closeOnAmendDelivery ? nowTs : 0;
        bytes32 newDRef = closeOnAmendDelivery ? keccak256(abi.encode("notice.dref.amended", idx, nonce)) : bytes32(0);

        requestVm.prank(RESOLVER_ADDR);
        uint64 corrId = noticeExt.recordNoticeCorrection(
            ob, kind, newTrig, newDue, newRecip, newDeliv, closeOnAmendDelivery, newDRef, reason
        );
        gn.latestCorrId = corrId;

        if (kind == AVANoticeObligationExtension.NoticeCorrectionKind.AmendDetails) {
            gn.effTriggeredAt = newTrig;
            gn.effDueAt = newDue;
            gn.effRecipientHash = newRecip;
            ++noticeAmendDetailsCount;
        } else if (kind == AVANoticeObligationExtension.NoticeCorrectionKind.AmendDelivery) {
            if (closeOnAmendDelivery) {
                uint48 nextClosedAt = (gn.closed && gn.effClosedAt >= newDeliv) ? gn.effClosedAt : nowTs;
                gn.closed = true;
                gn.effDeliveredAt = newDeliv;
                gn.effClosedAt = nextClosedAt;
                gn.effDeliveryRef = newDRef;
            } else {
                gn.closed = false;
                gn.effDeliveredAt = 0;
                gn.effClosedAt = 0;
                gn.effDeliveryRef = bytes32(0);
            }
            ++noticeAmendDeliveryCount;
        } else {
            gn.voided = true;
            gn.closed = false;
            gn.effDeliveredAt = 0;
            gn.effClosedAt = 0;
            gn.effDeliveryRef = bytes32(0);
            ++noticeVoidCount;
        }
    }

    function warpForward(uint16 deltaRaw) public {
        requestVm.warp(block.timestamp + (uint256(deltaRaw) % 60) + 1);
    }

    // -------------------------------------------------------------------------
    // Combined Invariant Assertions
    // -------------------------------------------------------------------------

    function assertInvariants() external view {
        _assertDispatchAndBatchInvariants();
        _assertNoticeWindowAndRecordInvariants();
    }

    function _assertDispatchAndBatchInvariants() private view {
        // Live AuthorityMatrix parity for commitment actor
        (bool liveAllowed, uint64 liveEpoch) = authorityMatrix.permissionState(APP, ROLE_ACTOR, ACTION_FULFILL);
        require(liveAllowed == ghostActorAllowed, "actor allowed diverged");
        require(liveEpoch == ghostActorRevocationEpoch, "actor revocationEpoch diverged");
        require(
            authorityMatrix.revocationEpochOf(APP, ROLE_ACTOR, ACTION_FULFILL) == liveEpoch,
            "actor revocationEpochOf diverged"
        );

        // Active rule validity & parity
        (uint8 appRule, uint8 assessRule, bool reqActiveOnS) = batchExt.activeRule();
        require(appRule <= AVACommitmentRuleLib.RULE_UNINTERRUPTED, "invalid approvalRule");
        require(assessRule <= AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, "invalid assessmentRule");
        require(appRule == ghostApprovalRule, "approvalRule diverged");
        require(reqActiveOnS == ghostRequireActiveOnS, "requireActiveSubjectOnS diverged");

        // Scope stays & cancellations
        for (uint256 s; s < SCOPE_COUNT; ++s) {
            bytes32 scopeId = scopes[s];
            uint256 activeSum;
            for (uint256 k; k < STAY_COUNT; ++k) {
                bool stActive = batchExt.stayActive(scopeId, stays[k]);
                require(stActive == ghostScopeStay[s][k], "scope stayActive diverged");
                if (stActive) ++activeSum;
            }
            require(batchExt.activeStayCount(scopeId) == activeSum, "activeStayCount diverged from stayActive");
            require(activeSum == ghostScopeStayCount[s], "ghostScopeStayCount diverged");
            require(batchExt.scopeCancelled(scopeId) == ghostScopeCancelled[s], "scopeCancelled diverged");
        }

        // Per-obligation DispatchTrackGuard + BatchCommitmentExtension invariants
        for (uint256 i; i < OBLIGATION_COUNT; ++i) {
            bytes32 ob = obligations[i];
            GhostDispatch storage gd = ghostDispatch[i];

            (uint8 track, uint8 stage,, uint64 epoch) = trackGuard.dispatchStates(ob);
            require(track == gd.track, "dispatch track diverged");
            require(stage == gd.stage, "dispatch stage diverged");
            require(epoch == gd.epoch && epoch >= gd.minEpochSeen, "handoffEpoch regressed or diverged");

            // Cross-track mutual exclusion checks via canDispatchOnTrack
            for (uint8 t = 1; t <= 3; ++t) {
                (bool canDisp,,,) = trackGuard.canDispatchOnTrack(ob, t, epoch);
                bool expectedCan = (stage == trackGuard.STAGE_NONE())
                    || (stage == trackGuard.STAGE_CLAIMED() && track == t);
                require(canDisp == expectedCan, "canDispatchOnTrack mutual exclusion violated");

                (bool staleCan,,,) = trackGuard.canDispatchOnTrack(ob, t, epoch + 1);
                require(!staleCan, "future handoffEpoch allowed");
            }

            // Original immutable produced history & effectiveProducedRecord parity
            require(trackGuard.isObligationProduced(ob) == (stage == trackGuard.STAGE_PRODUCED()), "isProduced diverged");
            if (gd.everProduced) {
                require(trackGuard.obligationEffectHash(ob) == gd.originalEffectHash, "immutable effectHash changed");
                require(trackGuard.obligationProducedAt(ob) == gd.originalProducedAt, "immutable producedAt changed");
            } else {
                require(trackGuard.obligationEffectHash(ob) == bytes32(0), "unexpected effectHash");
                require(trackGuard.obligationProducedAt(ob) == 0, "unexpected producedAt");
            }
            (bool effProd, bool effDisp, bytes32 effHash, uint48 effAt, uint64 effCorrId) =
                trackGuard.effectiveProducedRecord(ob);
            require(
                effProd == gd.effProduced && effDisp == gd.effDisputed && effHash == gd.effHash && effAt == gd.effAt
                    && effCorrId == gd.latestProdCorrId,
                "effectiveProducedRecord diverged"
            );

            // consumed(ob) vs attemptConsumed(ob, e) parity
            bool expectedConsumed = (stage == trackGuard.STAGE_DISPATCHED() || stage == trackGuard.STAGE_PRODUCED());
            require(batchExt.consumed(ob) == expectedConsumed, "consumed(ob) diverged");
            require(batchExt.isObligationConsumed(ob) == expectedConsumed, "isObligationConsumed(ob) diverged");
            for (uint64 e; e <= epoch; ++e) {
                require(
                    batchExt.attemptConsumed(ob, e) == ghostAttemptConsumed[i][e],
                    "attemptConsumed(ob, epoch) diverged"
                );
            }

            // Obligation stays, isObligationBlocked, and cancellation irreversibility
            uint256 obActiveSum;
            for (uint256 k; k < STAY_COUNT; ++k) {
                bool obStActive = batchExt.obligationStayActive(ob, stays[k]);
                require(obStActive == ghostObStay[i][k], "obligationStayActive diverged");
                if (obStActive) ++obActiveSum;
            }
            require(batchExt.activeObligationStayCount(ob) == obActiveSum, "activeObligationStayCount diverged");
            require(obActiveSum == ghostObStayCount[i], "ghostObStayCount diverged");
            require(batchExt.obligationCancelled(ob) == ghostObCancelled[i], "obligationCancelled diverged");

            bytes32 caseScope = _caseScopeFor(i);
            bytes32 enclosingScope = _enclosingScopeFor(i);
            bool expectedBlocked = obActiveSum > 0 || batchExt.activeStayCount(caseScope) > 0
                || (enclosingScope != bytes32(0) && batchExt.activeStayCount(enclosingScope) > 0);
            require(
                batchExt.isObligationBlocked(ob, caseScope, enclosingScope) == expectedBlocked,
                "isObligationBlocked diverged"
            );
        }
    }

    function _assertNoticeWindowAndRecordInvariants() private view {
        uint256 revCount = noticeExt.noticeWindowRevisionCount();
        require(revCount == ghostWindowRevs.length, "noticeWindowRevisionCount diverged");

        for (uint256 i; i < revCount; ++i) {
            (uint64 fromTx, uint48 effAt, uint48 win) = noticeExt.noticeWindowRevisions(i);
            GhostWindowRev storage gr = ghostWindowRevs[i];
            require(
                fromTx == gr.effectiveFromTransitionId && effAt == gr.effectiveAt && win == gr.window,
                "noticeWindowRevision entry diverged"
            );
            if (i > 0) {
                require(
                    fromTx > ghostWindowRevs[i - 1].effectiveFromTransitionId,
                    "effectiveFromTransitionId not strictly increasing"
                );
                require(effAt >= ghostWindowRevs[i - 1].effectiveAt, "effectiveAt regressed");
            }
            // Verify causal binary-search parity at boundary points (fromTx - 1) and fromTx.
            if (fromTx > 0) {
                _assertWindowLookupParity(fromTx - 1);
            }
            _assertWindowLookupParity(fromTx);
        }
        _assertWindowLookupParity(uint64(kernel.nextTransitionId()));

        if (revCount > 0) {
            require(
                noticeExt.activeNoticeWindow() == ghostWindowRevs[revCount - 1].window,
                "activeNoticeWindow diverged from tail revision"
            );
        }

        uint48 nowTs = uint48(block.timestamp);
        for (uint256 i; i < OBLIGATION_COUNT; ++i) {
            bytes32 ob = obligations[i];
            GhostNotice storage gn = ghostNotices[i];

            // Slot-1 exact parity & immutability across all append-only corrections.
            (uint48 sTrig, uint48 sDue, uint48 sDeliv, uint48 sClosed, uint8 sFlags) = noticeExt.notices(ob);
            require(
                sTrig == gn.slot1TriggeredAt && sDue == gn.slot1DueAt && sDeliv == gn.slot1DeliveredAt
                    && sClosed == gn.slot1ClosedAt && sFlags == gn.slot1Flags,
                "notice slot-1 record mutated"
            );

            AVANoticeObligationExtension.EffectiveNotice memory eff = noticeExt.effectiveNotice(ob);
            require(
                eff.exists == gn.exists && eff.closed == gn.closed && eff.voided == gn.voided
                    && eff.triggeredAt == gn.effTriggeredAt && eff.dueAt == gn.effDueAt
                    && eff.actualDeliveredAt == gn.effDeliveredAt && eff.closedAt == gn.effClosedAt
                    && eff.recipientHash == gn.effRecipientHash && eff.deliveryRef == gn.effDeliveryRef
                    && eff.latestCorrectionId == gn.latestCorrId,
                "effectiveNotice diverged"
            );

            (
                bool stExists,
                bool stOwed,
                bool stClosed,
                bool stVoided,
                bool stCanDefer,
                bool stOnTime,
                uint48 stTrig,
                uint48 stDue,
                uint48 stDeliv,
                uint48 stClosedAt,
                uint64 stCorrId
            ) = noticeExt.getNoticeState(ob, nowTs);
            bool expectedOwed = gn.exists && !gn.closed && !gn.voided;
            require(
                stExists == gn.exists && stOwed == expectedOwed && stClosed == gn.closed && stVoided == gn.voided
                    && stCanDefer == (expectedOwed && nowTs < gn.effDueAt)
                    && stOnTime == (gn.exists && gn.closed && !gn.voided && gn.effDeliveredAt <= gn.effDueAt)
                    && stTrig == gn.effTriggeredAt && stDue == gn.effDueAt && stDeliv == gn.effDeliveredAt
                    && stClosedAt == gn.effClosedAt && stCorrId == gn.latestCorrId,
                "getNoticeState diverged"
            );
            if (gn.voided) {
                require(!stOwed && !stClosed && !stCanDefer && !stOnTime, "voided notice retained active flags");
            }
        }
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _setNoticeWindowInternal(uint48 win) private {
        uint256 len = ghostWindowRevs.length;
        uint64 fromTx = uint64(kernel.nextTransitionId());
        uint48 nowTs = uint48(block.timestamp);

        noticeExt.setNoticeWindow(win);

        if (len == 0 && win == 0) return;
        if (len > 0) {
            GhostWindowRev storage tail = ghostWindowRevs[len - 1];
            if (tail.window == win) return;
            if (tail.effectiveFromTransitionId == fromTx) {
                tail.window = win;
                tail.effectiveAt = nowTs;
                return;
            }
        }
        ghostWindowRevs.push(GhostWindowRev({effectiveFromTransitionId: fromTx, effectiveAt: nowTs, window: win}));
    }

    function _assertWindowLookupParity(uint64 txId) private view {
        (uint48 liveWin, bool liveCfg) = noticeExt.noticeWindowForTransition(txId);
        uint48 expWin;
        bool found;
        for (uint256 i = ghostWindowRevs.length; i > 0; --i) {
            GhostWindowRev storage gr = ghostWindowRevs[i - 1];
            if (gr.effectiveFromTransitionId <= txId) {
                expWin = gr.window;
                found = true;
                break;
            }
        }
        bool expCfg = found && expWin > 0;
        require(liveWin == expWin && liveCfg == expCfg, "noticeWindowForTransition diverged");
    }

    function _advanceKernelTransition() private {
        bytes32 commit = keccak256(abi.encode("ava.inv.commitment.tick", ++nonce));
        requestVm.prank(SOURCE_ACTOR);
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commit,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: reusableEvidenceId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commit,
                authorityId: _authority(ROLE_SOURCE),
                uri: "inv:tick"
            })
        );
        requestVm.prank(VERIFIER_ACTOR);
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: commit,
                reasonURI: "inv:tick"
            })
        );
        ++extraKernelTxs;
    }

    function _caseScopeFor(uint256 idx) private view returns (bytes32) {
        return idx == 2 ? scopes[1] : scopes[0];
    }

    function _enclosingScopeFor(uint256 idx) private view returns (bytes32) {
        return idx == 2 ? scopes[0] : bytes32(0);
    }

    function _predictRefusal(
        uint256 idx,
        uint64 expectedEpoch,
        uint64 selEpoch,
        bytes32 caseScope,
        bytes32 enclosingScope
    ) private view returns (AVACommitmentRuleLib.RefusalCode) {
        GhostDispatch storage gd = ghostDispatch[idx];
        bool isConsumed = gd.stage == trackGuard.STAGE_PRODUCED() || gd.stage == trackGuard.STAGE_DISPATCHED()
            || ghostAttemptConsumed[idx][expectedEpoch];
        bool isCancelled = ghostObCancelled[idx] || (caseScope == scopes[1] && ghostScopeCancelled[1])
            || (caseScope == scopes[0] && ghostScopeCancelled[0])
            || (enclosingScope == scopes[0] && ghostScopeCancelled[0]);
        bool isStayBlocked = ghostObStayCount[idx] > 0
            || (caseScope == scopes[0] && ghostScopeStayCount[0] > 0)
            || (caseScope == scopes[1] && ghostScopeStayCount[1] > 0)
            || (enclosingScope == scopes[0] && ghostScopeStayCount[0] > 0);

        AVACommitmentRuleLib.RuleConfig memory cfg = AVACommitmentRuleLib.RuleConfig({
            approvalRule: ghostApprovalRule,
            assessmentRule: AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION,
            requireActiveSubjectOnS: ghostRequireActiveOnS
        });
        AVACommitmentRuleLib.RuleFacts memory facts = AVACommitmentRuleLib.RuleFacts({
            orderExists: true,
            consumed: isConsumed,
            cancelled: isCancelled,
            premature: false,
            expired: false,
            stayBlocked: isStayBlocked,
            subjectMismatch: false,
            subjectInactive: false,
            authCurrent: ghostActorAllowed,
            authUnbroken: ghostActorAllowed && (ghostActorRevocationEpoch == selEpoch),
            assessmentCurrent: true,
            formationValid: true,
            effectUnknown: false,
            insufficientInfo: false,
            emptyBatch: false
        });
        return AVACommitmentRuleLib.evaluateRule(cfg, facts);
    }

    function _encodeSingleDa(bytes32 ob, bytes32 caseScope, bytes32 enclosingScope, uint64 selEpoch)
        private
        view
        returns (bytes memory)
    {
        bytes memory rec = abi.encodePacked(
            ob,
            keccak256(abi.encode("terms", ob)),
            keccak256(abi.encode("effect", ob, nextBatchId)),
            caseScope,
            enclosingScope,
            ACTOR_ADDR,
            ROLE_ACTOR,
            ACTION_FULFILL,
            SUBJ_ACTOR,
            originStateId,
            originTransitionId,
            selEpoch,
            uint40(500),
            type(uint40).max - uint40(1),
            uint8(1),
            uint8(0x0F)
        );
        return bytes.concat(abi.encodePacked(bytes4(0x41564142), uint8(1), uint8(1), uint16(1)), rec);
    }

    function _signBatch(uint256 batchId, bytes memory da, uint64[] memory epochs)
        private
        returns (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig)
    {
        auth = AVABatchCommitmentExtension.BatchAuth({
            authoriser: authoriserAddr,
            authoriserRoleKey: ROLE_AUTHORISER,
            authoriserAuthorityId: SUBJ_AUTHORISER,
            authDeadline: uint64(block.timestamp + 3_600)
        });
        (bytes32 formationRoot, uint16 itemCount, bytes32 daHash) = batchExt.computeFormationRoot(batchId, da);
        bytes32 digest = batchExt.batchFormationAuthDigest(
            batchId, formationRoot, itemCount, daHash, keccak256(abi.encode(epochs)), auth
        );
        sig = _sign(AUTHORISER_PK, digest);
    }

    function _selector(bytes memory ret) private pure returns (bytes4 sel) {
        require(ret.length >= 4, "empty revert");
        assembly ("memory-safe") {
            sel := mload(add(ret, 0x20))
        }
    }
}

contract CommitmentExtensionsInvariantTest is SingleHandlerInvariantTest {
    CommitmentExtensionsHandler private handler;

    function setUp() public {
        handler = new CommitmentExtensionsHandler();
        _setHandler(address(handler));
    }

    function _handlerSelectors() internal pure override returns (bytes4[] memory selectors) {
        selectors = new bytes4[](16);
        selectors[0] = CommitmentExtensionsHandler.claimTrack.selector;
        selectors[1] = CommitmentExtensionsHandler.releaseTrack.selector;
        selectors[2] = CommitmentExtensionsHandler.dispatchProofTrack.selector;
        selectors[3] = CommitmentExtensionsHandler.excludeDispatched.selector;
        selectors[4] = CommitmentExtensionsHandler.markProduced.selector;
        selectors[5] = CommitmentExtensionsHandler.correctProduced.selector;
        selectors[6] = CommitmentExtensionsHandler.toggleScopeStay.selector;
        selectors[7] = CommitmentExtensionsHandler.toggleObligationStay.selector;
        selectors[8] = CommitmentExtensionsHandler.cancelTarget.selector;
        selectors[9] = CommitmentExtensionsHandler.updateApprovalRule.selector;
        selectors[10] = CommitmentExtensionsHandler.toggleActorPermission.selector;
        selectors[11] = CommitmentExtensionsHandler.settleBatchObligation.selector;
        selectors[12] = CommitmentExtensionsHandler.configureNoticeWindow.selector;
        selectors[13] = CommitmentExtensionsHandler.recordOrDeliverNotice.selector;
        selectors[14] = CommitmentExtensionsHandler.correctNotice.selector;
        selectors[15] = CommitmentExtensionsHandler.warpForward.selector;
    }

    function invariantCommitmentTrackBatchAndNoticeState() public view {
        handler.assertInvariants();
    }

    function testWitnessAllCommitmentTrackBatchAndNoticeActionsReachable() public {
        // 1. DispatchTrackGuard: claim -> cross-track conflict -> release -> dispatch -> exclude -> produce -> all 3 corrections -> re-produce.
        handler.claimTrack(0, true); // claim ob[0] on proof track
        handler.settleBatchObligation(0, false); // cross-track conflict on batch track
        handler.releaseTrack(0); // epoch 0 -> 1
        handler.dispatchProofTrack(0); // dispatch ob[0] on proof track at epoch 1
        handler.excludeDispatched(0); // epoch 1 -> 2
        handler.markProduced(0); // original produced record at epoch 2
        handler.correctProduced(0, 0); // AmendEffect
        handler.correctProduced(0, 1); // DisputeProduced
        handler.correctProduced(0, 2); // VoidAndReopen -> epoch 2 -> 3
        handler.markProduced(0); // re-produced at epoch 3 while original slot stays immutable

        // 2. BatchCommitmentExtension + live AuthorityMatrix rules (STANDING / LIVE / UNINTERRUPTED), stays, cancellations.
        handler.toggleScopeStay(0, 0, true);
        handler.settleBatchObligation(1, false); // refused STAY_ACTIVE
        handler.toggleScopeStay(0, 0, false);

        handler.toggleObligationStay(1, 0, true);
        handler.toggleObligationStay(1, 0, false);

        handler.toggleActorPermission(false); // revoke -> epoch 1
        handler.settleBatchObligation(1, false); // under RULE_UNINTERRUPTED -> AUTHORITY_REVOKED
        handler.toggleActorPermission(true); // restore -> epoch stays 1
        handler.settleBatchObligation(1, true); // stale selEpoch=0 under RULE_UNINTERRUPTED -> AUTHORITY_INTERRUPTED
        handler.updateApprovalRule(AVACommitmentRuleLib.RULE_LIVE, true, false); // switch preserving requireActiveSubjectOnS
        handler.settleBatchObligation(1, true); // under RULE_LIVE, restored actor succeeds!
        handler.excludeDispatched(1); // exclude settled batch attempt: attemptConsumed stays true, consumed becomes false

        handler.updateApprovalRule(AVACommitmentRuleLib.RULE_STANDING, false, false);
        handler.toggleActorPermission(false); // revoke -> epoch 2
        handler.settleBatchObligation(1, false); // under RULE_STANDING, revoked actor still settles!

        handler.cancelTarget(true); // cancel scopes[1] (blocks ob[2])
        handler.settleBatchObligation(2, false); // refused CANCELLED
        handler.cancelTarget(false); // cancel obligations[3]
        handler.settleBatchObligation(3, false); // refused CANCELLED

        // 3. NoticeObligationExtension: causal revisions across transitions, record, deliver, AmendDetails, AmendDelivery, VoidNotice.
        handler.configureNoticeWindow(180, true);
        handler.configureNoticeWindow(0, true);
        handler.configureNoticeWindow(420, true);

        handler.recordOrDeliverNotice(0, false, 100); // record ob[0]
        handler.warpForward(15);
        handler.recordOrDeliverNotice(0, true, 0); // deliver ob[0] with proof
        handler.correctNotice(0, 0, false); // AmendDetails
        handler.correctNotice(0, 1, false); // AmendDelivery (reopen)
        handler.recordOrDeliverNotice(0, false, 0); // post-correction redelivery (appends correction, slot-1 immutable)

        handler.recordOrDeliverNotice(1, false, 100); // record ob[1]
        handler.correctNotice(1, 2, false); // VoidNotice (final)
        handler.correctNotice(1, 0, false); // post-void correction rejected NoticeVoided
        handler.recordOrDeliverNotice(1, false, 0); // post-void delivery rejected NoticeVoided

        // Assert every single key action fired cleanly with non-zero counts!
        require(handler.trackClaims() > 0 && handler.trackReleases() > 0, "track claim/release missing");
        require(handler.proofDispatches() > 0 && handler.batchSettlements() >= 2, "track dispatches missing");
        require(handler.formalExclusions() >= 2 && handler.producedMarks() >= 2, "exclusion/produced missing");
        require(
            handler.prodAmendCorrections() > 0 && handler.prodDisputeCorrections() > 0
                && handler.prodVoidReopenCorrections() > 0,
            "produced corrections missing"
        );
        require(
            handler.scopeStaysImposed() > 0 && handler.scopeStaysLifted() > 0 && handler.obStaysImposed() > 0
                && handler.obStaysLifted() > 0,
            "stay lifecycles missing"
        );
        require(handler.scopeCancellations() > 0 && handler.obCancellations() > 0, "cancellations missing");
        require(handler.ruleSwitches() > 0 && handler.ruleSets() > 0, "rule updates missing");
        require(handler.permissionToggles() >= 3, "permission toggles missing");
        require(
            handler.verifiedRuleRefusals() >= 5 && handler.verifiedAuthRevokedRefusals() > 0
                && handler.verifiedAuthInterruptedRefusals() > 0 && handler.verifiedCrossTrackConflicts() > 0,
            "refusal/conflict checks missing"
        );
        require(handler.noticeWindowUpdates() >= 3, "notice window updates missing");
        require(handler.noticesRecorded() >= 2 && handler.noticesDelivered() >= 2, "notice record/deliver missing");
        require(
            handler.noticeAmendDetailsCount() > 0 && handler.noticeAmendDeliveryCount() > 0
                && handler.noticeVoidCount() > 0,
            "notice corrections missing"
        );

        handler.assertInvariants();
    }
}
