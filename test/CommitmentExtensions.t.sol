// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVAAuthorityMatrix} from "../src/core/AVAAuthorityMatrix.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {IAVAEvidencePolicyModule} from "../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVAApplicationModule} from "../src/interfaces/IAVAApplicationModule.sol";
import {IRuleModuleIdentity, RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {AVACommitmentRuleLib} from "../src/extensions/commitment/AVACommitmentRuleLib.sol";
import {AVANoticeObligationExtension} from "../src/extensions/commitment/AVANoticeObligationExtension.sol";
import {AVADispatchTrackGuard} from "../src/extensions/commitment/AVADispatchTrackGuard.sol";
import {AVABatchCommitmentExtension} from "../src/extensions/commitment/AVABatchCommitmentExtension.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

interface CommitmentTestVm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function prank(address sender) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function warp(uint256 timestamp) external;
    function chainId(uint256 newChainId) external;
    function expectRevert(bytes calldata data) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory logs);
    function load(address target, bytes32 slot) external view returns (bytes32);
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function mockCall(address callee, bytes calldata data, bytes calldata returnData) external;
    function mockCallRevert(address callee, bytes calldata data, bytes calldata revertData) external;
    function clearMockedCalls() external;
}

/// @notice Minimal authorized proof-settlement track contract fixture for testing real cross-track exclusion.
contract MockProofSettlementTrack {
    AVADispatchTrackGuard public immutable GUARD;

    constructor(AVADispatchTrackGuard guard_) {
        GUARD = guard_;
    }

    function dispatch(bytes32 obligationId, uint64 expectedHandoffEpoch) external {
        GUARD.consumeForTrack(obligationId, expectedHandoffEpoch);
    }
}

/// @notice Exercises Core Kernel's identity-bound source transition requester for Vested -> Downgraded.
contract CommitmentTransitionRequester is RuleModuleIdentity {
    function downgrade(AVAGovernanceKernel kernel_, AVAGovernanceKernel.SourceBoundTransitionInput calldata input)
        external
        returns (uint256)
    {
        return kernel_.requestSourceBoundTransition(input);
    }
}

contract CommitmentExtensionsTest is RequestAllocationFixture {
    event log_named_uint(string key, uint256 value);

    CommitmentTestVm private constant vm = CommitmentTestVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.commitment.test.app.v1");
    bytes32 private constant OTHER_APP = keccak256("ava.commitment.test.other-app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.commitment.test.object.v1");

    bytes32 private constant ROLE_RESOLVER = keccak256("ava.commitment.test.role.resolver.v1");
    bytes32 private constant ROLE_BRIDGE = keccak256("ava.commitment.test.role.bridge.v1");
    bytes32 private constant ROLE_AUTHORISER = keccak256("ava.commitment.test.role.authoriser.v1");
    bytes32 private constant ROLE_ACTOR = keccak256("ava.commitment.test.role.actor.v1");

    bytes32 private constant ACTION_STAY = keccak256("ava.commitment.test.action.stay.v1");
    bytes32 private constant ACTION_AUTHORISE_BATCH = keccak256("ava.commitment.test.action.authorise-batch.v1");
    bytes32 private constant ACTION_FULFILL = keccak256("ava.commitment.test.action.fulfill.v1");

    bytes32 private constant SUBJ_RESOLVER = keccak256("ava.commitment.test.subject.resolver.v1");
    bytes32 private constant SUBJ_BRIDGE = keccak256("ava.commitment.test.subject.bridge.v1");
    bytes32 private constant SUBJ_AUTHORISER = keccak256("ava.commitment.test.subject.authoriser.v1");
    bytes32 private constant SUBJ_ACTOR = keccak256("ava.commitment.test.subject.actor.v1");

    address private constant RESOLVER_ADDR = address(0xB101);
    address private constant PRODUCER_ADDR = address(0xB102);
    address private constant ACTOR_ADDR = address(0xB103);
    address private constant OUTSIDER_ADDR = address(0xB199);

    uint256 private constant AUTHORISER_PK = 0xA11CEB01;
    address private authoriserAddr;

    AVANoticeObligationExtension private noticeExt;
    AVADispatchTrackGuard private trackGuard;
    AVABatchCommitmentExtension private batchExt;
    MockProofSettlementTrack private proofTrack;
    CommitmentTransitionRequester private transitionRequester;

    struct SlotSpec {
        bytes32 obligationId;
        bytes32 termsHash;
        bytes32 effectHash;
        bytes32 caseScope;
        bytes32 enclosingScope;
        address actor;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 expectedSubjectId;
        uint64 originStateId;
        uint64 originTransitionId;
        uint64 revocationEpochAtSelection;
        uint40 selectedAt;
        uint40 dueTick;
        uint8 mode;
        uint8 formFlags;
    }

    function setUp() public {
        vm.warp(1_000);
        authoriserAddr = vm.addr(AUTHORISER_PK);

        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), OBJECT_TYPE);

        // Assign subjects & permissions for resolver, authoriser, and commitment actor.
        identityRegistry.assignSubject(RESOLVER_ADDR, APP, ROLE_RESOLVER, SUBJ_RESOLVER, "test:resolver");
        identityRegistry.assignSubject(authoriserAddr, APP, ROLE_AUTHORISER, SUBJ_AUTHORISER, "test:authoriser");
        identityRegistry.assignSubject(ACTOR_ADDR, APP, ROLE_ACTOR, SUBJ_ACTOR, "test:actor");

        authorityMatrix.setPermission(APP, ROLE_RESOLVER, ACTION_STAY, true);
        authorityMatrix.setPermission(APP, ROLE_AUTHORISER, ACTION_AUTHORISE_BATCH, true);
        authorityMatrix.setPermission(APP, ROLE_ACTOR, ACTION_FULFILL, true);

        // Deploy the 3 extracted optional extensions.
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
        proofTrack = new MockProofSettlementTrack(trackGuard);

        // Wire bridge identity & permissions for batch commitment leaf materialization.
        identityRegistry.assignSubject(address(batchExt), APP, ROLE_BRIDGE, SUBJ_BRIDGE, "test:batchExt-bridge");
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_BRIDGE, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);

        // Bind Core rule package & disclosure policy, register track contracts & producer.
        transitionRequester = new CommitmentTransitionRequester();
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(transitionRequester));
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);

        batchExt.bindCoreConfig(requestPackageId, requestPolicyId);
        trackGuard.setTrackContract(address(batchExt), trackGuard.TRACK_BATCH_COMMITMENT());
        trackGuard.setTrackContract(address(proofTrack), trackGuard.TRACK_PROOF_SETTLEMENT());
        trackGuard.setProducer(PRODUCER_ADDR, true);
        noticeExt.setProducer(PRODUCER_ADDR, true);
        noticeExt.setProducer(address(batchExt), true);
    }

    // -------------------------------------------------------------------------
    // 1. EIP-170 Runtime Bytecode & EIP-3860 Initcode Headroom Assertions
    // -------------------------------------------------------------------------

    function testRuntimeBytecodeAndInitcodeHeadroom() public {
        uint256 noticeSize = address(noticeExt).code.length;
        uint256 guardSize = address(trackGuard).code.length;
        uint256 batchSize = address(batchExt).code.length;

        emit log_named_uint("AVANoticeObligationExtension runtime (B)", noticeSize);
        emit log_named_uint("AVANoticeObligationExtension EIP-170 headroom (B)", 24_576 - noticeSize);
        emit log_named_uint("AVADispatchTrackGuard runtime (B)", guardSize);
        emit log_named_uint("AVADispatchTrackGuard EIP-170 headroom (B)", 24_576 - guardSize);
        emit log_named_uint("AVABatchCommitmentExtension runtime (B)", batchSize);
        emit log_named_uint("AVABatchCommitmentExtension EIP-170 headroom (B)", 24_576 - batchSize);

        require(noticeSize > 0 && noticeSize <= 23_552, "notice extension lacks 1 KiB EIP-170 headroom");
        require(guardSize > 0 && guardSize <= 23_552, "track guard lacks 1 KiB EIP-170 headroom");
        require(batchSize > 0 && batchSize <= 23_552, "batch extension lacks 1 KiB EIP-170 headroom");

        require(
            type(AVANoticeObligationExtension).creationCode.length + 5 * 32 <= 45_056,
            "notice initcode lacks 4 KiB headroom"
        );
        require(
            type(AVADispatchTrackGuard).creationCode.length + 4 * 32 <= 45_056,
            "guard initcode lacks 4 KiB headroom"
        );
        require(
            type(AVABatchCommitmentExtension).creationCode.length + 9 * 32 <= 45_056,
            "batchExt initcode lacks 4 KiB headroom"
        );
    }

    // -------------------------------------------------------------------------
    // 2. AVANoticeObligationExtension: 1-Slot Paired Histories, Bounds & Crash Derivation
    // -------------------------------------------------------------------------

    function testNoticePairedHistoriesOneSlotAndSeparation() public {
        bytes32 obOnTime = keccak256("notice.paired.ontime");
        bytes32 obLate = keccak256("notice.paired.late");
        bytes32 recipient = keccak256("notice.recipient.1");
        bytes32 proofOnTime = keccak256("notice.proof.ontime");
        bytes32 proofLate = keccak256("notice.proof.late");

        vm.warp(4);

        // Both triggered at t=1, due at t=3, closed on-chain at t=4.
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(obOnTime, 1, 3, recipient);
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(obLate, 1, 3, recipient);

        // Before closure: owed=true, canDefer(2)=true, canDefer(3)=false, onTime=false.
        (bool ex, bool owed, bool closed, bool voided0, bool deferAt2, bool onTime0, uint48 trig, uint48 due, uint48 act0, uint48 cls0, uint64 corr0)
        = noticeExt.getNoticeState(obOnTime, 2);
        require(ex && owed && !closed && !voided0 && deferAt2 && !onTime0 && corr0 == 0, "open notice state mismatch");
        require(trig == 1 && due == 3 && act0 == 0 && cls0 == 0, "open timestamps mismatch");
        (,,,, bool deferAt3,,,,,,) = noticeExt.getNoticeState(obOnTime, 3);
        require(!deferAt3, "cannot defer at dueAt");

        // Close both at block.timestamp=4: paired actualDeliveredAt=3 (on-time) vs actualDeliveredAt=4 (late).
        vm.prank(PRODUCER_ADDR);
        noticeExt.deliverNoticeWithProof(obOnTime, 3, proofOnTime);
        vm.prank(PRODUCER_ADDR);
        noticeExt.deliverNoticeWithProof(obLate, 4, proofLate);

        (
            bool exA,
            bool owedA,
            bool closedA,
            ,
            bool deferA,
            bool onTimeA,
            uint48 trigA,
            uint48 dueA,
            uint48 actA,
            uint48 clsA,
        ) = noticeExt.getNoticeState(obOnTime, 2);
        require(exA && !owedA && closedA && !deferA && onTimeA, "paired on-time flags mismatch");
        require(trigA == 1 && dueA == 3 && actA == 3 && clsA == 4, "paired on-time timestamps mismatch");
        require(noticeExt.noticeDeliveryRef(obOnTime) == proofOnTime, "deliveryRef A mismatch");

        (
            bool exB,
            bool owedB,
            bool closedB,
            ,
            bool deferB,
            bool onTimeB,
            uint48 trigB,
            uint48 dueB,
            uint48 actB,
            uint48 clsB,
        ) = noticeExt.getNoticeState(obLate, 2);
        require(exB && !owedB && closedB && !deferB && !onTimeB, "paired late flags mismatch");
        require(trigB == 1 && dueB == 3 && actB == 4 && clsB == 4, "paired late timestamps mismatch");
        require(noticeExt.noticeDeliveryRef(obLate) == proofLate, "deliveryRef B mismatch");

        // Verify all 4 timestamps + flags pack into 1 single 32-byte storage slot (mapping slot = 1).
        bytes32 rawSlotA = vm.load(address(noticeExt), keccak256(abi.encode(obOnTime, uint256(1))));
        uint256 wordA = uint256(rawSlotA);
        require(uint48(wordA) == 1, "slot packed triggeredAt");
        require(uint48(wordA >> 48) == 3, "slot packed dueAt");
        require(uint48(wordA >> 96) == 3, "slot packed actualDeliveredAt");
        require(uint48(wordA >> 144) == 4, "slot packed closedAt");
        require(uint8(wordA >> 192) == 0x03, "slot packed flags");
    }

    function testNoticeNegativeBoundsAndDuplicateReverts() public {
        bytes32 ob = keccak256("notice.bounds.ob");
        vm.warp(100);

        // triggeredAt == 0 or dueAt < triggeredAt -> InvalidNoticeBounds
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidNoticeBounds.selector, uint48(0), uint48(10)));
        noticeExt.recordNoticeObligation(ob, 0, 10, bytes32(0));

        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidNoticeBounds.selector, uint48(50), uint48(49)));
        noticeExt.recordNoticeObligation(ob, 50, 49, bytes32(0));

        // Valid write-once record
        noticeExt.recordNoticeObligation(ob, 50, 80, bytes32(0));

        // Duplicate record reverts NoticeAlreadyRecorded
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeAlreadyRecorded.selector, ob));
        noticeExt.recordNoticeObligation(ob, 50, 90, bytes32(0));

        // actualDeliveredAt < triggeredAt -> InvalidNoticeBounds
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidNoticeBounds.selector, uint48(49), uint48(100)));
        noticeExt.deliverNoticeWithProof(ob, 49, keccak256("proof.early"));

        // actualDeliveredAt > block.timestamp -> InvalidNoticeBounds
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidNoticeBounds.selector, uint48(101), uint48(100)));
        noticeExt.deliverNoticeWithProof(ob, 101, keccak256("proof.future"));

        // Unknown obligation deliver reverts NoticeNotFound
        bytes32 unknownOb = keccak256("notice.unknown");
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotFound.selector, unknownOb));
        noticeExt.deliverNotice(unknownOb);

        // Close cleanly via deliverNotice, then double-close reverts NoticeAlreadyClosed
        noticeExt.deliverNotice(ob);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeAlreadyClosed.selector, ob));
        noticeExt.deliverNotice(ob);
    }

    function testNoticeCrashDiscoveryWindowZeroAndCrossAppSpoofRejection() public {
        bytes32 ob = keccak256("notice.crash.ob");
        bytes32 recipient = keccak256("notice.crash.recipient");

        vm.warp(2_000);
        uint256 originStateId = _createStateForCommitment(keccak256("origin.state.1"));
        uint256 originTxId = kernel.getRecognisedStateReference(originStateId).lastTransitionId;

        // Second valid state in same APP for mismatched-transition spoof test, plus third for post-window trigger.
        uint256 secondStateId = _createStateForCommitment(keccak256("origin.state.2"));
        uint256 secondTxId = kernel.getRecognisedStateReference(secondStateId).lastTransitionId;
        uint256 thirdStateId = _createStateForCommitment(keccak256("origin.state.3"));
        uint256 thirdTxId = kernel.getRecognisedStateReference(thirdStateId).lastTransitionId;

        // While Vested at originTxId: not triggered (phase N).
        (uint8 st0, bool trig0,,,,,,,,,,) = noticeExt.deriveNoticeFromKernel(ob, originStateId, originTxId, 2_010);
        require(st0 == noticeExt.DERIVATION_NOT_TRIGGERED() && !trig0, "vested state must not trigger notice");
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotTriggered.selector, ob));
        noticeExt.materializeNoticeFromKernel(ob, originStateId, originTxId, recipient);

        // Downgrade origin state in unmodified Core Kernel at t=2_500 via source-bound transition.
        vm.warp(2_500);
        _downgradeVestedState(originStateId, originTxId, requestPackageId, APP, _authority(ROLE_VERIFIER));

        // With activeNoticeWindow == 0: triggered=true, windowConfigured=false, dueAt=0, canDefer=false!
        (
            uint8 st1,
            bool trig1,
            bool rec1,
            bool winCfg1,
            bool owed1,
            bool closed1,
            bool defer1,
            bool onTime1,
            uint48 trigAt1,
            uint48 dueAt1,
            ,
        ) = noticeExt.deriveNoticeFromKernel(ob, originStateId, originTxId, 2_501);
        require(
            st1 == noticeExt.DERIVATION_TRIGGERED() && trig1 && !rec1 && !winCfg1 && owed1 && !closed1 && !defer1
                && !onTime1,
            "window==0 flags mismatch"
        );
        require(trigAt1 == 2_500 && dueAt1 == 0, "window==0 must never fabricate 0-second deadline");

        // materializeNoticeFromKernel MUST refuse when window == 0.
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeWindowNotConfigured.selector));
        noticeExt.materializeNoticeFromKernel(ob, originStateId, originTxId, recipient);

        // Configure notice window = 300s at the same t=2_500:
        //   - originStateId (downgraded BEFORE setNoticeWindow) remains unconfigured (causal ordering!).
        //   - thirdStateId (downgraded AFTER setNoticeWindow) derives deadline 2_800.
        noticeExt.setNoticeWindow(300);
        (uint8 st1After, bool trig1After,, bool winCfg1After,,,,, uint48 trigAt1After, uint48 dueAt1After,,) =
            noticeExt.deriveNoticeFromKernel(ob, originStateId, originTxId, 2_600);
        require(
            st1After == noticeExt.DERIVATION_TRIGGERED() && trig1After && !winCfg1After && trigAt1After == 2_500
                && dueAt1After == 0,
            "later same-timestamp setNoticeWindow must not retroactively configure earlier trigger"
        );

        _downgradeVestedState(thirdStateId, thirdTxId, requestPackageId, APP, _authority(ROLE_VERIFIER));
        (
            uint8 st2,
            bool trig2,
            bool rec2,
            bool winCfg2,
            bool owed2,
            bool closed2,
            bool defer2,
            ,
            uint48 trigAt2,
            uint48 dueAt2,
            ,
        ) = noticeExt.deriveNoticeFromKernel(ob, thirdStateId, thirdTxId, 2_600);
        require(
            st2 == noticeExt.DERIVATION_TRIGGERED() && trig2 && !rec2 && winCfg2 && owed2 && !closed2 && defer2,
            "derived window flags mismatch"
        );
        require(trigAt2 == 2_500 && dueAt2 == 2_800, "derived timestamps mismatch");

        // Mismatched transition spoof (thirdStateId paired with secondTxId from secondStateId) -> rejected!
        (uint8 spoofTxSt, bool spoofTxTrig,,,,,,,,,,) =
            noticeExt.deriveNoticeFromKernel(ob, thirdStateId, secondTxId, 2_600);
        require(
            spoofTxSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !spoofTxTrig,
            "mismatched originTransitionId spoof must return triggered=false"
        );
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotTriggered.selector, ob));
        noticeExt.materializeNoticeFromKernel(ob, thirdStateId, secondTxId, recipient);

        // Cross-application spoof: create and downgrade a state under OTHER_APP -> rejected!
        (uint256 otherStateId, uint256 otherOriginTxId) = _createAndDowngradeOtherAppState();
        (uint8 spoofAppSt, bool spoofAppTrig,,,,,,,,,,) =
            noticeExt.deriveNoticeFromKernel(ob, otherStateId, otherOriginTxId, 2_600);
        require(
            spoofAppSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !spoofAppTrig,
            "cross-app state spoof must return triggered=false"
        );
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotTriggered.selector, ob));
        noticeExt.materializeNoticeFromKernel(ob, otherStateId, otherOriginTxId, recipient);

        // Materialize authentic downgraded state notice, verify provenance, reject duplicate.
        uint256 expectedTriggerTxId = kernel.getRecognisedStateReference(thirdStateId).lastTransitionId;
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(ob, thirdStateId, thirdTxId, recipient);
        (uint64 provState, uint64 provTx, uint64 provTriggerTx, bytes32 provRecip) = noticeExt.noticeProvenance(ob);
        require(
            provState == thirdStateId && provTx == thirdTxId && provTriggerTx == expectedTriggerTxId
                && provRecip == recipient,
            "provenance mismatch"
        );

        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeAlreadyRecorded.selector, ob));
        noticeExt.materializeNoticeFromKernel(ob, thirdStateId, thirdTxId, recipient);

        // Deliver on time and verify deriveNoticeFromKernel reflects stored closure.
        vm.warp(2_900);
        vm.prank(PRODUCER_ADDR);
        noticeExt.deliverNoticeWithProof(ob, 2_750, keccak256("notice.crash.proof"));
        (
            uint8 st3,
            bool trig3,
            bool rec3,
            bool winCfg3,
            bool owed3,
            bool closed3,
            bool defer3,
            bool onTime3,
            uint48 trigAt3,
            uint48 dueAt3,
            uint48 act3,
            uint48 cls3
        ) = noticeExt.deriveNoticeFromKernel(ob, thirdStateId, thirdTxId, 2_600);
        require(
            st3 == noticeExt.DERIVATION_TRIGGERED() && trig3 && rec3 && winCfg3 && !owed3 && closed3 && !defer3
                && onTime3,
            "closed derived flags mismatch"
        );
        require(trigAt3 == 2_500 && dueAt3 == 2_800 && act3 == 2_750 && cls3 == 2_900, "closed derived ts mismatch");
    }

    // -------------------------------------------------------------------------
    // 3. Real On-Chain Cross-Track Mutual Exclusion (AVADispatchTrackGuard + batch commitment + proof-settlement)
    // -------------------------------------------------------------------------

    function testOnChainDualTrackExclusionHandoffEpochAndFinality() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("track.origin.1");
        bytes32 obId = keccak256("track.ob.1");
        bytes32 effectHash = keccak256("track.effect.1");

        // 1. Claim obligation on Track batch commitment at handoffEpoch = 0.
        vm.prank(PRODUCER_ADDR);
        trackGuard.claimDispatchTrack(obId, trackGuard.TRACK_BATCH_COMMITMENT());
        // Idempotent repeat claim on same track succeeds.
        vm.prank(PRODUCER_ADDR);
        trackGuard.claimDispatchTrack(obId, trackGuard.TRACK_BATCH_COMMITMENT());

        // Pre-sign a valid batch commitment batch binding handoffEpoch = 0.
        SlotSpec[] memory slots = new SlotSpec[](1);
        slots[0] = _defaultSlot(obId, effectHash, originStateId, originTxId);
        bytes memory da = _encodeDa(slots);
        uint64[] memory epochs0 = _singleEpoch(0);
        (AVABatchCommitmentExtension.BatchAuth memory auth0, bytes memory sig0) = _signBatch(100, da, epochs0);

        // 2. Governance releases Track batch commitment for handoff -> handoffEpoch increments 0 -> 1, stage -> STAGE_NONE.
        vm.prank(RESOLVER_ADDR);
        trackGuard.releaseDispatchTrackForHandoff(obId, keccak256("handoff.to.proof"));

        // Submitting the stale pre-signed batch commitment batch (epoch 0) MUST REVERT StaleHandoffEpoch(obId, 1, 0)!
        vm.expectRevert(
            abi.encodeWithSelector(AVADispatchTrackGuard.StaleHandoffEpoch.selector, obId, uint64(1), uint64(0))
        );
        batchExt.settleBatch(100, da, epochs0, auth0, sig0);

        // 3. Claim proof-settlement track at handoffEpoch = 1.
        vm.prank(PRODUCER_ADDR);
        trackGuard.claimDispatchTrack(obId, trackGuard.TRACK_PROOF_SETTLEMENT());

        // Stale pre-signed batch commitment batch now reverts DispatchTrackConflict(obId, TRACK_PROOF_SETTLEMENT, TRACK_BATCH_COMMITMENT)!
        vm.expectRevert(
            abi.encodeWithSelector(
                AVADispatchTrackGuard.DispatchTrackConflict.selector, obId, trackGuard.TRACK_PROOF_SETTLEMENT(), trackGuard.TRACK_BATCH_COMMITMENT()
            )
        );
        batchExt.settleBatch(100, da, epochs0, auth0, sig0);

        // 4. Registered proof-settlement track contract consumes at epoch 1 -> STAGE_DISPATCHED.
        proofTrack.dispatch(obId, 1);
        (bool canProof, uint8 activeTrack, uint8 stage, uint64 curEpoch) =
            trackGuard.canDispatchOnTrack(obId, trackGuard.TRACK_PROOF_SETTLEMENT(), 1);
        require(!canProof && activeTrack == trackGuard.TRACK_PROOF_SETTLEMENT() && stage == trackGuard.STAGE_DISPATCHED() && curEpoch == 1, "proof-settlement dispatch state");

        // Freshly signed batch commitment batch at epoch 1 MUST revert RuleViolation(0, CONSUMED) while proof-settlement holds STAGE_DISPATCHED!
        uint64[] memory epochs1 = _singleEpoch(1);
        (AVABatchCommitmentExtension.BatchAuth memory auth1, bytes memory sig1) = _signBatch(101, da, epochs1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.CONSUMED)
            )
        );
        batchExt.settleBatch(101, da, epochs1, auth1, sig1);

        // Direct consumeForTrack from batch commitment while proof-settlement holds STAGE_DISPATCHED reverts AlreadyDispatched(obId, TRACK_PROOF_SETTLEMENT)!
        uint8 trackProof = trackGuard.TRACK_PROOF_SETTLEMENT();
        vm.prank(address(batchExt));
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.AlreadyDispatched.selector, obId, trackProof));
        trackGuard.consumeForTrack(obId, 1);

        // releaseDispatchTrackForHandoff MUST ALSO revert AlreadyDispatched while STAGE_DISPATCHED!
        vm.prank(RESOLVER_ADDR);
        vm.expectRevert(
            abi.encodeWithSelector(AVADispatchTrackGuard.AlreadyDispatched.selector, obId, trackGuard.TRACK_PROOF_SETTLEMENT())
        );
        trackGuard.releaseDispatchTrackForHandoff(obId, keccak256("illegal.release"));

        // 5. Formal exclusion resets STAGE_DISPATCHED -> STAGE_NONE and increments handoffEpoch 1 -> 2.
        vm.prank(RESOLVER_ADDR);
        trackGuard.recordFormalExclusion(obId, keccak256("proof.proven.excluded"));
        (bool canBatchAt2, uint8 trackAfterExcl, uint8 stageAfterExcl, uint64 epochAfterExcl) =
            trackGuard.canDispatchOnTrack(obId, trackGuard.TRACK_BATCH_COMMITMENT(), 2);
        require(canBatchAt2 && trackAfterExcl == 0 && stageAfterExcl == 0 && epochAfterExcl == 2, "post-exclusion state");

        // New batch commitment batch signed at handoffEpoch = 2 settles cleanly!
        uint64[] memory epochs2 = _singleEpoch(2);
        (AVABatchCommitmentExtension.BatchAuth memory auth2, bytes memory sig2) = _signBatch(102, da, epochs2);
        batchExt.settleBatch(102, da, epochs2, auth2, sig2);
        require(batchExt.consumed(obId), "batchExt consumed must be set");

        // 6. markObligationProduced permanently seals STAGE_PRODUCED across ALL tracks!
        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(obId, effectHash, uint48(block.timestamp));
        require(trackGuard.isObligationProduced(obId), "must be produced");
        require(trackGuard.obligationEffectHash(obId) == effectHash, "effectHash mismatch");

        // proof-settlement track contract permanently reverts AlreadyProduced.
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.AlreadyProduced.selector, obId));
        proofTrack.dispatch(obId, 2);

        // batch commitment track claim & direct consume permanently revert AlreadyProduced.
        uint8 trackBatch = trackGuard.TRACK_BATCH_COMMITMENT();
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.AlreadyProduced.selector, obId));
        trackGuard.claimDispatchTrack(obId, trackBatch);
        vm.prank(address(batchExt));
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.AlreadyProduced.selector, obId));
        trackGuard.consumeForTrack(obId, 2);

        // batch commitment settleBatch on an already-produced obligation reverts RuleViolation(0, 2) (CONSUMED).
        (AVABatchCommitmentExtension.BatchAuth memory auth3, bytes memory sig3) = _signBatch(103, da, epochs2);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.CONSUMED)
            )
        );
        batchExt.settleBatch(103, da, epochs2, auth3, sig3);
    }

    // -------------------------------------------------------------------------
    // 4. Portable Commitment Rule v1 Probes, switchApprovalRule, & 12-Config Hashing
    // -------------------------------------------------------------------------

    function testBatchOriginReadFailurePreservesDependencyAndRecovers() public {
        // 1. Installation probe rejects a legacy Kernel lacking fetchSourceStateTuple(uint256).
        LegacyKernelWithoutSourceTuple legacyKernel = new LegacyKernelWithoutSourceTuple(kernel);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            AVAGovernanceKernel(address(legacyKernel)),
            trackGuard,
            AVANoticeObligationExtension(address(0)),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );

        // 2. Two settled leaves sharing the same live vested origin + one unsettled selection-time obligation.
        (uint64 s, uint64 t) = _createVestedOrigin("batch.read.failure.origin");
        SlotSpec memory clean = _defaultSlot(keccak256("ob-read-clean"), keccak256("eff-read-clean"), s, t);
        SlotSpec memory flaky = _defaultSlot(keccak256("ob-read-flaky"), keccak256("eff-read-flaky"), s, t);
        SlotSpec memory other = _defaultSlot(keccak256("ob-read-other"), keccak256("eff-read-other"), s, t);

        require(batchExt.isAssessmentCurrent(s, t), "healthy live origin must be current");
        _settleSingleSlot(5401, clean);
        _settleSingleSlot(5402, flaky);

        bytes32[] memory sibs = new bytes32[](0);
        uint256 goodStateId = batchExt.materializeLeaf(5401, 0, _buildLeaf(clean, false, 0), sibs);
        uint256 o1 = kernel.getRecognisedStateReference(goodStateId).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(o1).length == 1, "healthy leaf must pin origin dependency");

        bytes memory fetchCall = abi.encodeWithSelector(AVAGovernanceKernel.fetchSourceStateTuple.selector, uint256(s));
        bytes memory expectedReadErr =
            abi.encodeWithSelector(AVABatchCommitmentExtension.OriginReadFailed.selector, uint256(s));
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory flakyLeaf = _buildLeaf(flaky, false, 0);
        SlotSpec[] memory otherSlots = new SlotSpec[](1);
        otherSlots[0] = other;
        bytes memory otherDa = _encodeDa(otherSlots);
        uint64[] memory otherEpochs = _singleEpoch(0);
        (AVABatchCommitmentExtension.BatchAuth memory otherAuth, bytes memory otherSig) =
            _signBatch(5403, otherDa, otherEpochs);

        // Prepare valid baseline tuple to construct targeted malformed-word variants.
        (uint256 realWord, bytes32 realApp, bytes32 realWorkflow) = kernel.fetchSourceStateTuple(s);
        bytes[] memory badReverts = new bytes[](3);
        badReverts[0] = hex""; // empty revert (absent selector / OOG / unavailable read)
        badReverts[1] = abi.encodeWithSelector(bytes4(0xdeadbeef)); // unexpected custom error
        badReverts[2] = abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(s) + 1); // wrong-id UnknownReference

        for (uint256 i = 0; i < badReverts.length; ++i) {
            vm.mockCallRevert(address(kernel), fetchCall, badReverts[i]);
            _assertBatchReadFailureBehavior(s, t, flakyLeaf, sibs, otherDa, otherEpochs, otherAuth, otherSig, expectedReadErr);
            vm.clearMockedCalls();
        }

        uint256 firstTxVal = (realWord >> 40) & 0xffffffffff;
        uint256 badInvertedTxWord =
            (realWord & ~(uint256(0xffffffffff) << 40) & ~(uint256(0xffffffffff) << 80))
                | ((firstTxVal + 2) << 40) | (firstTxVal << 80);
        bytes[] memory badReturns = new bytes[](11);
        badReturns[0] = hex"01"; // 1-byte truncated
        badReturns[1] = new bytes(0x40); // 64-byte short output
        badReturns[2] = new bytes(0x80); // 128-byte oversized output
        badReturns[3] = new bytes(0x60); // 96-byte zero-filled output
        badReturns[4] = abi.encode(realWord, bytes32(0), realWorkflow); // zero appId
        badReturns[5] = abi.encode(realWord, realApp, bytes32(0)); // zero workflowKey
        badReturns[6] = abi.encode((realWord & ~(uint256(0xff) << 248)), realApp, realWorkflow); // status == None (0)
        badReturns[7] = abi.encode((realWord & ~(uint256(0xff) << 248)) | (uint256(10) << 248), realApp, realWorkflow); // status out of range
        badReturns[8] = abi.encode((realWord & ~(uint256(0xff) << 240)), realApp, realWorkflow); // stage == None (0)
        badReturns[9] = abi.encode((realWord & ~(uint256(0xff) << 240)) | (uint256(4) << 240), realApp, realWorkflow); // stage out of range
        badReturns[10] = abi.encode(badInvertedTxWord, realApp, realWorkflow); // lastTransitionId < firstTransitionId

        for (uint256 i = 0; i < badReturns.length; ++i) {
            vm.mockCall(address(kernel), fetchCall, badReturns[i]);
            _assertBatchReadFailureBehavior(s, t, flakyLeaf, sibs, otherDa, otherEpochs, otherAuth, otherSig, expectedReadErr);
            vm.clearMockedCalls();
        }

        // 3. Confirmed UnknownReference(id) remains a verified negative (not a read failure).
        uint64 missingStateId = 999_999;
        require(!batchExt.isAssessmentCurrent(missingStateId, 1), "confirmed UnknownReference must return false");
        SlotSpec memory missingOriginSlot =
            _defaultSlot(keccak256("ob-missing-origin"), keccak256("eff-missing-origin"), missingStateId, 1);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        _expectSingleSlotViolation(5404, missingOriginSlot, uint8(AVACommitmentRuleLib.RefusalCode.ASSESSMENT_INVALID));
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        _settleSingleSlot(5404, missingOriginSlot);
        (,,,,,,,,, uint256 maskMissing,,,,,) = batchExt.batches(5404);
        require(maskMissing == 1, "confirmed missing origin under at_selection sets noticeMask");
        uint256 matMissing = batchExt.materializeLeaf(5404, 0, _buildLeaf(missingOriginSlot, true, 0), sibs);
        require(
            kernel.DEPENDENCIES().getDependencies(kernel.getRecognisedStateReference(matMissing).governedObjectId).length
                == 0,
            "confirmed missing origin materializes unpinned for review"
        );

        // 4. After read recovery: live leaf materializes once with origin dependency pinned,
        //    selection-time settlement records noticeMask == 0, and subsequent downgrade invalidates BOTH leaves equally.
        require(batchExt.isAssessmentCurrent(s, t), "recovered live origin must be current");
        uint256 recoveredStateId = batchExt.materializeLeaf(5402, 0, flakyLeaf, sibs);
        uint256 o2 = kernel.getRecognisedStateReference(recoveredStateId).governedObjectId;
        AVACoreTypes.SourceOccurrence[] memory deps2 = kernel.DEPENDENCIES().getDependencies(o2);
        require(
            deps2.length == 1 && deps2[0].recognisedStateId == s && deps2[0].transitionId == t,
            "recovered leaf must pin exact origin"
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.AlreadyMaterialized.selector,
                batchExt.leafKeyFor(5402, 0),
                recoveredStateId
            )
        );
        batchExt.materializeLeaf(5402, 0, flakyLeaf, sibs);

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        batchExt.settleBatch(5403, otherDa, otherEpochs, otherAuth, otherSig);
        (,,,,,,,,, uint256 maskRecovered,,,,,) = batchExt.batches(5403);
        require(maskRecovered == 0, "recovered live origin must not set spurious noticeMask");

        _downgradeVestedState(s, t, requestPackageId, APP, _authority(ROLE_VERIFIER));
        require(!kernel.DEPENDENCIES().dependenciesCurrent(o1), "downgrade must invalidate healthy leaf");
        require(!kernel.DEPENDENCIES().dependenciesCurrent(o2), "downgrade must invalidate recovered leaf equally");
    }

    function _assertBatchReadFailureBehavior(
        uint64 s,
        uint64 t,
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory flakyLeaf,
        bytes32[] memory sibs,
        bytes memory otherDa,
        uint64[] memory otherEpochs,
        AVABatchCommitmentExtension.BatchAuth memory otherAuth,
        bytes memory otherSig,
        bytes memory expectedReadErr
    ) private {
        vm.expectRevert(expectedReadErr);
        batchExt.isAssessmentCurrent(s, t);

        vm.expectRevert(expectedReadErr);
        batchExt.materializeLeaf(5402, 0, flakyLeaf, sibs);
        require(batchExt.materializedStateId(batchExt.leafKeyFor(5402, 0)) == 0, "read failure must not persist unpinned leaf");

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        vm.expectRevert(expectedReadErr);
        batchExt.settleBatch(5403, otherDa, otherEpochs, otherAuth, otherSig);

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        vm.expectRevert(expectedReadErr);
        batchExt.settleBatch(5403, otherDa, otherEpochs, otherAuth, otherSig);
        (,,,,,,,,, uint256 maskUnsettled, uint40 minDueUnsettled, uint64 settledAtUnsettled,,,) = batchExt.batches(5403);
        require(maskUnsettled == 0 && minDueUnsettled == 0 && settledAtUnsettled == 0, "failed batch must not settle");
    }

    function testMinimalRuleProbesAndSwitchApprovalRuleContinuation() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("rule.origin.1");

        // Verify all 12 (approvalRule, assessmentRule, requireActiveSubjectOnS) configs have distinct hashes.
        bytes32[] memory hashes = new bytes32[](12);
        uint256 idx;
        for (uint8 a = 0; a <= 2; ++a) {
            for (uint8 assess = 0; assess <= 1; ++assess) {
                for (uint8 reqS = 0; reqS <= 1; ++reqS) {
                    bytes32 h = AVACommitmentRuleLib.ruleConfigHash(
                        AVACommitmentRuleLib.RuleConfig(a, assess, reqS == 1)
                    );
                    for (uint256 j = 0; j < idx; ++j) {
                        require(hashes[j] != h, "duplicate ruleConfigHash");
                    }
                    hashes[idx++] = h;
                }
            }
        }

        // Probe 1 & 2: Live Core revocation (L refuses code 9; S permits) & restore (U refuses code 10; L permits).
        authorityMatrix.setPermission(APP, ROLE_ACTOR, ACTION_FULFILL, false); // epoch 0 -> 1, allowed = false

        // Under L (approvalRule=1): revoked authority reverts RuleViolation(0, 9).
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_LIVE, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        _expectSingleSlotViolation(
            200,
            _defaultSlot(keccak256("probe.revoked.L"), keccak256("eff.1"), originStateId, originTxId),
            uint8(AVACommitmentRuleLib.RefusalCode.AUTHORITY_REVOKED)
        );

        // Under S (approvalRule=0, requireActiveSubjectOnS=false): revoked authority PERMITS.
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        _settleSingleSlot(201, _defaultSlot(keccak256("probe.revoked.S"), keccak256("eff.2"), originStateId, originTxId));

        // Restore permission: allowed=true, revocationEpoch=1 (while slot recorded selection epoch=0).
        authorityMatrix.setPermission(APP, ROLE_ACTOR, ACTION_FULFILL, true);

        // Under U (approvalRule=2): restored authority reverts RuleViolation(0, 10) (AUTHORITY_INTERRUPTED).
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_UNINTERRUPTED, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        _expectSingleSlotViolation(
            202,
            _defaultSlot(keccak256("probe.restored.U"), keccak256("eff.3"), originStateId, originTxId),
            uint8(AVACommitmentRuleLib.RefusalCode.AUTHORITY_INTERRUPTED)
        );

        // Under L: restored authority PERMITS!
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_LIVE, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        _settleSingleSlot(203, _defaultSlot(keccak256("probe.restored.L"), keccak256("eff.4"), originStateId, originTxId));

        // Probe 3: switchApprovalRule continuation: L(flag=true) -> S retains requireActiveSubjectOnS=true!
        // Deactivate ACTOR_ADDR's subject in Core AVAIdentityRegistry.
        identityRegistry.deactivateSubject(SUBJ_ACTOR);

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_LIVE, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, true);
        batchExt.switchApprovalRule(AVACommitmentRuleLib.RULE_STANDING);
        (uint8 ap1, uint8 as1, bool req1) = batchExt.activeRule();
        require(ap1 == AVACommitmentRuleLib.RULE_STANDING && as1 == AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION && req1, "flag=true lost on switch");
        _expectSingleSlotViolation(
            204,
            _defaultSlot(keccak256("probe.switch.strict"), keccak256("eff.5"), originStateId, originTxId),
            uint8(AVACommitmentRuleLib.RefusalCode.SUBJECT_INACTIVE)
        );

        // Contrast: L(flag=false) -> S retains requireActiveSubjectOnS=false and PERMITS!
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_LIVE, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        batchExt.switchApprovalRule(AVACommitmentRuleLib.RULE_STANDING);
        (uint8 ap2, uint8 as2, bool req2) = batchExt.activeRule();
        require(ap2 == AVACommitmentRuleLib.RULE_STANDING && as2 == AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION && !req2, "flag=false mismatch");

        // Verify BatchSettled event emits requireActiveSubjectOnS.
        vm.recordLogs();
        _settleSingleSlot(205, _defaultSlot(keccak256("probe.switch.pure"), keccak256("eff.6"), originStateId, originTxId));
        CommitmentTestVm.Log[] memory logs = vm.getRecordedLogs();
        bool foundBatchSettled;
        bytes32 expectedTopic = keccak256(
            "BatchSettled(uint256,uint8,uint8,bool,bytes32,bytes32,bytes32,uint256,uint40,uint16,uint16,uint8,uint64,address,bytes32)"
        );
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(batchExt) && logs[i].topics[0] == expectedTopic) {
                (uint8 evApp, uint8 evAssess, bool evReqOnS, bytes32 evCfgHash,,,,,,,,,) = abi.decode(
                    logs[i].data,
                    (uint8, uint8, bool, bytes32, bytes32, bytes32, uint256, uint40, uint16, uint16, uint8, uint64, bytes32)
                );
                require(evApp == 0 && evAssess == 0 && !evReqOnS, "BatchSettled rule fields mismatch");
                require(
                    evCfgHash
                        == AVACommitmentRuleLib.ruleConfigHash(AVACommitmentRuleLib.RuleConfig(0, 0, false)),
                    "BatchSettled ruleConfigHash mismatch"
                );
                foundBatchSettled = true;
            }
        }
        require(foundBatchSettled, "BatchSettled event not emitted");

        // Probe 4: Assessment AtExecution vs AtSelection after Core Kernel downgrade + notice auto-materialization.
        noticeExt.setNoticeWindow(500);
        vm.warp(1_100);
        _downgradeVestedState(originStateId, originTxId, requestPackageId, APP, _authority(ROLE_VERIFIER));

        // Under AtExecution: downgraded origin state reverts RuleViolation(0, 11) (ASSESSMENT_INVALID).
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        _expectSingleSlotViolation(
            206,
            _defaultSlot(keccak256("probe.assess.exec"), keccak256("eff.7"), originStateId, originTxId),
            uint8(AVACommitmentRuleLib.RefusalCode.ASSESSMENT_INVALID)
        );

        // Under AtSelection: settles with noticeMask bit 0 set AND auto-materializes durable notice in noticeExt!
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        bytes32 obNotice = keccak256("probe.assess.select");
        _settleSingleSlot(207, _defaultSlot(obNotice, keccak256("eff.8"), originStateId, originTxId));
        (,,,,,,,,, uint256 noticeMask207,,,,,) = batchExt.batches(207);
        require((noticeMask207 & 1) == 1, "noticeMask bit 0 must be set");
        (bool nExists, bool nOwed, bool nClosed,,,, uint48 nTrig, uint48 nDue,,,) =
            noticeExt.getNoticeState(obNotice, 1_150);
        require(nExists && nOwed && !nClosed && nTrig == 1_100 && nDue == 1_600, "auto-materialized notice mismatch");
    }

    // -------------------------------------------------------------------------
    // 5. Temporal Bounds, Batch Semantics, Stays, Cancellations, Proofs & Materialization
    // -------------------------------------------------------------------------

    function testStrictTemporalBoundsEnforcement() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("temporal.origin");
        vm.warp(6);

        require(!AVACommitmentRuleLib.isValidTemporalBounds(0, 10), "selectedAt=0 must be invalid");
        require(!AVACommitmentRuleLib.isValidTemporalBounds(5, 0), "dueTick=0 must be invalid");
        require(!AVACommitmentRuleLib.isValidTemporalBounds(11, 10), "selectedAt>dueTick must be invalid");
        require(AVACommitmentRuleLib.isValidTemporalBounds(5, 10), "0<5<=10 must be valid");

        // selectedAt = 0, dueTick = 10, now = 6 -> RuleViolation(0, 12) (INVALID_FORMATION).
        SlotSpec memory zeroSel = _defaultSlot(keccak256("temp.zero.sel"), keccak256("eff.t1"), originStateId, originTxId);
        zeroSel.selectedAt = 0;
        zeroSel.dueTick = 10;
        _expectSingleSlotViolation(300, zeroSel, uint8(AVACommitmentRuleLib.RefusalCode.INVALID_FORMATION));

        // dueTick = 0, now = 6 -> RuleViolation(0, 5) (EXPIRED).
        SlotSpec memory zeroDue = _defaultSlot(keccak256("temp.zero.due"), keccak256("eff.t2"), originStateId, originTxId);
        zeroDue.selectedAt = 5;
        zeroDue.dueTick = 0;
        _expectSingleSlotViolation(301, zeroDue, uint8(AVACommitmentRuleLib.RefusalCode.EXPIRED));

        // Valid positive bounds selectedAt = 5, dueTick = 10, now = 6 -> settles cleanly.
        SlotSpec memory validSlot = _defaultSlot(keccak256("temp.valid"), keccak256("eff.t3"), originStateId, originTxId);
        validSlot.selectedAt = 5;
        validSlot.dueTick = 10;
        _settleSingleSlot(302, validSlot);
    }

    function testBatchDuplicatesEmptyAndPriorityOrdering() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("batch.origin");

        // 1. Duplicate enabled obligationId in one batch -> RuleViolation(1, 2) (CONSUMED).
        bytes32 dupOb = keccak256("batch.dup.ob");
        SlotSpec[] memory dupSlots = new SlotSpec[](2);
        dupSlots[0] = _defaultSlot(dupOb, keccak256("eff.d1"), originStateId, originTxId);
        dupSlots[1] = _defaultSlot(dupOb, keccak256("eff.d2"), originStateId, originTxId);
        bytes memory dupDa = _encodeDa(dupSlots);
        uint64[] memory dupEpochs = _twoEpochs(0, 0);
        (AVABatchCommitmentExtension.BatchAuth memory dupAuth, bytes memory dupSig) = _signBatch(400, dupDa, dupEpochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(1),
                uint8(AVACommitmentRuleLib.RefusalCode.CONSUMED)
            )
        );
        batchExt.settleBatch(400, dupDa, dupEpochs, dupAuth, dupSig);

        // 2. All-disabled batch -> RuleViolation(2, 15) (EMPTY_BATCH).
        SlotSpec[] memory emptySlots = new SlotSpec[](2);
        emptySlots[0] = _defaultSlot(keccak256("empty.0"), keccak256("eff.e0"), originStateId, originTxId);
        emptySlots[0].formFlags = 0x0E; // bit0 (enabled) = 0
        emptySlots[1] = _defaultSlot(keccak256("empty.1"), keccak256("eff.e1"), originStateId, originTxId);
        emptySlots[1].formFlags = 0x0E;
        bytes memory emptyDa = _encodeDa(emptySlots);
        (AVABatchCommitmentExtension.BatchAuth memory emptyAuth, bytes memory emptySig) =
            _signBatch(401, emptyDa, dupEpochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(2),
                uint8(AVACommitmentRuleLib.RefusalCode.EMPTY_BATCH)
            )
        );
        batchExt.settleBatch(401, emptyDa, dupEpochs, emptyAuth, emptySig);

        // 3. Two distinct enabled obligations settle cleanly in one batch.
        bytes32 obA = keccak256("batch.distinct.A");
        bytes32 obB = keccak256("batch.distinct.B");
        SlotSpec[] memory pairSlots = new SlotSpec[](2);
        pairSlots[0] = _defaultSlot(obA, keccak256("eff.pA"), originStateId, originTxId);
        pairSlots[1] = _defaultSlot(obB, keccak256("eff.pB"), originStateId, originTxId);
        bytes memory pairDa = _encodeDa(pairSlots);
        (AVABatchCommitmentExtension.BatchAuth memory pairAuth, bytes memory pairSig) = _signBatch(402, pairDa, dupEpochs);
        batchExt.settleBatch(402, pairDa, dupEpochs, pairAuth, pairSig);
        (,,,,,,,,,,,, uint16 active402,, uint8 depth402) = batchExt.batches(402);
        require(active402 == 2 && depth402 == 1, "pair batch stats");

        // 4. First failing enabled slot wins: slot 0 = STAY_ACTIVE (6), slot 1 = CONSUMED (2) -> (0, 6)!
        bytes32 stayedOb = keccak256("batch.stayed.0");
        vm.prank(RESOLVER_ADDR);
        batchExt.imposeObligationStay(stayedOb, keccak256("stay.priority"), keccak256("reason.stay"));
        SlotSpec[] memory prioSlots = new SlotSpec[](2);
        prioSlots[0] = _defaultSlot(stayedOb, keccak256("eff.pr0"), originStateId, originTxId);
        prioSlots[1] = _defaultSlot(obA, keccak256("eff.pr1"), originStateId, originTxId); // already consumed in 402
        bytes memory prioDa = _encodeDa(prioSlots);
        (AVABatchCommitmentExtension.BatchAuth memory prioAuth, bytes memory prioSig) = _signBatch(403, prioDa, dupEpochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.STAY_ACTIVE)
            )
        );
        batchExt.settleBatch(403, prioDa, dupEpochs, prioAuth, prioSig);
    }

    function testLaminarStaysCancellationProofVerificationAndMaterialization() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("laminar.origin");

        bytes32 ob1 = keccak256("laminar.ob.1");
        bytes32 ob2 = keccak256("laminar.ob.2");
        bytes32 eff1 = keccak256("laminar.eff.1");
        bytes32 eff2 = keccak256("laminar.eff.2");

        SlotSpec memory s1 = _defaultSlot(ob1, eff1, originStateId, originTxId);
        SlotSpec memory s2 = _defaultSlot(ob2, eff2, originStateId, originTxId);

        // Enclosing scope stay blocks both obligations.
        vm.prank(RESOLVER_ADDR);
        batchExt.imposeStay(s1.enclosingScope, keccak256("stay.enclosing"), keccak256("reason.enc"));
        _expectSingleSlotViolation(500, s1, uint8(AVACommitmentRuleLib.RefusalCode.STAY_ACTIVE));
        vm.prank(RESOLVER_ADDR);
        batchExt.liftStay(s1.enclosingScope, keccak256("stay.enclosing"));

        // Two independent stays on caseScope require lifting both before unblocking.
        vm.prank(RESOLVER_ADDR);
        batchExt.imposeStay(s1.caseScope, keccak256("stay.case.1"), keccak256("reason.c1"));
        vm.prank(RESOLVER_ADDR);
        batchExt.imposeStay(s1.caseScope, keccak256("stay.case.2"), keccak256("reason.c2"));
        vm.prank(RESOLVER_ADDR);
        batchExt.liftStay(s1.caseScope, keccak256("stay.case.1"));
        _expectSingleSlotViolation(500, s1, uint8(AVACommitmentRuleLib.RefusalCode.STAY_ACTIVE));
        vm.prank(RESOLVER_ADDR);
        batchExt.liftStay(s1.caseScope, keccak256("stay.case.2"));

        // Obligation stay on ob1 blocks ob1; cancelling ob2 blocks ob2 (CANCELLED=3).
        vm.prank(RESOLVER_ADDR);
        batchExt.imposeObligationStay(ob1, keccak256("stay.ob1"), keccak256("reason.ob1"));
        _expectSingleSlotViolation(501, s1, uint8(AVACommitmentRuleLib.RefusalCode.STAY_ACTIVE));

        // Cancel ob2 -> CANCELLED (3); also verify cancelScope on an isolated scope -> CANCELLED (3).
        vm.prank(RESOLVER_ADDR);
        batchExt.cancelObligation(ob2, keccak256("reason.cancel"));
        _expectSingleSlotViolation(502, s2, uint8(AVACommitmentRuleLib.RefusalCode.CANCELLED));

        SlotSpec memory sCancelledScope = _defaultSlot(keccak256("laminar.ob.sc"), keccak256("laminar.eff.sc"), originStateId, originTxId);
        sCancelledScope.caseScope = keccak256("laminar.scope.cancelled");
        vm.prank(RESOLVER_ADDR);
        batchExt.cancelScope(sCancelledScope.caseScope, keccak256("reason.cancel.scope"));
        _expectSingleSlotViolation(502, sCancelledScope, uint8(AVACommitmentRuleLib.RefusalCode.CANCELLED));

        // Lift ob1 stay, set challenge window = 600s, settle batch 503 with 2 leaves (s1 + s3).
        vm.prank(RESOLVER_ADDR);
        batchExt.liftObligationStay(ob1, keccak256("stay.ob1"));
        batchExt.setChallengeWindow(600);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_LIVE, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, true);

        bytes32 ob3 = keccak256("laminar.ob.3");
        bytes32 eff3 = keccak256("laminar.eff.3");
        SlotSpec memory s3 = _defaultSlot(ob3, eff3, originStateId, originTxId);

        SlotSpec[] memory pair = new SlotSpec[](2);
        pair[0] = s1;
        pair[1] = s3;
        bytes memory da = _encodeDa(pair);
        uint64[] memory epochs = _twoEpochs(0, 0);
        (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig) = _signBatch(503, da, epochs);
        batchExt.settleBatch(503, da, epochs, auth, sig);

        // Verify batchRuleConfig snapshot.
        (uint8 ap, uint8 as_, bool reqS, uint64 cw, bytes32 cfgHash) = batchExt.batchRuleConfig(503);
        require(
            ap == AVACommitmentRuleLib.RULE_LIVE && as_ == AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION && reqS
                && cw == 600
                && cfgHash == AVACommitmentRuleLib.ruleConfigHash(AVACommitmentRuleLib.RuleConfig(1, 1, true)),
            "batchRuleConfig mismatch"
        );

        // Construct leaf 0 and sibling (leaf 1 hash) and verify proof.
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leaf0 = _buildLeaf(s1, false, 0);
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leaf1 = _buildLeaf(s3, false, 0);
        bytes32[] memory sib0 = new bytes32[](1);
        sib0[0] = _leafHash(leaf1);

        require(batchExt.verifyLeafProof(503, 0, leaf0, sib0), "valid leaf proof must verify");

        // Tampered handoffEpoch fails verifyLeafProof (construct separate copy so leaf0 is not aliased).
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory badLeaf = _buildLeaf(s1, false, 1);
        require(!batchExt.verifyLeafProof(503, 0, badLeaf, sib0), "tampered handoffEpoch must fail proof");

        // Materialize leaf 0 into unmodified Core AVAGovernanceKernel within challenge window!
        uint256 stateId = batchExt.materializeLeaf(503, 0, leaf0, sib0);
        AVAGovernanceKernel.RecognisedStateReference memory stateRef = kernel.getRecognisedStateReference(stateId);
        require(
            stateRef.appId == APP && stateRef.status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "materialized state must be Challengeable in Core"
        );

        // Duplicate materialization reverts AlreadyMaterialized.
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.AlreadyMaterialized.selector, batchExt.leafKeyFor(503, 0), stateId
            )
        );
        batchExt.materializeLeaf(503, 0, leaf0, sib0);

        // After challengeWindow expires, materializing leaf 1 reverts ChallengeWindowExpired!
        bytes32[] memory sib1 = new bytes32[](1);
        sib1[0] = _leafHash(leaf0);
        vm.warp(block.timestamp + 601);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.ChallengeWindowExpired.selector,
                uint256(503),
                uint64(1_600),
                uint64(1_601)
            )
        );
        batchExt.materializeLeaf(503, 1, leaf1, sib1);

        // Verify AVABatchCommitmentExtension also deploys cleanly with optional noticeExtension_ = address(0).
        AVABatchCommitmentExtension batchNoNotice = new AVABatchCommitmentExtension(
            kernel,
            trackGuard,
            AVANoticeObligationExtension(address(0)),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        require(address(batchNoNotice.NOTICE_EXTENSION()) == address(0), "optional notice ext must allow zero");
    }

    // -------------------------------------------------------------------------
    // 6. Admin Rotation Revocation Across All 3 Extensions & Auth-Before-Consumed Ordering
    // -------------------------------------------------------------------------

    function testAdminRotationRevokesOldAdminAcrossAllThreeExtensions() public {
        address appAdminA = address(0xA101);
        address appAdminB = address(0xA102);
        address newRootAdmin = address(0xA103);

        // 1. Hand over APP applicationAdmin from deployer to appAdminA.
        applicationRegistry.proposeApplicationAdmin(APP, appAdminA);
        vm.prank(appAdminA);
        applicationRegistry.acceptApplicationAdmin(APP);

        // appAdminA can manage all 3 extensions.
        vm.startPrank(appAdminA);
        noticeExt.setNoticeWindow(120);
        trackGuard.setProducer(address(0xD001), true);
        batchExt.setChallengeWindow(120);
        vm.stopPrank();
        require(noticeExt.activeNoticeWindow() == 120, "appAdminA notice window");
        require(trackGuard.producers(address(0xD001)), "appAdminA producer");
        require(batchExt.activeChallengeWindow() == 120, "appAdminA challenge window");

        // 2. Rotate APP applicationAdmin from appAdminA -> appAdminB in AVAApplicationRegistry.
        vm.prank(appAdminA);
        applicationRegistry.proposeApplicationAdmin(APP, appAdminB);
        vm.prank(appAdminB);
        applicationRegistry.acceptApplicationAdmin(APP);

        // appAdminA is IMMEDIATELY revoked across all 3 extensions!
        vm.prank(appAdminA);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NotAuthorisedAdmin.selector, appAdminA));
        noticeExt.setNoticeWindow(240);

        vm.prank(appAdminA);
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.NotAuthorisedAdmin.selector, appAdminA));
        trackGuard.setProducer(address(0xD002), true);

        vm.prank(appAdminA);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.NotAuthorisedAdmin.selector, appAdminA));
        batchExt.setChallengeWindow(240);

        // appAdminB is IMMEDIATELY empowered across all 3 extensions!
        vm.startPrank(appAdminB);
        noticeExt.setNoticeWindow(240);
        trackGuard.setProducer(address(0xD002), true);
        batchExt.setChallengeWindow(240);
        vm.stopPrank();
        require(noticeExt.activeNoticeWindow() == 240, "appAdminB notice window");
        require(trackGuard.producers(address(0xD002)), "appAdminB producer");
        require(batchExt.activeChallengeWindow() == 240, "appAdminB challenge window");

        // 3. Revoking applicationAdmin(APP) immediately revokes appAdminB across all 3 extensions.
        applicationRegistry.revokeApplicationAdmin(APP);
        vm.prank(appAdminB);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NotAuthorisedAdmin.selector, appAdminB));
        noticeExt.setNoticeWindow(360);
        vm.prank(appAdminB);
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.NotAuthorisedAdmin.selector, appAdminB));
        trackGuard.setProducer(address(0xD003), true);
        vm.prank(appAdminB);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.NotAuthorisedAdmin.selector, appAdminB));
        batchExt.setChallengeWindow(360);

        // 4. Rotating root ADMIN away from original deployer revokes deployer (no non-revocable immutable ADMIN!).
        applicationRegistry.proposeAdmin(newRootAdmin);
        vm.prank(newRootAdmin);
        applicationRegistry.acceptAdmin();

        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NotAuthorisedAdmin.selector, address(this)));
        noticeExt.setNoticeWindow(480);
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.NotAuthorisedAdmin.selector, address(this)));
        trackGuard.setProducer(address(0xD004), true);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.NotAuthorisedAdmin.selector, address(this)));
        batchExt.setChallengeWindow(480);

        vm.startPrank(newRootAdmin);
        noticeExt.setNoticeWindow(480);
        trackGuard.setProducer(address(0xD004), true);
        batchExt.setChallengeWindow(480);
        vm.stopPrank();
        require(noticeExt.activeNoticeWindow() == 480, "newRootAdmin notice window");
        require(trackGuard.producers(address(0xD004)), "newRootAdmin producer");
        require(batchExt.activeChallengeWindow() == 480, "newRootAdmin challenge window");

        // 5. Auth check precedes consumed/produced check in imposeObligationStay (consistent with cancelObligation).
        bytes32 producedOb = keccak256("admin.rotation.produced.ob");
        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(producedOb, keccak256("admin.rotation.effect"), uint48(block.timestamp));

        vm.prank(OUTSIDER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.NotAuthorisedStayActor.selector, OUTSIDER_ADDR));
        batchExt.imposeObligationStay(producedOb, keccak256("stay.unauth"), keccak256("reason.unauth"));

        vm.prank(RESOLVER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.ObligationAlreadyConsumed.selector, producedOb));
        batchExt.imposeObligationStay(producedOb, keccak256("stay.auth"), keccak256("reason.auth"));
    }

    // -------------------------------------------------------------------------
    // 7. Notice Policy Window History, Multi-Transition Trigger, Recipient, Overflow & Zero-Origin
    // -------------------------------------------------------------------------

    function testNoticeOriginalPolicyWindowAndMultiTransitionTriggerRecovery() public {
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);

        // t=1: configure window=2 (verify same-timestamp tail update keeps 1 revision).
        vm.warp(1);
        noticeExt.setNoticeWindow(99);
        noticeExt.setNoticeWindow(2);
        require(noticeExt.noticeWindowRevisionCount() == 1, "same-timestamp update must replace tail");
        (uint48 wAt1, bool cfgAt1) = noticeExt.noticeWindowAt(1);
        require(wAt1 == 2 && cfgAt1, "window at t=1 must be 2");

        // t=2: form and vest two origin states.
        vm.warp(2);
        (uint64 state1, uint64 originTx1) = _createVestedOrigin("p1.window.origin.1");
        (uint64 state2, uint64 originTx2) = _createVestedOrigin("p1.multi.origin.2");

        // t=4: narrow both states (Vested -> Downgraded). Crash occurs before notice is recorded.
        vm.warp(4);
        _downgradeVestedState(state1, originTx1, requestPackageId, APP, _authority(ROLE_VERIFIER));
        uint256 triggerTx1 = kernel.getRecognisedStateReference(state1).lastTransitionId;
        _downgradeVestedState(state2, originTx2, requestPackageId, APP, _authority(ROLE_VERIFIER));
        uint256 triggerTx2 = kernel.getRecognisedStateReference(state2).lastTransitionId;

        // t=5: policy window changes from 2 -> 3.
        vm.warp(5);
        noticeExt.setNoticeWindow(3);
        require(noticeExt.noticeWindowRevisionCount() == 2, "new timestamp must append revision");
        require(noticeExt.activeNoticeWindow() == 3, "activeNoticeWindow must track latest");
        (uint48 wAt4, bool cfgAt4) = noticeExt.noticeWindowAt(4);
        (uint48 wAt5, bool cfgAt5) = noticeExt.noticeWindowAt(5);
        require(wAt4 == 2 && cfgAt4 && wAt5 == 3 && cfgAt5, "historical noticeWindowAt lookup mismatch");

        // t=7: second post-origin transition on state2 (Downgraded -> Restored).
        vm.warp(7);
        _restoreDowngradedState(state2, triggerTx2, requestPackageId, APP, _authority(ROLE_VERIFIER));
        uint256 laterTx2 = kernel.getRecognisedStateReference(state2).lastTransitionId;
        require(laterTx2 > triggerTx2, "restoration must advance transition id");

        // t=9: recover state1 -> MUST recover original triggeredAt=4, dueAt=6 (NOT 7 from window=3!).
        vm.warp(9);
        bytes32 ob1 = keccak256("p1.window.ob.1");
        (
            uint8 st1,
            bool t1,
            bool r1,
            bool wc1,
            bool o1,
            bool c1,
            bool d1,
            bool ot1,
            uint48 trigAt1,
            uint48 dueAt1,
            ,
        ) = noticeExt.deriveNoticeFromKernel(ob1, state1, originTx1, 9);
        require(
            st1 == noticeExt.DERIVATION_TRIGGERED() && t1 && !r1 && wc1 && o1 && !c1 && !d1 && !ot1,
            "state1 derived flags mismatch"
        );
        require(trigAt1 == 4 && dueAt1 == 6, "state1 must recover original dueAt=6 not 7");

        bytes32 recip1 = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(ob1, state1, originTx1, recip1);
        (uint64 ps1, uint64 pt1, uint64 ptrig1, bytes32 pr1) = noticeExt.noticeProvenance(ob1);
        require(ps1 == state1 && pt1 == originTx1 && ptrig1 == triggerTx1 && pr1 == recip1, "state1 provenance");

        // t=9: recover state2 -> MUST identify original narrowing trigger at t=4 (dueAt=6), NOT later transition at t=7!
        bytes32 ob2 = keccak256("p1.multi.ob.2");
        (uint8 st2, bool t2,, bool wc2,,,,, uint48 trigAt2, uint48 dueAt2,,) =
            noticeExt.deriveNoticeFromKernel(ob2, state2, originTx2, 9);
        require(
            st2 == noticeExt.DERIVATION_TRIGGERED() && t2 && wc2 && trigAt2 == 4 && dueAt2 == 6,
            "multi-transition deriveFromKernel shifted trigger"
        );

        // Explicit deriveNoticeForTransition with later transition (t=7) MUST reject!
        (uint8 badSt, bool badT,,,,,,,,,,) = noticeExt.deriveNoticeForTransition(ob2, state2, originTx2, laterTx2, 9);
        require(badSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !badT, "later post-narrowing transition must be rejected");
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotTriggered.selector, ob2));
        noticeExt.materializeNoticeForTransition(ob2, state2, originTx2, laterTx2, recip1);

        // Explicit deriveNoticeForTransition & materializeNoticeForTransition with exact triggerTx2 succeeds.
        (uint8 okSt, bool okT,, bool okWc,,,,, uint48 okTrigAt, uint48 okDueAt,,) =
            noticeExt.deriveNoticeForTransition(ob2, state2, originTx2, triggerTx2, 9);
        require(
            okSt == noticeExt.DERIVATION_TRIGGERED() && okT && okWc && okTrigAt == 4 && okDueAt == 6,
            "explicit trigger derivation mismatch"
        );

        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeForTransition(ob2, state2, originTx2, triggerTx2, recip1);
        (uint64 ps2, uint64 pt2, uint64 ptrig2, bytes32 pr2) = noticeExt.noticeProvenance(ob2);
        require(ps2 == state2 && pt2 == originTx2 && ptrig2 == triggerTx2 && pr2 == recip1, "state2 provenance");
    }

    function testNoticeCanonicalRecipientPreservationOverflowAndZeroOrigin() public {
        // 1. Canonical non-zero recipientHash auto-materialized by batch commitment, distinct triggers, & role succession.
        noticeExt.setNoticeWindow(500);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);

        (uint64 stateA, uint64 txA) = _createVestedOrigin("p1.recip.origin.A");
        (uint64 stateB, uint64 txB) = _createVestedOrigin("p1.recip.origin.B");
        (uint64 stateC, uint64 txC) = _createVestedOrigin("p1.recip.origin.C");

        vm.warp(1_100);
        _downgradeVestedState(stateA, txA, requestPackageId, APP, _authority(ROLE_VERIFIER));
        uint256 trigTxA = kernel.getRecognisedStateReference(stateA).lastTransitionId;

        vm.warp(1_200);
        _downgradeVestedState(stateB, txB, requestPackageId, APP, _authority(ROLE_VERIFIER));
        uint256 trigTxB = kernel.getRecognisedStateReference(stateB).lastTransitionId;

        vm.warp(1_250);
        _downgradeVestedState(stateC, txC, requestPackageId, APP, _authority(ROLE_VERIFIER));

        bytes32 expectedRecip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);
        require(
            expectedRecip == keccak256(abi.encode("ava.commitment.recipient.v1", SUBJ_ACTOR, ACTOR_ADDR)),
            "deriveRecipientHash formula mismatch"
        );
        require(expectedRecip != bytes32(0), "canonical recipientHash must be non-zero");

        bytes32 obA = keccak256("p1.recip.ob.A");
        bytes32 obB = keccak256("p1.recip.ob.B");
        _settleSingleSlot(650, _defaultSlot(obA, keccak256("p1.recip.eff.A"), stateA, txA));
        _settleSingleSlot(651, _defaultSlot(obB, keccak256("p1.recip.eff.B"), stateB, txB));

        (,, uint64 provTrigA, bytes32 provRecipA) = noticeExt.noticeProvenance(obA);
        (,, uint64 provTrigB, bytes32 provRecipB) = noticeExt.noticeProvenance(obB);
        require(provRecipA == expectedRecip && provRecipB == expectedRecip, "same recipient hash expected");
        require(provTrigA == trigTxA && provTrigB == trigTxB && provTrigA != provTrigB, "distinct trigger transitions");
        (,,,,,, uint48 trigAtA, uint48 dueAtA,,,) = noticeExt.getNoticeState(obA, 1_250);
        (,,,,,, uint48 trigAtB, uint48 dueAtB,,,) = noticeExt.getNoticeState(obB, 1_250);
        require(trigAtA == 1_100 && dueAtA == 1_600 && trigAtB == 1_200 && dueAtB == 1_700, "distinct trigger times");

        // Role succession: deactivate original actor subject and assign successor to ROLE_ACTOR.
        address successorActor = address(0xB104);
        bytes32 successorSubj = keccak256("ava.commitment.test.subject.actor.v2");
        identityRegistry.deactivateSubject(SUBJ_ACTOR);
        identityRegistry.assignSubject(successorActor, APP, ROLE_ACTOR, successorSubj, "test:actor-v2");

        // Settle pre-succession commitment obC pinning original (SUBJ_ACTOR, ACTOR_ADDR): preserves original recipient!
        bytes32 obC = keccak256("p1.recip.ob.C");
        _settleSingleSlot(652, _defaultSlot(obC, keccak256("p1.recip.eff.C"), stateC, txC));
        (,,, bytes32 provRecipC) = noticeExt.noticeProvenance(obC);
        require(provRecipC == expectedRecip, "original recipient must be preserved after role succession");
        require(
            provRecipC != batchExt.deriveRecipientHash(successorSubj, successorActor),
            "must not overwrite with successor"
        );

        // 2. Zero-origin consistency: originStateId == 0 or originTransitionId == 0 refused under both assessment rules.
        SlotSpec memory zeroStateSlot = _defaultSlot(keccak256("p1.zero.state"), keccak256("p1.zero.eff1"), 0, txA);
        SlotSpec memory zeroTxSlot = _defaultSlot(keccak256("p1.zero.tx"), keccak256("p1.zero.eff2"), stateA, 0);

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        _expectSingleSlotViolation(653, zeroStateSlot, uint8(AVACommitmentRuleLib.RefusalCode.INVALID_FORMATION));
        _expectSingleSlotViolation(654, zeroTxSlot, uint8(AVACommitmentRuleLib.RefusalCode.INVALID_FORMATION));

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        _expectSingleSlotViolation(655, zeroStateSlot, uint8(AVACommitmentRuleLib.RefusalCode.ASSESSMENT_INVALID));
        _expectSingleSlotViolation(656, zeroTxSlot, uint8(AVACommitmentRuleLib.RefusalCode.ASSESSMENT_INVALID));

        // 3. Overflow guard: triggeredAt + window > type(uint48).max fails closed without panic.
        (uint64 stateOvf, uint64 txOvf) = _createVestedOrigin("p1.overflow.origin");
        uint48 nearMax = type(uint48).max - 5;
        vm.warp(nearMax);
        noticeExt.setNoticeWindow(10);
        _downgradeVestedState(stateOvf, txOvf, requestPackageId, APP, _authority(ROLE_VERIFIER));

        bytes32 obOvf = keccak256("p1.overflow.ob");
        (
            uint8 ovfStatus,
            bool ovfTrig,
            bool ovfRec,
            bool ovfWinCfg,
            bool ovfOwed,
            bool ovfClosed,
            bool ovfDefer,
            bool ovfOnTime,
            uint48 ovfTrigAt,
            uint48 ovfDueAt,
            ,
        ) = noticeExt.deriveNoticeFromKernel(obOvf, stateOvf, txOvf, nearMax);
        require(
            ovfStatus == noticeExt.DERIVATION_TRIGGERED() && ovfTrig && !ovfRec && !ovfWinCfg && ovfOwed && !ovfClosed
                && !ovfDefer && !ovfOnTime,
            "overflow derive flags mismatch"
        );
        require(ovfTrigAt == nearMax && ovfDueAt == 0, "overflow must fail closed with dueAt=0");

        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(
            abi.encodeWithSelector(AVANoticeObligationExtension.InvalidNoticeBounds.selector, nearMax, uint48(0))
        );
        noticeExt.materializeNoticeFromKernel(obOvf, stateOvf, txOvf, expectedRecip);
    }

    // -------------------------------------------------------------------------
    // 8. Formal Exclusion vs Batch-Track Re-Dispatch, Excluded-Leaf Safety & External-Track Handoff
    // -------------------------------------------------------------------------

    function testFormalExclusionBatchReDispatchMaterializationSafetyAndProofHandoff() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("p2.excl.origin");

        // --- Path A: batch commitment epoch-0 -> formal exclusion -> excluded leaf blocked -> batch commitment epoch-1 succeeds & materializes ---
        bytes32 obA = keccak256("p2.excl.ob.A");
        bytes32 effA = keccak256("p2.excl.eff.A");
        SlotSpec memory specA = _defaultSlot(obA, effA, originStateId, originTxId);
        SlotSpec[] memory slotsA = new SlotSpec[](1);
        slotsA[0] = specA;
        bytes memory daA = _encodeDa(slotsA);
        uint64[] memory ep0 = _singleEpoch(0);
        uint64[] memory ep1 = _singleEpoch(1);

        // 1. Settle batch commitment batch 700 at epoch 0.
        (AVABatchCommitmentExtension.BatchAuth memory auth700, bytes memory sig700) = _signBatch(700, daA, ep0);
        batchExt.settleBatch(700, daA, ep0, auth700, sig700);
        require(batchExt.isObligationConsumed(obA) && batchExt.consumed(obA), "epoch-0 settled must be consumed");
        require(batchExt.attemptConsumed(obA, 0) && !batchExt.attemptConsumed(obA, 1), "epoch-0 attemptConsumed");

        // While STAGE_DISPATCHED, stay and cancel revert ObligationAlreadyConsumed.
        vm.prank(RESOLVER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.ObligationAlreadyConsumed.selector, obA));
        batchExt.imposeObligationStay(obA, keccak256("p2.stay.blocked"), keccak256("p2.stay.reason"));
        vm.prank(RESOLVER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.ObligationAlreadyConsumed.selector, obA));
        batchExt.cancelObligation(obA, keccak256("p2.cancel.blocked"));

        // 2. Formal exclusion resets STAGE_DISPATCHED -> STAGE_NONE and increments handoffEpoch 0 -> 1.
        vm.prank(RESOLVER_ADDR);
        trackGuard.recordFormalExclusion(obA, keccak256("p2.batchExt.epoch0.excluded"));
        require(!batchExt.isObligationConsumed(obA) && !batchExt.consumed(obA), "excluded obligation must not be sticky consumed");

        // 3. CRITICAL: Excluded epoch-0 batch commitment leaf MUST revert LeafAttemptExcluded on materializeLeaf!
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafA0 = _buildLeaf(specA, false, 0);
        bytes32[] memory emptySibs = new bytes32[](0);
        require(batchExt.verifyLeafProof(700, 0, leafA0, emptySibs), "epoch-0 proof still valid historically");
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.LeafAttemptExcluded.selector, obA, uint64(0), uint64(1)
            )
        );
        batchExt.materializeLeaf(700, 0, leafA0, emptySibs);

        // 4. Replaying an epoch-0 batch MUST revert RuleViolation(0, CONSUMED)!
        (AVABatchCommitmentExtension.BatchAuth memory auth701, bytes memory sig701) = _signBatch(701, daA, ep0);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.CONSUMED)
            )
        );
        batchExt.settleBatch(701, daA, ep0, auth701, sig701);

        // 5. While STAGE_NONE after formal exclusion, obligation stay can lawfully be imposed & lifted!
        vm.prank(RESOLVER_ADDR);
        batchExt.imposeObligationStay(obA, keccak256("p2.stay.post-excl"), keccak256("p2.stay.reason2"));
        (AVABatchCommitmentExtension.BatchAuth memory auth702, bytes memory sig702) = _signBatch(702, daA, ep1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.STAY_ACTIVE)
            )
        );
        batchExt.settleBatch(702, daA, ep1, auth702, sig702);
        vm.prank(RESOLVER_ADDR);
        batchExt.liftObligationStay(obA, keccak256("p2.stay.post-excl"));

        // 6. Fresh batch commitment batch at epoch-1 SUCCEEDS!
        batchExt.settleBatch(702, daA, ep1, auth702, sig702);
        require(batchExt.isObligationConsumed(obA) && batchExt.attemptConsumed(obA, 1), "epoch-1 settled");

        // Excluded epoch-0 leaf STILL reverts even while epoch-1 is dispatched on batch commitment!
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.LeafAttemptExcluded.selector, obA, uint64(0), uint64(1)
            )
        );
        batchExt.materializeLeaf(700, 0, leafA0, emptySibs);

        // Fresh epoch-1 leaf materializes cleanly into Core Kernel!
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafA1 = _buildLeaf(specA, false, 1);
        uint256 matStateA1 = batchExt.materializeLeaf(702, 0, leafA1, emptySibs);
        require(
            kernel.getRecognisedStateReference(matStateA1).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "epoch-1 leaf must materialize as Challengeable"
        );

        // 7. markObligationProduced seals permanently across ALL tracks.
        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(obA, effA, uint48(block.timestamp));
        require(batchExt.isObligationConsumed(obA) && trackGuard.isObligationProduced(obA), "permanently produced");
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.AlreadyProduced.selector, obA));
        proofTrack.dispatch(obA, 1);
        uint64[] memory ep2 = _singleEpoch(2);
        (AVABatchCommitmentExtension.BatchAuth memory auth703, bytes memory sig703) = _signBatch(703, daA, ep2);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.CONSUMED)
            )
        );
        batchExt.settleBatch(703, daA, ep2, auth703, sig703);

        // --- Path B: Formal exclusion -> MockProof handoff at epoch-1 SUCCEEDS, and excluded batch commitment leaf stays blocked ---
        bytes32 obB = keccak256("p2.excl.ob.B");
        bytes32 effB = keccak256("p2.excl.eff.B");
        SlotSpec memory specB = _defaultSlot(obB, effB, originStateId, originTxId);
        SlotSpec[] memory slotsB = new SlotSpec[](1);
        slotsB[0] = specB;
        bytes memory daB = _encodeDa(slotsB);
        (AVABatchCommitmentExtension.BatchAuth memory auth704, bytes memory sig704) = _signBatch(704, daB, ep0);
        batchExt.settleBatch(704, daB, ep0, auth704, sig704);

        vm.prank(RESOLVER_ADDR);
        trackGuard.recordFormalExclusion(obB, keccak256("p2.handoff.to.proof"));

        // MockProof handoff at epoch-1 succeeds!
        proofTrack.dispatch(obB, 1);
        (uint8 trackB, uint8 stageB,, uint64 epochB) = trackGuard.dispatchStates(obB);
        require(
            trackB == trackGuard.TRACK_PROOF_SETTLEMENT() && stageB == trackGuard.STAGE_DISPATCHED() && epochB == 1,
            "proof-settlement epoch-1 handoff state mismatch"
        );
        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(obB, effB, uint48(block.timestamp));

        // Excluded epoch-0 batch commitment leaf STILL reverts even after proof-settlement produced obB!
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafB0 = _buildLeaf(specB, false, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.LeafAttemptExcluded.selector, obB, uint64(0), uint64(1)
            )
        );
        batchExt.materializeLeaf(704, 0, leafB0, emptySibs);

        // --- Path C: Formal exclusion -> lawful cancellation before re-dispatch ---
        bytes32 obC = keccak256("p2.excl.ob.C");
        SlotSpec memory specC = _defaultSlot(obC, keccak256("p2.excl.eff.C"), originStateId, originTxId);
        SlotSpec[] memory slotsC = new SlotSpec[](1);
        slotsC[0] = specC;
        bytes memory daC = _encodeDa(slotsC);
        (AVABatchCommitmentExtension.BatchAuth memory auth705, bytes memory sig705) = _signBatch(705, daC, ep0);
        batchExt.settleBatch(705, daC, ep0, auth705, sig705);

        vm.prank(RESOLVER_ADDR);
        trackGuard.recordFormalExclusion(obC, keccak256("p2.cancel.after.excl"));
        vm.prank(RESOLVER_ADDR);
        batchExt.cancelObligation(obC, keccak256("p2.lawful.cancel"));

        (AVABatchCommitmentExtension.BatchAuth memory auth706, bytes memory sig706) = _signBatch(706, daC, ep1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.CANCELLED)
            )
        );
        batchExt.settleBatch(706, daC, ep1, auth706, sig706);
    }

    // -------------------------------------------------------------------------
    // 9. Notice Cycle Spoof, >64 Gap Fail-Closed, Non-Narrowing,
    //    Binary-Search Window History, & Extreme Challenge Window Overflow Safety
    // -------------------------------------------------------------------------

    function testNoticeCycleSpoofScanBoundAndNonNarrowingRejection() public {
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);

        // (a) Vested(T1) -> Downgraded(T2, t=100) -> Challengeable(T3, t=200) -> Vested(T4, t=300) -> Downgraded(T5, t=400)
        vm.warp(50);
        noticeExt.setNoticeWindow(10);
        (uint64 stateCyc, uint64 t1) = _createVestedOrigin("r2.cycle.origin");

        vm.warp(100);
        _downgradeVestedState(stateCyc, t1, requestPackageId, APP, verifierAuth);
        uint256 t2 = kernel.getRecognisedStateReference(stateCyc).lastTransitionId;

        vm.warp(200);
        _restoreToChallengeable(stateCyc, t2, requestPackageId, APP, verifierAuth);

        vm.warp(250);
        noticeExt.setNoticeWindow(99);

        vm.warp(300);
        vm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateCyc,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("r2.cycle.revest"),
                reasonURI: ""
            })
        );
        uint256 t4 = kernel.getRecognisedStateReference(stateCyc).lastTransitionId;

        vm.warp(400);
        _downgradeVestedState(stateCyc, t4, requestPackageId, APP, verifierAuth);
        uint256 t5 = kernel.getRecognisedStateReference(stateCyc).lastTransitionId;

        bytes32 obCyc = keccak256("r2.cycle.ob");
        // Spoofing later T5 MUST be rejected!
        (uint8 spoofSt, bool spoofTrig,,,,,,,,,,) = noticeExt.deriveNoticeForTransition(obCyc, stateCyc, t1, t5, 450);
        require(spoofSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !spoofTrig, "cycle spoof T5 must be rejected");
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotTriggered.selector, obCyc));
        noticeExt.materializeNoticeForTransition(obCyc, stateCyc, t1, t5, recip);

        // Authentic recovery recovers T2 (t=100, win=10 -> dueAt=110), NOT T5 (t=400, win=99)!
        (uint8 okCycSt, bool okCyc,, bool okWc,,,,, uint48 trigAtCyc, uint48 dueAtCyc,,) =
            noticeExt.deriveNoticeFromKernel(obCyc, stateCyc, t1, 450);
        require(
            okCycSt == noticeExt.DERIVATION_TRIGGERED() && okCyc && okWc && trigAtCyc == 100 && dueAtCyc == 110,
            "cycle must recover original T2 at t=100"
        );
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeForTransition(obCyc, stateCyc, t1, t2, recip);
        (,, uint64 provTrigCyc,) = noticeExt.noticeProvenance(obCyc);
        require(provTrigCyc == t2, "provenance must record original trigger T2");

        // (b) >64 UNRELATED global transitions between T1 and T2 MUST STILL resolve via per-state chain (zero cross-app DoS)!
        (uint64 stateGap, uint64 gapT1) = _createVestedOrigin("r2.gap.origin");
        // Create 22 unrelated states (22 * 3 = 66 global transitions > MAX_STATE_TRANSITION_HOPS=64).
        for (uint256 k = 0; k < 22; ++k) {
            _createStateForCommitment(keccak256(abi.encode("r2.gap.filler", k)));
        }
        vm.warp(500);
        _downgradeVestedState(stateGap, gapT1, requestPackageId, APP, verifierAuth);
        uint256 gapT2 = kernel.getRecognisedStateReference(stateGap).lastTransitionId;
        require(gapT2 - gapT1 > 64, "global gap must exceed 64 transitions");

        vm.warp(510);
        _restoreToChallengeable(stateGap, gapT2, requestPackageId, APP, verifierAuth);
        vm.warp(520);
        vm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateGap,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("r2.gap.revest"),
                reasonURI: ""
            })
        );
        uint256 gapT4 = kernel.getRecognisedStateReference(stateGap).lastTransitionId;
        vm.warp(530);
        _downgradeVestedState(stateGap, gapT4, requestPackageId, APP, verifierAuth);
        uint256 gapT5 = kernel.getRecognisedStateReference(stateGap).lastTransitionId;

        bytes32 obGap = keccak256("r2.gap.ob");
        (
            uint8 gapStatus,
            bool gapTrig,
            bool gapRec,
            bool gapWc,
            bool gapOwed,
            ,
            ,
            ,
            uint48 gapTrigAt,
            uint48 gapDueAt,
            ,
        ) = noticeExt.deriveNoticeFromKernel(obGap, stateGap, gapT1, 550);
        require(
            gapStatus == noticeExt.DERIVATION_TRIGGERED() && gapTrig && !gapRec && gapWc && gapOwed
                && gapTrigAt == 500 && gapDueAt == 599,
            "unrelated global gap > 64 must still resolve earliest narrowing T2 via per-state chain"
        );
        // Explicit T2 resolves; spoofed T5 is proven NOT_TRIGGERED (earlier narrowing T2 exists).
        (uint8 gapExpT2St, bool gapExpT2,,, bool gapExpT2Owed,,,,,,,) =
            noticeExt.deriveNoticeForTransition(obGap, stateGap, gapT1, gapT2, 550);
        (uint8 gapExpT5St, bool gapExpT5,,, bool gapExpT5Owed,,,,,,,) =
            noticeExt.deriveNoticeForTransition(obGap, stateGap, gapT1, gapT5, 550);
        require(
            gapExpT2St == noticeExt.DERIVATION_TRIGGERED() && gapExpT2 && gapExpT2Owed
                && gapExpT5St == noticeExt.DERIVATION_NOT_TRIGGERED() && !gapExpT5 && !gapExpT5Owed,
            "explicit T2 must trigger and spoofed T5 must be rejected"
        );
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(obGap, stateGap, gapT1, recip);
        (,, uint64 provGapTrig,) = noticeExt.noticeProvenance(obGap);
        require(provGapTrig == gapT2, "gap provenance must pin earliest narrowing T2");

        // (c) Non-Vested origins return DERIVATION_NOT_TRIGGERED; Vested -> Restored returns DERIVATION_UNKNOWN!
        (uint64 normState, uint64 vestTx) = _createVestedOrigin("r2.normal.vested");
        uint256 chalTx = vestTx - 1; // Challengeable transition immediately before Vested
        bytes32 obNorm = keccak256("r2.normal.ob");
        (uint8 normSt, bool normTrig,,,,,,,,,,) = noticeExt.deriveNoticeFromKernel(obNorm, normState, chalTx, 600);
        (uint8 normExpSt, bool normExpTrig,,,,,,,,,,) =
            noticeExt.deriveNoticeForTransition(obNorm, normState, chalTx, vestTx, 600);
        require(
            normSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !normTrig
                && normExpSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !normExpTrig,
            "Challengeable->Vested must not trigger notice"
        );
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotTriggered.selector, obNorm));
        noticeExt.materializeNoticeFromKernel(obNorm, normState, chalTx, recip);
        vm.prank(PRODUCER_ADDR);
        require(!noticeExt.tryMaterializeNoticeFromKernel(obNorm, normState, chalTx, recip), "tryMaterialize non-vested");

        // Challengeable <-> Frozen cycle
        uint256 frzState = _createChallengeableState(keccak256("r2.frozen.state"));
        uint256 frzOriginTx = kernel.getRecognisedStateReference(frzState).lastTransitionId;
        vm.startPrank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: frzState,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Frozen,
                reasonHash: keccak256("r2.freeze"),
                reasonURI: ""
            })
        );
        kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: frzState,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("r2.unfreeze"),
                reasonURI: ""
            })
        );
        vm.stopPrank();
        bytes32 obFrz = keccak256("r2.frozen.ob");
        (uint8 frzSt, bool frzTrig,,,,,,,,,,) = noticeExt.deriveNoticeFromKernel(obFrz, frzState, frzOriginTx, 600);
        require(
            frzSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !frzTrig,
            "Challengeable<->Frozen must not trigger notice"
        );

        // Vested -> Restored (state left Vested@originTx without narrowing) MUST return DERIVATION_UNKNOWN (three-state)!
        (uint64 restState, uint64 restOriginTx) = _createVestedOrigin("r2.vested.restored");
        _restoreDowngradedState(restState, restOriginTx, requestPackageId, APP, verifierAuth);
        uint256 restTx = kernel.getRecognisedStateReference(restState).lastTransitionId;
        bytes32 obRest = keccak256("r2.vested.restored.ob");
        (uint8 restSt, bool restTrig,,,,,,,,,,) = noticeExt.deriveNoticeFromKernel(obRest, restState, restOriginTx, 600);
        (uint8 restExpSt, bool restExpTrig,,,,,,,,,,) =
            noticeExt.deriveNoticeForTransition(obRest, restState, restOriginTx, restTx, 600);
        require(
            restSt == noticeExt.DERIVATION_UNKNOWN() && !restTrig
                && restExpSt == noticeExt.DERIVATION_NOT_TRIGGERED() && !restExpTrig,
            "Vested->Restored deriveFromKernel must be DERIVATION_UNKNOWN while explicit non-narrowing is NOT_TRIGGERED"
        );
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeDerivationUnknown.selector, obRest));
        noticeExt.materializeNoticeFromKernel(obRest, restState, restOriginTx, recip);
    }

    function testNoticeWindowBinarySearchNoOpAndMaxChallengeWindowMaterialization() public {
        // (d) Binary search across 5 causal revisions + no-op/coalescing setNoticeWindow skipping redundant pushes.
        vm.warp(10);
        uint64 txRev1 = uint64(kernel.nextTransitionId());
        noticeExt.setNoticeWindow(77);
        // Zero Kernel transitions between updates -> lossless in-place tail overwrite.
        noticeExt.setNoticeWindow(100);
        require(noticeExt.noticeWindowRevisionCount() == 1, "zero-transition overwrite must replace tail");

        _createChallengeableState(keccak256("r2.binsearch.step1"));
        vm.warp(20);
        uint64 txRev2 = uint64(kernel.nextTransitionId());
        noticeExt.setNoticeWindow(200);
        // No-op duplicate value at a later timestamp/transition MUST NOT push a redundant revision!
        _createChallengeableState(keccak256("r2.binsearch.step2"));
        vm.warp(25);
        noticeExt.setNoticeWindow(200);
        require(noticeExt.noticeWindowRevisionCount() == 2, "no-op setNoticeWindow must not append revision");

        vm.warp(30);
        uint64 txRev3 = uint64(kernel.nextTransitionId());
        noticeExt.setNoticeWindow(0);
        _createChallengeableState(keccak256("r2.binsearch.step3"));
        vm.warp(40);
        uint64 txRev4 = uint64(kernel.nextTransitionId());
        noticeExt.setNoticeWindow(400);
        _createChallengeableState(keccak256("r2.binsearch.step4"));
        vm.warp(50);
        uint64 txRev5 = uint64(kernel.nextTransitionId());
        noticeExt.setNoticeWindow(500);
        require(noticeExt.noticeWindowRevisionCount() == 5, "expected 5 distinct revisions");

        // Verify causal binary search on noticeWindowForTransition.
        (uint48 wt, bool cfgt) = noticeExt.noticeWindowForTransition(txRev1 - 1);
        require(wt == 0 && !cfgt, "before first revision tx");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev1);
        require(wt == 100 && cfgt, "exact txRev1");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev2 - 1);
        require(wt == 100 && cfgt, "just before txRev2");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev2);
        require(wt == 200 && cfgt, "exact txRev2");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev3 - 1);
        require(wt == 200 && cfgt, "just before txRev3");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev3);
        require(wt == 0 && !cfgt, "disabled txRev3");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev4 - 1);
        require(wt == 0 && !cfgt, "disabled before txRev4");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev4);
        require(wt == 400 && cfgt, "exact txRev4");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev5 - 1);
        require(wt == 400 && cfgt, "just before txRev5");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev5);
        require(wt == 500 && cfgt, "tail txRev5");
        (wt, cfgt) = noticeExt.noticeWindowForTransition(txRev5 + 100);
        require(wt == 500 && cfgt, "after tail txRev5");

        // Verify informational timestamp binary search on noticeWindowAt.
        (uint48 w, bool cfg) = noticeExt.noticeWindowAt(5);
        require(w == 0 && !cfg, "before first revision");
        (w, cfg) = noticeExt.noticeWindowAt(10);
        require(w == 100 && cfg, "exact t=10");
        (w, cfg) = noticeExt.noticeWindowAt(15);
        require(w == 100 && cfg, "mid t=15");
        (w, cfg) = noticeExt.noticeWindowAt(20);
        require(w == 200 && cfg, "exact t=20");
        (w, cfg) = noticeExt.noticeWindowAt(29);
        require(w == 200 && cfg, "mid t=29");
        (w, cfg) = noticeExt.noticeWindowAt(30);
        require(w == 0 && !cfg, "disabled t=30");
        (w, cfg) = noticeExt.noticeWindowAt(35);
        require(w == 0 && !cfg, "disabled mid t=35");
        (w, cfg) = noticeExt.noticeWindowAt(40);
        require(w == 400 && cfg, "exact t=40");
        (w, cfg) = noticeExt.noticeWindowAt(49);
        require(w == 400 && cfg, "mid t=49");
        (w, cfg) = noticeExt.noticeWindowAt(50);
        require(w == 500 && cfg, "tail t=50");
        (w, cfg) = noticeExt.noticeWindowAt(999);
        require(w == 500 && cfg, "after tail t=999");

        // (e) Extreme activeChallengeWindow = type(uint64).max must NOT panic with 0x11 in materializeLeaf!
        vm.warp(1_000);
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("r2.maxwin.origin");
        batchExt.setChallengeWindow(type(uint64).max);

        bytes32 obMax = keccak256("r2.maxwin.ob");
        SlotSpec memory specMax = _defaultSlot(obMax, keccak256("r2.maxwin.eff"), originStateId, originTxId);
        _settleSingleSlot(800, specMax);

        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafMax = _buildLeaf(specMax, false, 0);
        bytes32[] memory emptySibs = new bytes32[](0);
        uint256 matState = batchExt.materializeLeaf(800, 0, leafMax, emptySibs);
        require(
            kernel.getRecognisedStateReference(matState).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "max challengeWindow leaf must materialize without uint64 overflow panic"
        );
    }

    // -------------------------------------------------------------------------
    // 10. Same-Timestamp Causal Policy, Exact 64/65 Scan Bound,
    //     EIP-7702 Contract-Code Checks & Constant Parity
    // -------------------------------------------------------------------------

    function testNoticeSameTimestampCausalPolicyInterleaving() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);

        // Pre-create 8 vested origins before t=10_000 so all triggers & policy edits share exact timestamp 10_000.
        vm.warp(9_000);
        (uint64 s1, uint64 tx1) = _createVestedOrigin("st.p1.s1");
        (uint64 s2, uint64 tx2) = _createVestedOrigin("st.p1.s2");
        (uint64 s3, uint64 tx3) = _createVestedOrigin("st.p1.s3");
        (uint64 s4, uint64 tx4) = _createVestedOrigin("st.p1.s4");
        (uint64 s5, uint64 tx5) = _createVestedOrigin("st.p1.s5");
        (uint64 s6, uint64 tx6) = _createVestedOrigin("st.p1.s6");
        (uint64 s7, uint64 tx7) = _createVestedOrigin("st.p1.s7");
        (uint64 s8, uint64 tx8) = _createVestedOrigin("st.p1.s8");

        vm.warp(9_500);
        noticeExt.setNoticeWindow(2);

        // Freeze clock at t=10_000 for ALL 6 same-timestamp interleaving scenarios!
        vm.warp(10_000);

        // Case 1: Same-timestamp trigger-then-change: immediate record vs crash-recovery identical dueAt=10_002!
        _downgradeVestedState(s1, tx1, requestPackageId, APP, verifierAuth);
        uint64 trig1 = uint64(kernel.getRecognisedStateReference(s1).lastTransitionId);
        bytes32 ob1Immediate = keccak256("st.p1.ob1.immediate");
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(ob1Immediate, s1, tx1, recip);
        (,,,,,, uint48 immTrig1, uint48 immDue1,,,) = noticeExt.getNoticeState(ob1Immediate, 10_000);
        require(immTrig1 == 10_000 && immDue1 == 10_002, "immediate record must get dueAt=10_002");

        // Policy changes from 2 -> 3 at the EXACT SAME timestamp t=10_000!
        noticeExt.setNoticeWindow(3);

        // Crash-recovery of s1 AFTER same-timestamp policy change MUST yield identical dueAt=10_002 (NOT 10_003)!
        bytes32 ob1Crash = keccak256("st.p1.ob1.crash");
        (uint8 r1St, bool r1Trig,, bool r1Wc,,,,, uint48 r1TrigAt, uint48 r1DueAt,,) =
            noticeExt.deriveNoticeFromKernel(ob1Crash, s1, tx1, 10_000);
        require(
            r1St == noticeExt.DERIVATION_TRIGGERED() && r1Trig && r1Wc && r1TrigAt == 10_000 && r1DueAt == 10_002,
            "same-timestamp crash recovery must match immediate dueAt=10_002"
        );
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(ob1Crash, s1, tx1, recip);
        (,,,,,, uint48 crashTrig1, uint48 crashDue1,,,) = noticeExt.getNoticeState(ob1Crash, 10_000);
        require(crashTrig1 == immTrig1 && crashDue1 == immDue1, "crash-recovery parity broken");

        // Case 2: Same-timestamp change-then-trigger -> dueAt=10_003!
        _downgradeVestedState(s2, tx2, requestPackageId, APP, verifierAuth);
        uint64 trig2 = uint64(kernel.getRecognisedStateReference(s2).lastTransitionId);
        bytes32 ob2 = keccak256("st.p1.ob2");
        (uint8 r2St, bool r2Trig,, bool r2Wc,,,,, uint48 r2TrigAt, uint48 r2DueAt,,) =
            noticeExt.deriveNoticeFromKernel(ob2, s2, tx2, 10_000);
        require(
            r2St == noticeExt.DERIVATION_TRIGGERED() && r2Trig && r2Wc && r2TrigAt == 10_000 && r2DueAt == 10_003,
            "same-timestamp change-then-trigger must get dueAt=10_003"
        );

        // Case 3: Multiple interleaved changes + triggers in the SAME timestamp t=10_000!
        noticeExt.setNoticeWindow(5);
        _downgradeVestedState(s3, tx3, requestPackageId, APP, verifierAuth);
        uint64 trig3 = uint64(kernel.getRecognisedStateReference(s3).lastTransitionId);

        noticeExt.setNoticeWindow(8);
        _downgradeVestedState(s4, tx4, requestPackageId, APP, verifierAuth);
        uint64 trig4 = uint64(kernel.getRecognisedStateReference(s4).lastTransitionId);

        noticeExt.setNoticeWindow(11);

        // Verify each same-timestamp trigger resolves to its exact causal historical window.
        (uint48 w1, bool c1) = noticeExt.noticeWindowForTransition(trig1);
        (uint48 w2, bool c2) = noticeExt.noticeWindowForTransition(trig2);
        (uint48 w3, bool c3) = noticeExt.noticeWindowForTransition(trig3);
        (uint48 w4, bool c4) = noticeExt.noticeWindowForTransition(trig4);
        require(w1 == 2 && c1 && w2 == 3 && c2 && w3 == 5 && c3 && w4 == 8 && c4, "interleaved causal windows mismatch");

        (uint8 r3St, bool r3Trig,, bool r3Wc,,,,, uint48 r3TrigAt, uint48 r3DueAt,,) =
            noticeExt.deriveNoticeFromKernel(keccak256("st.p1.ob3"), s3, tx3, 10_000);
        (uint8 r4St, bool r4Trig,, bool r4Wc,,,,, uint48 r4TrigAt, uint48 r4DueAt,,) =
            noticeExt.deriveNoticeFromKernel(keccak256("st.p1.ob4"), s4, tx4, 10_000);
        require(
            r3St == noticeExt.DERIVATION_TRIGGERED() && r3Trig && r3Wc && r3TrigAt == 10_000 && r3DueAt == 10_005,
            "interleaved s3 must get dueAt=10_005"
        );
        require(
            r4St == noticeExt.DERIVATION_TRIGGERED() && r4Trig && r4Wc && r4TrigAt == 10_000 && r4DueAt == 10_008,
            "interleaved s4 must get dueAt=10_008"
        );

        // Case 4: Trigger-then-set-zero-window at same timestamp t=10_000!
        // s5 triggered while window=11 -> MUST still recover dueAt=10_011; s6 triggered after window=0 -> unconfigured!
        _downgradeVestedState(s5, tx5, requestPackageId, APP, verifierAuth);
        noticeExt.setNoticeWindow(0);
        _downgradeVestedState(s6, tx6, requestPackageId, APP, verifierAuth);

        bytes32 ob5 = keccak256("st.p1.ob5");
        (uint8 r5St, bool r5Trig,, bool r5Wc,,,,, uint48 r5TrigAt, uint48 r5DueAt,,) =
            noticeExt.deriveNoticeFromKernel(ob5, s5, tx5, 10_000);
        require(
            r5St == noticeExt.DERIVATION_TRIGGERED() && r5Trig && r5Wc && r5TrigAt == 10_000 && r5DueAt == 10_011,
            "trigger before same-ts zero-window must retain window=11"
        );
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(ob5, s5, tx5, recip);

        bytes32 ob6 = keccak256("st.p1.ob6");
        (uint8 r6St, bool r6Trig,, bool r6Wc, bool r6Owed,,,, uint48 r6TrigAt, uint48 r6DueAt,,) =
            noticeExt.deriveNoticeFromKernel(ob6, s6, tx6, 10_000);
        require(
            r6St == noticeExt.DERIVATION_TRIGGERED() && r6Trig && !r6Wc && r6Owed && r6TrigAt == 10_000
                && r6DueAt == 0,
            "trigger after same-ts zero-window must be unconfigured"
        );
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeWindowNotConfigured.selector));
        noticeExt.materializeNoticeFromKernel(ob6, s6, tx6, recip);

        // Cases 5 & 6: Two independent notices recorded before vs after a same-timestamp policy change!
        noticeExt.setNoticeWindow(4);
        _downgradeVestedState(s7, tx7, requestPackageId, APP, verifierAuth);
        bytes32 ob7 = keccak256("st.p1.ob7.before");
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(ob7, s7, tx7, recip);

        noticeExt.setNoticeWindow(9);
        _downgradeVestedState(s8, tx8, requestPackageId, APP, verifierAuth);
        bytes32 ob8 = keccak256("st.p1.ob8.after");
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(ob8, s8, tx8, recip);

        (,,,,,, uint48 t7At, uint48 d7At,,,) = noticeExt.getNoticeState(ob7, 10_000);
        (,,,,,, uint48 t8At, uint48 d8At,,,) = noticeExt.getNoticeState(ob8, 10_000);
        require(t7At == 10_000 && d7At == 10_004, "ob7 recorded before same-ts change must have dueAt=10_004");
        require(t8At == 10_000 && d8At == 10_009, "ob8 recorded after same-ts change must have dueAt=10_009");

        // Verify crash-derived counterparts on s7 and s8 also match 10_004 and 10_009 independently.
        (,,,,,,,, uint48 d7CrashTrig, uint48 d7CrashDue,,) =
            noticeExt.deriveNoticeFromKernel(keccak256("st.p1.ob7.crash"), s7, tx7, 10_000);
        (,,,,,,,, uint48 d8CrashTrig, uint48 d8CrashDue,,) =
            noticeExt.deriveNoticeFromKernel(keccak256("st.p1.ob8.crash"), s8, tx8, 10_000);
        require(d7CrashTrig == 10_000 && d7CrashDue == 10_004, "s7 crash counterpart must match 10_004");
        require(d8CrashTrig == 10_000 && d8CrashDue == 10_009, "s8 crash counterpart must match 10_009");

        // Verify NoticeWindowRevision packs into 1 single 32-byte storage slot (array slot = 7).
        (uint64 rev0Tx, uint48 rev0Ts, uint48 rev0Win) = noticeExt.noticeWindowRevisions(0);
        bytes32 rawRev0 = vm.load(address(noticeExt), keccak256(abi.encode(uint256(7))));
        uint256 rev0Word = uint256(rawRev0);
        require(uint64(rev0Word) == rev0Tx, "NoticeWindowRevision packed effectiveFromTransitionId");
        require(uint48(rev0Word >> 64) == rev0Ts, "NoticeWindowRevision packed effectiveAt");
        require(uint48(rev0Word >> 112) == rev0Win, "NoticeWindowRevision packed window");
    }

    function testNoticeExactScanBound64Vs65AndSpoofVsRecovery() public {
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);

        vm.warp(20_000);
        noticeExt.setNoticeWindow(60);
        uint256 fillerState = _createChallengeableState(keccak256("scan64.filler"));

        // 1. 100 unrelated global transitions on fillerState NEVER block per-state chain derivation!
        (uint64 sGlobal100, uint64 origGlobal100) = _createVestedOrigin("scan.global100");
        _advanceTransitions(fillerState, verifierAuth, 100);
        vm.warp(20_100);
        _downgradeVestedState(sGlobal100, origGlobal100, requestPackageId, APP, verifierAuth);
        uint256 trigGlobal100 = kernel.getRecognisedStateReference(sGlobal100).lastTransitionId;
        require(trigGlobal100 - origGlobal100 == 101, "100 unrelated global transitions setup");

        bytes32 obGlobal100 = keccak256("scan.ob.global100");
        (uint8 stG, bool tG,, bool wcG, bool oG,,,, uint48 taG, uint48 daG,,) =
            noticeExt.deriveNoticeFromKernel(obGlobal100, sGlobal100, origGlobal100, 20_110);
        require(
            stG == noticeExt.DERIVATION_TRIGGERED() && tG && wcG && oG && taG == 20_100 && daG == 20_160,
            "100 unrelated global transitions must still derive TRIGGERED via per-state chain"
        );
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(obGlobal100, sGlobal100, origGlobal100, recip);

        // 2. Single-state exact hop bound: 64 hops on origin state itself resolves TRIGGERED; 65 hops returns UNKNOWN!
        (uint64 sHop, uint64 origHop) = _createVestedOrigin("scan.single-state.hops");
        vm.warp(20_200);
        _downgradeVestedState(sHop, origHop, requestPackageId, APP, verifierAuth); // hop 1
        uint256 trigHop = kernel.getRecognisedStateReference(sHop).lastTransitionId;
        _restoreToChallengeable(sHop, trigHop, requestPackageId, APP, verifierAuth); // hop 2
        _advanceTransitions(sHop, verifierAuth, 62); // hops 3..64 (exact MAX_STATE_TRANSITION_HOPS = 64)

        bytes32 obHop64 = keccak256("scan.ob.hop64");
        (uint8 st64, bool t64,, bool wc64, bool o64,,,, uint48 ta64, uint48 da64,,) =
            noticeExt.deriveNoticeFromKernel(obHop64, sHop, origHop, 20_210);
        require(
            st64 == noticeExt.DERIVATION_TRIGGERED() && t64 && wc64 && o64 && ta64 == 20_200 && da64 == 20_260,
            "exact 64 single-state hops must resolve TRIGGERED"
        );

        // 65th single-state hop on sHop exceeds MAX_STATE_TRANSITION_HOPS (64) -> DERIVATION_UNKNOWN!
        _advanceTransitions(sHop, verifierAuth, 1); // hop 65
        bytes32 obHop65 = keccak256("scan.ob.hop65");
        (
            uint8 st65,
            bool t65,
            bool r65,
            bool wc65,
            bool o65,
            bool c65,
            bool d65,
            bool ot65,
            uint48 ta65,
            uint48 da65,
            uint48 act65,
            uint48 cls65
        ) = noticeExt.deriveNoticeFromKernel(obHop65, sHop, origHop, 20_210);
        require(
            st65 == noticeExt.DERIVATION_UNKNOWN() && !t65 && !r65 && !wc65 && !o65 && !c65 && !d65 && !ot65
                && ta65 == 0 && da65 == 0 && act65 == 0 && cls65 == 0,
            "65 single-state hops must return DERIVATION_UNKNOWN"
        );
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeDerivationUnknown.selector, obHop65));
        noticeExt.materializeNoticeFromKernel(obHop65, sHop, origHop, recip);
        vm.prank(PRODUCER_ADDR);
        require(!noticeExt.tryMaterializeNoticeFromKernel(obHop65, sHop, origHop, recip), "tryMaterialize 65 hops false");

        // Spoofed or non-Vested originTransitionId on a >64-hop state must return DERIVATION_NOT_TRIGGERED immediately (not UNKNOWN).
        bytes32 obSpoofOrig = keccak256("scan.ob.spoof-origin-on-65hop");
        (uint8 stSpoofOrig, bool tSpoofOrig,,,,,,,,,,) =
            noticeExt.deriveNoticeFromKernel(obSpoofOrig, sHop, origHop - 1, 20_210);
        require(
            stSpoofOrig == noticeExt.DERIVATION_NOT_TRIGGERED() && !tSpoofOrig,
            "non-Vested originTransitionId on >64-hop state must return DERIVATION_NOT_TRIGGERED"
        );
        (uint8 stSpoofExp, bool tSpoofExp,,,,,,,,,,) =
            noticeExt.deriveNoticeForTransition(obSpoofOrig, sHop, origHop - 1, trigHop, 20_210);
        require(
            stSpoofExp == noticeExt.DERIVATION_NOT_TRIGGERED() && !tSpoofExp,
            "deriveNoticeForTransition with non-Vested origin must return DERIVATION_NOT_TRIGGERED"
        );

        // Explicit deriveNoticeForTransition(trigHop) starts at trigHop (1 hop from origHop) and STILL resolves!
        (uint8 st65Exp, bool t65Exp,, bool wc65Exp, bool o65Exp,,,, uint48 ta65Exp, uint48 da65Exp,,) =
            noticeExt.deriveNoticeForTransition(obHop65, sHop, origHop, trigHop, 20_210);
        require(
            st65Exp == noticeExt.DERIVATION_TRIGGERED() && t65Exp && wc65Exp && o65Exp && ta65Exp == 20_200
                && da65Exp == 20_260,
            "explicit trigger at hop 1 must still verify even after 65 later transitions"
        );

        // Authorized recordNoticeObligation resolves unknown-bound recovery cleanly!
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(obHop65, 20_200, 20_260, recip);
        (uint8 st65Rec, bool t65Rec, bool r65Rec, bool wc65Rec, bool o65Rec,,,, uint48 ta65Rec, uint48 da65Rec,,) =
            noticeExt.deriveNoticeFromKernel(obHop65, sHop, origHop, 20_210);
        require(
            st65Rec == noticeExt.DERIVATION_TRIGGERED() && t65Rec && r65Rec && wc65Rec && o65Rec && ta65Rec == 20_200
                && da65Rec == 20_260,
            "authorized recordNoticeObligation must resolve >64 single-state hop recovery"
        );

        // 3. Spoofed T5 after genuine T2 -> proven DERIVATION_NOT_TRIGGERED (NOT UNKNOWN)!
        (uint64 sSpoof, uint64 spoofT1) = _createVestedOrigin("scan80.spoof");
        vm.warp(20_500);
        _downgradeVestedState(sSpoof, spoofT1, requestPackageId, APP, verifierAuth);
        uint256 spoofT2 = kernel.getRecognisedStateReference(sSpoof).lastTransitionId;
        _restoreToChallengeable(sSpoof, spoofT2, requestPackageId, APP, verifierAuth);
        vm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: sSpoof,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("scan80.revest"),
                reasonURI: ""
            })
        );
        uint256 spoofT4 = kernel.getRecognisedStateReference(sSpoof).lastTransitionId;
        _advanceTransitions(fillerState, verifierAuth, 76);
        vm.warp(20_600);
        _downgradeVestedState(sSpoof, spoofT4, requestPackageId, APP, verifierAuth);
        uint256 spoofT5 = kernel.getRecognisedStateReference(sSpoof).lastTransitionId;

        bytes32 obSpoof = keccak256("scan80.ob.spoof");
        (uint8 stSpoof, bool tSpoof,,, bool oSpoof,,,,,,,) =
            noticeExt.deriveNoticeForTransition(obSpoof, sSpoof, spoofT1, spoofT5, 20_610);
        require(
            stSpoof == noticeExt.DERIVATION_NOT_TRIGGERED() && !tSpoof && !oSpoof,
            "spoofed T5 with earlier T2 must return DERIVATION_NOT_TRIGGERED"
        );
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeNotTriggered.selector, obSpoof));
        noticeExt.materializeNoticeForTransition(obSpoof, sSpoof, spoofT1, spoofT5, recip);
    }

    function testEip7702DelegationRejectionAndConstantParity() public {
        // 1. Constant parity between AVABatchCommitmentExtension and AVADispatchTrackGuard.
        require(batchExt.TRACK_BATCH_COMMITMENT() == trackGuard.TRACK_BATCH_COMMITMENT(), "TRACK_BATCH_COMMITMENT constant parity");
        require(batchExt.STAGE_DISPATCHED() == trackGuard.STAGE_DISPATCHED(), "STAGE_DISPATCHED constant parity");
        require(batchExt.STAGE_PRODUCED() == trackGuard.STAGE_PRODUCED(), "STAGE_PRODUCED constant parity");

        // 2. Construct EIP-7702 delegated EOA (exact 23-byte 0xef0100 || 20B) and bare EOA.
        address eip7702Addr = address(0x7702);
        address bareEoa = address(0xE0A1);
        vm.etch(eip7702Addr, abi.encodePacked(bytes3(0xef0100), address(kernel)));

        // AVANoticeObligationExtension constructor rejects EIP-7702 and EOA for kernel_ and authorityMatrix_.
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidCoreBinding.selector));
        new AVANoticeObligationExtension(
            AVAGovernanceKernel(eip7702Addr), authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY
        );
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidCoreBinding.selector));
        new AVANoticeObligationExtension(
            kernel, AVAAuthorityMatrix(eip7702Addr), APP, ROLE_RESOLVER, ACTION_STAY
        );
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidCoreBinding.selector));
        new AVANoticeObligationExtension(AVAGovernanceKernel(bareEoa), authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);

        // AVADispatchTrackGuard constructor rejects EIP-7702 and EOA for authorityMatrix_.
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.InvalidCoreBinding.selector));
        new AVADispatchTrackGuard(AVAAuthorityMatrix(eip7702Addr), APP, ROLE_RESOLVER, ACTION_STAY);
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.InvalidCoreBinding.selector));
        new AVADispatchTrackGuard(AVAAuthorityMatrix(bareEoa), APP, ROLE_RESOLVER, ACTION_STAY);

        // AVADispatchTrackGuard.setTrackContract rejects EIP-7702 / EOA for active tracks,
        // while preserving TRACK_NONE unbinding and EOA/7702 producers.
        uint8 trackBatch = trackGuard.TRACK_BATCH_COMMITMENT();
        uint8 trackProof = trackGuard.TRACK_PROOF_SETTLEMENT();
        uint8 trackNone = trackGuard.TRACK_NONE();

        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.InvalidCoreBinding.selector));
        trackGuard.setTrackContract(eip7702Addr, trackBatch);
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.InvalidCoreBinding.selector));
        trackGuard.setTrackContract(bareEoa, trackProof);

        trackGuard.setTrackContract(eip7702Addr, trackNone);
        trackGuard.setTrackContract(bareEoa, trackNone);
        require(trackGuard.authorizedTrackContract(eip7702Addr) == trackNone, "7702 unbind must succeed");
        require(trackGuard.authorizedTrackContract(bareEoa) == trackNone, "EOA unbind must succeed");

        trackGuard.setProducer(eip7702Addr, true);
        trackGuard.setProducer(bareEoa, true);
        noticeExt.setProducer(eip7702Addr, true);
        noticeExt.setProducer(bareEoa, true);
        require(trackGuard.producers(bareEoa) && noticeExt.producers(bareEoa), "EOA producers must remain allowed");

        // AVABatchCommitmentExtension constructor rejects EIP-7702 / EOA for kernel_, trackGuard_, and non-zero noticeExtension_.
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            AVAGovernanceKernel(eip7702Addr),
            trackGuard,
            noticeExt,
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            kernel,
            AVADispatchTrackGuard(eip7702Addr),
            noticeExt,
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            kernel,
            trackGuard,
            AVANoticeObligationExtension(eip7702Addr),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            kernel,
            trackGuard,
            AVANoticeObligationExtension(bareEoa),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
    }

    // -------------------------------------------------------------------------
    // 11. Regression Tests: Shared-Origin Batch Notice Scans, Core Config Validation,
    //     Produced Effect Consistency, and Produced Timestamp Bounds
    // -------------------------------------------------------------------------

    function testSettleBatchSharedDowngradedOriginAvoidsRepeatedNoticeScans() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        uint256 fillerState = _createChallengeableState(keccak256("dos.filler"));

        // 1. Unconfigured notice window (noticeWindowRevisions.length == 0) must fast-return
        //    in tryMaterializeNoticeFromKernel without scanning 64 transitions.
        (uint64 sNoWin, uint64 origNoWin) = _createVestedOrigin("dos.nowin.origin");
        _advanceTransitions(fillerState, verifierAuth, 64);
        vm.warp(30_000);
        _downgradeVestedState(sNoWin, origNoWin, requestPackageId, APP, verifierAuth);

        bytes32 obNoWin = keccak256("dos.nowin.ob");
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);
        vm.prank(PRODUCER_ADDR);
        uint256 gasNoWinStart = gasleft();
        bool matNoWin = noticeExt.tryMaterializeNoticeFromKernel(obNoWin, sNoWin, origNoWin, recip);
        uint256 gasNoWinUsed = gasNoWinStart - gasleft();
        require(!matNoWin, "unconfigured window must return false");
        emit log_named_uint("tryMaterializeNoticeFromKernel unconfigured gas", gasNoWinUsed);
        require(gasNoWinUsed < 40_000, "unconfigured notice window must fast-return without scanning");

        // 2. Configure notice window and create an origin with >64 single-state hops so discovery returns UNKNOWN.
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        noticeExt.setNoticeWindow(120);
        (uint64 sGap, uint64 origGap) = _createVestedOrigin("dos.hop65.origin");
        vm.warp(30_100);
        _downgradeVestedState(sGap, origGap, requestPackageId, APP, verifierAuth);
        uint256 trigGap = kernel.getRecognisedStateReference(sGap).lastTransitionId;
        _restoreToChallengeable(sGap, trigGap, requestPackageId, APP, verifierAuth);
        _advanceTransitions(sGap, verifierAuth, 63); // 65 single-state hops total

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);

        uint256 count = 64;
        SlotSpec[] memory slots = new SlotSpec[](count);
        uint64[] memory epochs = new uint64[](count);
        for (uint256 i = 0; i < count; ++i) {
            slots[i] = _defaultSlot(
                keccak256(abi.encode("dos.hop65.ob", i)),
                keccak256(abi.encode("dos.hop65.eff", i)),
                sGap,
                origGap
            );
            epochs[i] = 0;
        }
        bytes memory da = _encodeDa(slots);
        (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig) = _signBatch(900, da, epochs);

        uint256 gasBatchStart = gasleft();
        batchExt.settleBatch(900, da, epochs, auth, sig);
        uint256 gasBatchUsed = gasBatchStart - gasleft();
        emit log_named_uint("settleBatch 64-slot shared 65-hop origin gas", gasBatchUsed);
        require(gasBatchUsed < 6_000_000, "shared downgraded origin repeated notice scan DoS");

        (,,,,,,,,, uint256 noticeMask900,,, uint16 active900,,) = batchExt.batches(900);
        require(active900 == count && noticeMask900 == ((uint256(1) << count) - 1), "all 64 slots must set noticeMask");

        // 3. Verify that when a shared downgraded origin DOES materialize (even after 100 unrelated global transitions),
        //    subsequent slots materialize their own notices in one grouped call.
        (uint64 sOk, uint64 origOk) = _createVestedOrigin("dos.ok.origin");
        _advanceTransitions(fillerState, verifierAuth, 70);
        vm.warp(30_200);
        _downgradeVestedState(sOk, origOk, requestPackageId, APP, verifierAuth);

        SlotSpec[] memory okSlots = new SlotSpec[](2);
        bytes32 okOb0 = keccak256("dos.ok.ob.0");
        bytes32 okOb1 = keccak256("dos.ok.ob.1");
        okSlots[0] = _defaultSlot(okOb0, keccak256("dos.ok.eff.0"), sOk, origOk);
        okSlots[1] = _defaultSlot(okOb1, keccak256("dos.ok.eff.1"), sOk, origOk);
        bytes memory okDa = _encodeDa(okSlots);
        uint64[] memory okEpochs = _twoEpochs(0, 0);
        (AVABatchCommitmentExtension.BatchAuth memory okAuth, bytes memory okSig) = _signBatch(901, okDa, okEpochs);
        batchExt.settleBatch(901, okDa, okEpochs, okAuth, okSig);

        (bool ex0, bool owed0,,,,,,,,,) = noticeExt.getNoticeState(okOb0, 30_210);
        (bool ex1, bool owed1,,,,,,,,,) = noticeExt.getNoticeState(okOb1, 30_210);
        require(ex0 && owed0 && ex1 && owed1, "both slots sharing a discoverable origin must materialize notices");
    }

    function testBindCoreConfigRejectsInvalidBindingWithoutConsumingSlot() public {
        AVABatchCommitmentExtension freshBatchExt = new AVABatchCommitmentExtension(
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

        // Register a package + disclosure policy under OTHER_APP and another workflow under APP.
        (uint256 otherStateId,) = _createAndDowngradeOtherAppState();
        AVAGovernanceKernel.RecognisedStateReference memory otherRef = kernel.getRecognisedStateReference(otherStateId);
        uint256 otherAppPkgId = otherRef.packageId;
        uint256 otherAppDiscId = kernel.getGovernedObjectReference(otherRef.governedObjectId).disclosurePolicyId;

        bytes32 otherWorkflow = keccak256("ava.commitment.other-workflow.v1");
        uint256 wrongWorkflowPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                otherWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("other.wf.compat"),
                "test:other-wf-rules"
            ),
            _coreBindings(new PermissiveApplicationModule(APP))
        );

        // 1. Unknown packageId reverts and leaves write-once slot untouched.
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(999_999)));
        freshBatchExt.bindCoreConfig(999_999, requestPolicyId);
        require(freshBatchExt.packageId() == 0 && freshBatchExt.disclosurePolicyId() == 0, "unknown package consumed slot");

        // 2. Wrong appId package reverts InvalidCoreBinding and leaves slot untouched.
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        freshBatchExt.bindCoreConfig(otherAppPkgId, requestPolicyId);
        require(freshBatchExt.packageId() == 0 && freshBatchExt.disclosurePolicyId() == 0, "wrong-app package consumed slot");

        // 3. Wrong workflowKey package reverts InvalidCoreBinding and leaves slot untouched.
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        freshBatchExt.bindCoreConfig(wrongWorkflowPkgId, requestPolicyId);
        require(freshBatchExt.packageId() == 0 && freshBatchExt.disclosurePolicyId() == 0, "wrong-workflow package consumed slot");

        // 4. Unknown disclosurePolicyId reverts and leaves slot untouched.
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(888_888)));
        freshBatchExt.bindCoreConfig(requestPackageId, 888_888);
        require(freshBatchExt.packageId() == 0 && freshBatchExt.disclosurePolicyId() == 0, "unknown policy consumed slot");

        // 5. Wrong appId disclosurePolicyId reverts and leaves slot untouched.
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, otherAppDiscId));
        freshBatchExt.bindCoreConfig(requestPackageId, otherAppDiscId);
        require(freshBatchExt.packageId() == 0 && freshBatchExt.disclosurePolicyId() == 0, "wrong-app policy consumed slot");

        // 6. Valid binding succeeds after rejected typos and locks write-once slot.
        freshBatchExt.bindCoreConfig(requestPackageId, requestPolicyId);
        require(
            freshBatchExt.packageId() == requestPackageId && freshBatchExt.disclosurePolicyId() == requestPolicyId,
            "valid bindCoreConfig failed after rejected typos"
        );
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.AlreadyConfigured.selector));
        freshBatchExt.bindCoreConfig(requestPackageId, requestPolicyId);
    }

    function testMaterializeLeafRejectsEffectHashDivergenceAndInvalidProducedTimestamp() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("effect.consistency.origin");

        // 1. markObligationProduced rejects occurredAt == 0 and future occurredAt.
        bytes32 obTs = keccak256("produced.ts.ob");
        bytes32 effTs = keccak256("produced.ts.eff");
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.EmptyValue.selector));
        trackGuard.markObligationProduced(obTs, effTs, 0);

        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVADispatchTrackGuard.EmptyValue.selector));
        trackGuard.markObligationProduced(obTs, effTs, uint48(block.timestamp + 1));

        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(obTs, effTs, uint48(block.timestamp - 1));
        require(trackGuard.obligationProducedAt(obTs) == uint48(block.timestamp - 1), "valid past occurredAt");

        // 2. materializeLeaf rejects STAGE_PRODUCED leaf whose effectHash diverges from TRACK_GUARD.
        bytes32 obDiv = keccak256("effect.diverge.ob");
        bytes32 effLeaf = keccak256("effect.diverge.leaf");
        bytes32 effProduced = keccak256("effect.diverge.produced");
        SlotSpec memory specDiv = _defaultSlot(obDiv, effLeaf, originStateId, originTxId);
        _settleSingleSlot(910, specDiv);

        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(obDiv, effProduced, uint48(block.timestamp));

        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafDiv = _buildLeaf(specDiv, false, 0);
        bytes32[] memory emptySibs = new bytes32[](0);
        vm.expectRevert(
            abi.encodeWithSelector(AVABatchCommitmentExtension.LeafAttemptExcluded.selector, obDiv, uint64(0), uint64(0))
        );
        batchExt.materializeLeaf(910, 0, leafDiv, emptySibs);

        // 3. Matching effectHash on STAGE_PRODUCED still materializes cleanly.
        bytes32 obMatch = keccak256("effect.match.ob");
        bytes32 effMatch = keccak256("effect.match.eff");
        SlotSpec memory specMatch = _defaultSlot(obMatch, effMatch, originStateId, originTxId);
        _settleSingleSlot(911, specMatch);

        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(obMatch, effMatch, uint48(block.timestamp));

        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafMatch = _buildLeaf(specMatch, false, 0);
        uint256 matState = batchExt.materializeLeaf(911, 0, leafMatch, emptySibs);
        require(
            kernel.getRecognisedStateReference(matState).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "matching produced effectHash must materialize"
        );
    }

    function testUnregisteredNoticeProducerSetsCandidateMaskWithoutDurableRecord() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("unreg.producer.origin");
        noticeExt.setNoticeWindow(500);
        vm.warp(1_100);
        _downgradeVestedState(originStateId, originTxId, requestPackageId, APP, _authority(ROLE_VERIFIER));

        // Remove batch commitment producer registration on AVANoticeObligationExtension.
        noticeExt.setProducer(address(batchExt), false);
        require(!noticeExt.producers(address(batchExt)), "batchExt producer must be unregistered");

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        bytes32 obUnreg = keccak256("unreg.producer.ob");
        SlotSpec memory specUnreg = _defaultSlot(obUnreg, keccak256("unreg.producer.eff"), originStateId, originTxId);
        _settleSingleSlot(912, specUnreg);

        // Batch settlement succeeds and sets the notice-review candidate markers,
        // while no durable notice record is written automatically.
        (,,,,,,,,, uint256 noticeMask,,,,,) = batchExt.batches(912);
        require(noticeMask == 1, "noticeMask candidate bit must be set");
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafUnreg = _buildLeaf(specUnreg, true, 0);
        bytes32[] memory emptySibs = new bytes32[](0);
        require(batchExt.verifyLeafProof(912, 0, leafUnreg, emptySibs), "leaf noticeDue candidate bit must verify");

        (bool existsBefore,,,,,,,,,,) = noticeExt.getNoticeState(obUnreg, uint48(block.timestamp));
        require(!existsBefore, "durable notice must not exist when batchExt is not a registered producer");

        // An authorised host/producer can still reconcile and materialize the durable notice.
        bytes32 expectedRecip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(obUnreg, originStateId, originTxId, expectedRecip);

        (bool existsAfter, bool owedAfter,,,,, uint48 trigAt, uint48 dueAt,,,) =
            noticeExt.getNoticeState(obUnreg, uint48(block.timestamp));
        require(existsAfter && owedAfter && trigAt == 1_100 && dueAt == 1_600, "host reconciliation must create durable notice");
    }

    // -------------------------------------------------------------------------
    // 12. Batch Origin Notice Materialization, Window Guards, Admin Zero Guard,
    //     Per-Batch Caches, Lazy Merkle Folding, and Domain Separator Caching
    // -------------------------------------------------------------------------

    function testSettleBatchSharedGap64AndAlternatingOriginsAvoidRepeatedNoticeScans() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        uint256 fillerState = _createChallengeableState(keccak256("batch.opt.filler"));
        noticeExt.setNoticeWindow(180);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);

        // (a) 64-slot shared downgraded origin at exact gap 64 settles at low gas and materializes all 64 notices.
        (uint64 sGap64, uint64 origGap64) = _createVestedOrigin("batch.opt.gap64.origin");
        _advanceTransitions(fillerState, verifierAuth, 63);
        vm.warp(40_100);
        _downgradeVestedState(sGap64, origGap64, requestPackageId, APP, verifierAuth);
        uint256 trigGap64 = kernel.getRecognisedStateReference(sGap64).lastTransitionId;
        require(trigGap64 - origGap64 == 64, "shared origin gap must be exactly 64");

        uint256 count = 64;
        SlotSpec[] memory gap64Slots = new SlotSpec[](count);
        uint64[] memory epochs = new uint64[](count);
        for (uint256 i = 0; i < count; ++i) {
            gap64Slots[i] = _defaultSlot(
                keccak256(abi.encode("batch.opt.gap64.ob", i)),
                keccak256(abi.encode("batch.opt.gap64.eff", i)),
                sGap64,
                origGap64
            );
            epochs[i] = 0;
        }
        bytes memory gap64Da = _encodeDa(gap64Slots);
        (AVABatchCommitmentExtension.BatchAuth memory auth64, bytes memory sig64) = _signBatch(920, gap64Da, epochs);

        uint256 gas64Start = gasleft();
        batchExt.settleBatch(920, gap64Da, epochs, auth64, sig64);
        uint256 gas64Used = gas64Start - gasleft();
        emit log_named_uint("settleBatch 64-slot shared gap-64 origin gas", gas64Used);
        require(gas64Used < 10_000_000, "shared gap-64 batch exceeded gas budget");

        (,,,,,,,,, uint256 mask920,,, uint16 active920,,) = batchExt.batches(920);
        require(active920 == count && mask920 == ((uint256(1) << count) - 1), "all 64 gap-64 slots must set noticeMask");

        bytes32 expectedRecip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);
        for (uint256 i = 0; i < count; ++i) {
            bytes32 obId = gap64Slots[i].obligationId;
            (bool ex, bool owed, bool closed,,,, uint48 trigAt, uint48 dueAt,,,) = noticeExt.getNoticeState(obId, 40_110);
            require(ex && owed && !closed && trigAt == 40_100 && dueAt == 40_280, "gap-64 notice record mismatch");
            (uint64 ps, uint64 pt, uint64 ptrig, bytes32 pr) = noticeExt.noticeProvenance(obId);
            require(
                ps == sGap64 && pt == origGap64 && ptrig == trigGap64 && pr == expectedRecip,
                "gap-64 notice provenance mismatch"
            );
        }

        // (b) Alternating A, B, A, B 64-slot batch (65-hop unknown A interleaved with healthy B)
        //     must cache both origins and inspect A at most once.
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        (uint64 sGap65, uint64 origGap65) = _createVestedOrigin("batch.opt.alt.hop65");
        vm.warp(40_200);
        _downgradeVestedState(sGap65, origGap65, requestPackageId, APP, verifierAuth);
        uint256 trigAlt = kernel.getRecognisedStateReference(sGap65).lastTransitionId;
        _restoreToChallengeable(sGap65, trigAlt, requestPackageId, APP, verifierAuth);
        _advanceTransitions(sGap65, verifierAuth, 63);
        (uint64 sHealthy, uint64 origHealthy) = _createVestedOrigin("batch.opt.alt.healthy");

        SlotSpec[] memory altSlots = new SlotSpec[](count);
        for (uint256 i = 0; i < count; ++i) {
            if ((i & 1) == 0) {
                altSlots[i] = _defaultSlot(
                    keccak256(abi.encode("batch.opt.alt.ob", i)),
                    keccak256(abi.encode("batch.opt.alt.eff", i)),
                    sGap65,
                    origGap65
                );
            } else {
                altSlots[i] = _defaultSlot(
                    keccak256(abi.encode("batch.opt.alt.ob", i)),
                    keccak256(abi.encode("batch.opt.alt.eff", i)),
                    sHealthy,
                    origHealthy
                );
            }
        }
        bytes memory altDa = _encodeDa(altSlots);
        (AVABatchCommitmentExtension.BatchAuth memory authAlt, bytes memory sigAlt) = _signBatch(921, altDa, epochs);

        uint256 gasAltStart = gasleft();
        batchExt.settleBatch(921, altDa, epochs, authAlt, sigAlt);
        uint256 gasAltUsed = gasAltStart - gasleft();
        emit log_named_uint("settleBatch 64-slot alternating gap-65/healthy gas", gasAltUsed);
        require(gasAltUsed < 6_000_000, "alternating origin batch repeated scans");

        (,,,,,,,,, uint256 mask921,,, uint16 active921,,) = batchExt.batches(921);
        require(active921 == count && mask921 == 0x5555555555555555, "alternating noticeMask mismatch");

        // (c) Interleaved multi-origin batch combining a gap-65 origin, a discoverable downgraded origin,
        //     and a healthy origin verifies independent per-origin grouped flushing.
        (uint64 sDown2, uint64 origDown2) = _createVestedOrigin("batch.opt.multi.down2");
        vm.warp(40_300);
        _downgradeVestedState(sDown2, origDown2, requestPackageId, APP, verifierAuth);
        uint256 trigDown2 = kernel.getRecognisedStateReference(sDown2).lastTransitionId;

        SlotSpec[] memory multiSlots = new SlotSpec[](5);
        uint64[] memory multiEpochs = new uint64[](5);
        multiSlots[0] = _defaultSlot(keccak256("multi.0"), keccak256("multi.e0"), sGap65, origGap65);
        multiSlots[1] = _defaultSlot(keccak256("multi.1"), keccak256("multi.e1"), sDown2, origDown2);
        multiSlots[2] = _defaultSlot(keccak256("multi.2"), keccak256("multi.e2"), sHealthy, origHealthy);
        multiSlots[3] = _defaultSlot(keccak256("multi.3"), keccak256("multi.e3"), sGap64, origGap64);
        multiSlots[4] = _defaultSlot(keccak256("multi.4"), keccak256("multi.e4"), sDown2, origDown2);
        // Pre-record multi.1 to ensure sibling multi.4 on the same origin still materializes cleanly.
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(multiSlots[1].obligationId, 40_300, 40_480, expectedRecip);

        bytes memory multiDa = _encodeDa(multiSlots);
        (AVABatchCommitmentExtension.BatchAuth memory authMulti, bytes memory sigMulti) =
            _signBatch(922, multiDa, multiEpochs);
        batchExt.settleBatch(922, multiDa, multiEpochs, authMulti, sigMulti);

        (,,,,,,,,, uint256 mask922,,, uint16 active922,,) = batchExt.batches(922);
        // Slots 0, 1, 3, 4 are downgraded; slot 2 is healthy -> bits 0,1,3,4 = 0x1b.
        require(active922 == 5 && mask922 == 0x1b, "multi-origin noticeMask mismatch");

        (bool exM3,,,,,, uint48 tM3, uint48 dM3,,,) = noticeExt.getNoticeState(multiSlots[3].obligationId, 40_310);
        (bool exM4,,,,,, uint48 tM4, uint48 dM4,,,) = noticeExt.getNoticeState(multiSlots[4].obligationId, 40_310);
        (,, uint64 provTrigM4,) = noticeExt.noticeProvenance(multiSlots[4].obligationId);
        require(exM3 && tM3 == 40_100 && dM3 == 40_280, "multi slot 3 notice mismatch");
        require(exM4 && tM4 == 40_300 && dM4 == 40_480 && provTrigM4 == trigDown2, "multi slot 4 notice mismatch");
    }

    function testTryMaterializeNoticesForOriginValidationAndDeduplication() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        noticeExt.setNoticeWindow(90);
        (uint64 originState, uint64 originTx) = _createVestedOrigin("batch.notice.direct.origin");
        vm.warp(41_000);
        _downgradeVestedState(originState, originTx, requestPackageId, APP, verifierAuth);

        bytes32[] memory emptyIds = new bytes32[](0);
        bytes32[] memory oneId = new bytes32[](1);
        oneId[0] = keccak256("direct.ob.0");
        bytes32[] memory twoIds = new bytes32[](2);
        twoIds[0] = keccak256("direct.ob.0");
        twoIds[1] = keccak256("direct.ob.1");

        // Unauthorized caller reverts NotAuthorisedActor.
        vm.prank(OUTSIDER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NotAuthorisedActor.selector, OUTSIDER_ADDR));
        noticeExt.tryMaterializeNoticesForOrigin(originState, originTx, oneId, oneId);

        // Empty array reverts EmptyValue.
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.EmptyValue.selector));
        noticeExt.tryMaterializeNoticesForOrigin(originState, originTx, emptyIds, emptyIds);

        // Mismatched lengths revert ArrayLengthMismatch.
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(
            abi.encodeWithSelector(AVANoticeObligationExtension.ArrayLengthMismatch.selector, uint256(1), uint256(2))
        );
        noticeExt.tryMaterializeNoticesForOrigin(originState, originTx, oneId, twoIds);

        // Mixed array: pre-existing, zero id, two new unique ids, and one duplicate within the same call.
        bytes32 preOb = keccak256("direct.ob.pre");
        bytes32 newObA = keccak256("direct.ob.newA");
        bytes32 newObB = keccak256("direct.ob.newB");
        bytes32 rA = keccak256("direct.recip.A");
        bytes32 rB = keccak256("direct.recip.B");
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(preOb, 41_000, 41_090, rA);

        bytes32[] memory ids = new bytes32[](5);
        bytes32[] memory recips = new bytes32[](5);
        ids[0] = preOb;
        recips[0] = rB;
        ids[1] = bytes32(0);
        recips[1] = rA;
        ids[2] = newObA;
        recips[2] = rA;
        ids[3] = newObA; // duplicate inside same batch
        recips[3] = rB;
        ids[4] = newObB;
        recips[4] = rB;

        vm.prank(PRODUCER_ADDR);
        uint256 materialized = noticeExt.tryMaterializeNoticesForOrigin(originState, originTx, ids, recips);
        require(materialized == 2, "must materialize only the 2 new non-zero unique obligations");

        (,,, bytes32 prA) = noticeExt.noticeProvenance(newObA);
        (,,, bytes32 prB) = noticeExt.noticeProvenance(newObB);
        require(prA == rA && prB == rB, "provenance recipients mismatch");
    }

    function testSetNoticeWindowZeroOnEmptyRevisionsAndTailDisabledFastReturn() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        uint256 fillerState = _createChallengeableState(keccak256("tail.fast.filler"));
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);

        // 1. Unauthorized caller calling setNoticeWindow(0) on empty revisions still reverts.
        vm.prank(OUTSIDER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NotAuthorisedAdmin.selector, OUTSIDER_ADDR));
        noticeExt.setNoticeWindow(0);

        // 2. Authorized setNoticeWindow(0) when length == 0 emits event and keeps length == 0.
        vm.recordLogs();
        noticeExt.setNoticeWindow(0);
        CommitmentTestVm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 cfgTopic = keccak256("NoticeWindowConfigured(uint48)");
        bool sawZeroEvent;
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(noticeExt) && logs[i].topics[0] == cfgTopic) {
                uint48 emittedWin = abi.decode(logs[i].data, (uint48));
                require(emittedWin == 0, "expected NoticeWindowConfigured(0)");
                sawZeroEvent = true;
            }
        }
        require(sawZeroEvent, "NoticeWindowConfigured(0) event not emitted");
        require(noticeExt.noticeWindowRevisionCount() == 0, "setNoticeWindow(0) on empty must not push revision");
        require(noticeExt.activeNoticeWindow() == 0, "activeNoticeWindow must remain 0");

        // Empty-revisions fast-return guard remains intact.
        (uint64 sEmpty, uint64 origEmpty) = _createVestedOrigin("empty.fast.origin");
        _advanceTransitions(fillerState, verifierAuth, 64);
        vm.warp(42_000);
        _downgradeVestedState(sEmpty, origEmpty, requestPackageId, APP, verifierAuth);

        vm.prank(PRODUCER_ADDR);
        uint256 gEmpty0 = gasleft();
        bool mEmpty = noticeExt.tryMaterializeNoticeFromKernel(keccak256("empty.fast.ob"), sEmpty, origEmpty, recip);
        uint256 gEmptyUsed = gEmpty0 - gasleft();
        require(!mEmpty && gEmptyUsed < 40_000, "empty revisions fast-return broken after setNoticeWindow(0)");

        // 3. Tail-disabled fast-return: configure window=150, downgrade sBefore, then disable via setNoticeWindow(0).
        vm.warp(42_100);
        noticeExt.setNoticeWindow(150);
        (uint64 sBefore, uint64 origBefore) = _createVestedOrigin("tail.before.origin");
        vm.warp(42_200);
        _downgradeVestedState(sBefore, origBefore, requestPackageId, APP, verifierAuth);

        // Disable notice window at a later transition id.
        vm.warp(42_300);
        noticeExt.setNoticeWindow(0);
        require(noticeExt.noticeWindowRevisionCount() == 2, "expected 2 revisions (150 then 0)");

        // Origin created at or after tail.effectiveFromTransitionId with gap-65 downgrade must fast-return without scanning.
        (uint64 sAfter, uint64 origAfter) = _createVestedOrigin("tail.after.origin");
        _advanceTransitions(fillerState, verifierAuth, 64);
        vm.warp(42_400);
        _downgradeVestedState(sAfter, origAfter, requestPackageId, APP, verifierAuth);

        vm.prank(PRODUCER_ADDR);
        uint256 gTailSingle0 = gasleft();
        bool mTailSingle =
            noticeExt.tryMaterializeNoticeFromKernel(keccak256("tail.after.single"), sAfter, origAfter, recip);
        uint256 gTailSingleUsed = gTailSingle0 - gasleft();
        emit log_named_uint("tryMaterializeNoticeFromKernel tail-disabled gas", gTailSingleUsed);
        require(!mTailSingle && gTailSingleUsed < 40_000, "tail-disabled single must fast-return without Kernel scan");

        bytes32[] memory afterIds = new bytes32[](2);
        bytes32[] memory afterRecips = new bytes32[](2);
        afterIds[0] = keccak256("tail.after.batch.0");
        afterIds[1] = keccak256("tail.after.batch.1");
        afterRecips[0] = recip;
        afterRecips[1] = recip;

        vm.prank(PRODUCER_ADDR);
        uint256 gTailBatch0 = gasleft();
        uint256 mTailBatch = noticeExt.tryMaterializeNoticesForOrigin(sAfter, origAfter, afterIds, afterRecips);
        uint256 gTailBatchUsed = gTailBatch0 - gasleft();
        emit log_named_uint("tryMaterializeNoticesForOrigin tail-disabled gas", gTailBatchUsed);
        require(mTailBatch == 0 && gTailBatchUsed < 40_000, "tail-disabled batch must fast-return without Kernel scan");

        // Historical origin triggered BEFORE disable (origBefore < tail.effectiveFromTransitionId) MUST still materialize!
        bytes32 obHistSingle = keccak256("tail.before.single");
        vm.prank(PRODUCER_ADDR);
        require(
            noticeExt.tryMaterializeNoticeFromKernel(obHistSingle, sBefore, origBefore, recip),
            "historical trigger before disable must still materialize (single)"
        );
        (bool exHS,,,,,, uint48 trigHS, uint48 dueHS,,,) = noticeExt.getNoticeState(obHistSingle, 42_250);
        require(exHS && trigHS == 42_200 && dueHS == 42_350, "historical single window mismatch");

        bytes32[] memory histIds = new bytes32[](1);
        bytes32[] memory histRecips = new bytes32[](1);
        histIds[0] = keccak256("tail.before.batch");
        histRecips[0] = recip;
        vm.prank(PRODUCER_ADDR);
        require(
            noticeExt.tryMaterializeNoticesForOrigin(sBefore, origBefore, histIds, histRecips) == 1,
            "historical trigger before disable must still materialize (batch)"
        );
    }

    function testIsAppAdminRejectsZeroAddressEvenWhenApplicationAdminRevoked() public {
        require(!AVACommitmentRuleLib.isAppAdmin(applicationRegistry, APP, address(0)), "zero caller must be false");
        require(AVACommitmentRuleLib.isAppAdmin(applicationRegistry, APP, address(this)), "root admin must be true");

        // Revoke APP's applicationAdmin so applicationRegistry.applicationAdmin(APP) == address(0).
        applicationRegistry.revokeApplicationAdmin(APP);
        require(applicationRegistry.applicationAdmin(APP) == address(0), "app admin must be zero after revoke");
        require(
            !AVACommitmentRuleLib.isAppAdmin(applicationRegistry, APP, address(0)),
            "zero caller must remain false when applicationAdmin is zero"
        );
        require(AVACommitmentRuleLib.isAppAdmin(applicationRegistry, APP, address(this)), "root admin still true");
    }

    function testBatchCachesMixedActorsRolesActionsLazyMerkleAndDomainSeparator() public {
        (uint64 originState, uint64 originTx) = _createVestedOrigin("cache.mix.origin");

        // Set up a second actor, role, and action to exercise cache misses and hits across mixed slots.
        address actor2 = address(0xB204);
        bytes32 role2 = keccak256("ava.commitment.role.actor2.v1");
        bytes32 action2 = keccak256("ava.commitment.action.fulfill2.v1");
        bytes32 subj2 = keccak256("ava.commitment.subject.actor2.v1");
        identityRegistry.assignSubject(actor2, APP, role2, subj2, "test:actor2");
        authorityMatrix.setPermission(APP, role2, action2, true);

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_UNINTERRUPTED, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, true);

        // 1. Non-power-of-2 batch (5 slots) with mixed actors/roles/actions tests both cache hit/miss and lazy zeroHash.
        SlotSpec[] memory mix5 = new SlotSpec[](5);
        uint64[] memory mixEpochs = new uint64[](5);
        for (uint256 i = 0; i < 5; ++i) {
            mix5[i] = _defaultSlot(
                keccak256(abi.encode("cache.mix5.ob", i)),
                keccak256(abi.encode("cache.mix5.eff", i)),
                originState,
                originTx
            );
            if (i == 1 || i == 2) {
                mix5[i].actor = actor2;
                mix5[i].roleKey = role2;
                mix5[i].actionKey = action2;
                mix5[i].expectedSubjectId = subj2;
            }
        }
        bytes memory mixDa = _encodeDa(mix5);
        (AVABatchCommitmentExtension.BatchAuth memory authMix, bytes memory sigMix) = _signBatch(930, mixDa, mixEpochs);
        batchExt.settleBatch(930, mixDa, mixEpochs, authMix, sigMix);

        // Verify exact Merkle root for count=5 (depth=3) by independently hashing all 5 leaves + lazy zero nodes.
        bytes32[] memory l = new bytes32[](5);
        for (uint256 i = 0; i < 5; ++i) {
            l[i] = _leafHash(_buildLeaf(mix5[i], false, 0));
        }
        bytes32 z0 = bytes32(0);
        bytes32 z1 = _nodeHash(z0, z0);
        bytes32 n01 = _nodeHash(l[0], l[1]);
        bytes32 n23 = _nodeHash(l[2], l[3]);
        bytes32 n4z = _nodeHash(l[4], z0);
        bytes32 n0123 = _nodeHash(n01, n23);
        bytes32 n4zz = _nodeHash(n4z, z1);
        bytes32 expectedRoot5 = _nodeHash(n0123, n4zz);
        (,,,,,,, bytes32 actualRoot5,,,,,, uint16 count5, uint8 depth5) = batchExt.batches(930);
        require(count5 == 5 && depth5 == 3 && actualRoot5 == expectedRoot5, "count=5 lazy Merkle root mismatch");

        // Verify leaf 4 inclusion proof (uses z0 at lvl 0 and z1 at lvl 1).
        bytes32[] memory sib4 = new bytes32[](3);
        sib4[0] = z0;
        sib4[1] = z1;
        sib4[2] = n0123;
        require(batchExt.verifyLeafProof(930, 4, _buildLeaf(mix5[4], false, 0), sib4), "leaf 4 proof failed");

        // 2. Slot 0 valid actor1, slot 1 wrong expectedSubjectId -> must miss cache and revert SUBJECT_MISMATCH.
        SlotSpec[] memory badSubj = new SlotSpec[](2);
        badSubj[0] = _defaultSlot(keccak256("cache.badsubj.0"), keccak256("cache.badsubj.e0"), originState, originTx);
        badSubj[1] = _defaultSlot(keccak256("cache.badsubj.1"), keccak256("cache.badsubj.e1"), originState, originTx);
        badSubj[1].expectedSubjectId = keccak256("wrong.subject");
        bytes memory badSubjDa = _encodeDa(badSubj);
        uint64[] memory twoEp = _twoEpochs(0, 0);
        (AVABatchCommitmentExtension.BatchAuth memory aBS, bytes memory sBS) = _signBatch(931, badSubjDa, twoEp);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(1),
                uint8(AVACommitmentRuleLib.RefusalCode.SUBJECT_MISMATCH)
            )
        );
        batchExt.settleBatch(931, badSubjDa, twoEp, aBS, sBS);

        // 3. Slot 0 valid (role1, action1), slot 1 stale revocationEpoch on same (role1, action1) -> AUTHORITY_INTERRUPTED.
        SlotSpec[] memory badEpoch = new SlotSpec[](2);
        badEpoch[0] = _defaultSlot(keccak256("cache.badep.0"), keccak256("cache.badep.e0"), originState, originTx);
        badEpoch[1] = _defaultSlot(keccak256("cache.badep.1"), keccak256("cache.badep.e1"), originState, originTx);
        badEpoch[1].revocationEpochAtSelection = 1; // current epoch is 0
        bytes memory badEpDa = _encodeDa(badEpoch);
        (AVABatchCommitmentExtension.BatchAuth memory aBE, bytes memory sBE) = _signBatch(932, badEpDa, twoEp);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(1),
                uint8(AVACommitmentRuleLib.RefusalCode.AUTHORITY_INTERRUPTED)
            )
        );
        batchExt.settleBatch(932, badEpDa, twoEp, aBE, sBE);

        // 4. Slot 0 valid (role1, action1), slot 1 revoked (role2, action2) -> must miss perm cache and revert AUTHORITY_REVOKED.
        authorityMatrix.setPermission(APP, role2, action2, false);
        SlotSpec[] memory badPerm = new SlotSpec[](2);
        badPerm[0] = _defaultSlot(keccak256("cache.badperm.0"), keccak256("cache.badperm.e0"), originState, originTx);
        badPerm[1] = _defaultSlot(keccak256("cache.badperm.1"), keccak256("cache.badperm.e1"), originState, originTx);
        badPerm[1].actor = actor2;
        badPerm[1].roleKey = role2;
        badPerm[1].actionKey = action2;
        badPerm[1].expectedSubjectId = subj2;
        bytes memory badPermDa = _encodeDa(badPerm);
        (AVABatchCommitmentExtension.BatchAuth memory aBP, bytes memory sBP) = _signBatch(933, badPermDa, twoEp);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(1),
                uint8(AVACommitmentRuleLib.RefusalCode.AUTHORITY_REVOKED)
            )
        );
        batchExt.settleBatch(933, badPermDa, twoEp, aBP, sBP);

        // 5. Verify domainSeparator() matches EIP-712 on initial chainId and recomputes on chainId change.
        bytes32 typeHash =
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
        bytes32 nameHash = keccak256("AVA Batch Commitment Extension");
        bytes32 versionHash = keccak256("1");
        uint256 origChainId = 31337;
        require(block.chainid == origChainId, "unexpected default test chainId");
        bytes32 expectedInitialDs = keccak256(abi.encode(typeHash, nameHash, versionHash, origChainId, address(batchExt)));
        require(batchExt.domainSeparator() == expectedInitialDs, "initial domainSeparator mismatch");

        uint256 forkedChainId = 32674;
        vm.chainId(forkedChainId);
        bytes32 expectedForkedDs = keccak256(abi.encode(typeHash, nameHash, versionHash, forkedChainId, address(batchExt)));
        require(batchExt.domainSeparator() == expectedForkedDs, "forked domainSeparator mismatch");
        require(expectedForkedDs != expectedInitialDs, "forked domainSeparator must differ");
        vm.chainId(origChainId);
        require(batchExt.domainSeparator() == expectedInitialDs, "restored domainSeparator mismatch");
    }

    // -------------------------------------------------------------------------
    // 13. Axiom-6 Alignment: Multi-Hop Derivation, Auto-Notice Origin Cap,
    //     Append-Only Corrections, and Live Evidence/Dependency Pinning
    // -------------------------------------------------------------------------

    function testNoticeMultiHopNarrowingAndThreeStateUnknown() public {
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);

        vm.warp(50_000);
        noticeExt.setNoticeWindow(100);

        // Multi-hop: Vested -> Restored -> Downgraded
        (uint64 stMulti, uint64 origTx) = _createVestedOrigin("multihop.origin.1");
        vm.warp(50_050);
        _restoreDowngradedState(stMulti, origTx, requestPackageId, APP, verifierAuth);
        uint256 restoredTx = kernel.getRecognisedStateReference(stMulti).lastTransitionId;

        bytes32 obMulti = keccak256("multihop.ob.1");
        // While at Restored (no narrowing yet), deriveNoticeFromKernel returns DERIVATION_UNKNOWN (not NOT_TRIGGERED!).
        (uint8 stAtRest, bool trigAtRest,,,,,,,,,,) =
            noticeExt.deriveNoticeFromKernel(obMulti, stMulti, origTx, 50_060);
        require(stAtRest == noticeExt.DERIVATION_UNKNOWN() && !trigAtRest, "Vested->Restored must be UNKNOWN");

        // Now narrow Restored -> Downgraded at t=50_100: multi-hop chain catches Downgraded as TRIGGERED!
        vm.warp(50_100);
        _downgradeVestedState(stMulti, restoredTx, requestPackageId, APP, verifierAuth);
        uint256 downTx = kernel.getRecognisedStateReference(stMulti).lastTransitionId;

        (uint8 stAfter, bool trigAfter,, bool wcAfter, bool owedAfter,,,, uint48 taAfter, uint48 daAfter,,) =
            noticeExt.deriveNoticeFromKernel(obMulti, stMulti, origTx, 50_120);
        require(
            stAfter == noticeExt.DERIVATION_TRIGGERED() && trigAfter && wcAfter && owedAfter && taAfter == 50_100
                && daAfter == 50_200,
            "multi-hop Vested->Restored->Downgraded must derive TRIGGERED at t=50_100"
        );
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(obMulti, stMulti, origTx, recip);
        (,, uint64 provTrig,) = noticeExt.noticeProvenance(obMulti);
        require(provTrig == downTx, "multi-hop provenance must pin Downgraded transition");
    }

    function testSettleBatchCapsInlineAutoNoticesAt16OriginsAndEmitsDeferred() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        vm.warp(51_000);
        noticeExt.setNoticeWindow(120);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);

        uint256 total = 18;
        SlotSpec[] memory slots = new SlotSpec[](total);
        uint64[] memory epochs = new uint64[](total);
        uint64[] memory origins = new uint64[](total);
        uint64[] memory origTxs = new uint64[](total);

        for (uint256 i = 0; i < total; ++i) {
            (uint64 stId, uint64 txId) = _createVestedOrigin(string.concat("cap16.origin.", _uintToString(i)));
            origins[i] = stId;
            origTxs[i] = txId;
            _downgradeVestedState(stId, txId, requestPackageId, APP, verifierAuth);
            slots[i] = _defaultSlot(
                keccak256(abi.encode("cap16.ob", i)),
                keccak256(abi.encode("cap16.eff", i)),
                stId,
                txId
            );
            epochs[i] = 0;
        }

        bytes memory da = _encodeDa(slots);
        (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig) = _signBatch(950, da, epochs);

        vm.recordLogs();
        batchExt.settleBatch(950, da, epochs, auth, sig);
        CommitmentTestVm.Log[] memory logs = vm.getRecordedLogs();

        bytes32 deferredTopic = keccak256("BatchNoticeMaterializationDeferred(uint256,uint64,uint64,uint256)");
        uint256 deferredCount;
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(batchExt) && logs[i].topics[0] == deferredTopic) {
                ++deferredCount;
            }
        }
        require(deferredCount == 2, "origins beyond MAX_AUTO_NOTICE_ORIGINS (16) must emit Deferred event");

        for (uint256 i = 0; i < 16; ++i) {
            (bool ex, bool owed,,,,,,,,,) = noticeExt.getNoticeState(slots[i].obligationId, 51_010);
            require(ex && owed, "first 16 origins must materialize inline");
        }
        for (uint256 i = 16; i < total; ++i) {
            (bool ex,,,,,,,,,,) = noticeExt.getNoticeState(slots[i].obligationId, 51_010);
            require(!ex, "origins 17..18 must be deferred rather than materialized inline");
            // Operator can still materialize deferred notices afterwards.
            vm.prank(PRODUCER_ADDR);
            noticeExt.materializeNoticeFromKernel(
                slots[i].obligationId, origins[i], origTxs[i], batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR)
            );
            (bool exAfter, bool owedAfter,,,,,,,,,) = noticeExt.getNoticeState(slots[i].obligationId, 51_010);
            require(exAfter && owedAfter, "deferred notice must materialize cleanly afterwards");
        }
    }

    function testNoticeAppendOnlyCorrectionsPreserveOriginalRecord() public {
        bytes32 ob = keccak256("corr.notice.ob");
        bytes32 recip1 = keccak256("corr.notice.recip.1");
        bytes32 recip2 = keccak256("corr.notice.recip.2");
        bytes32 proof1 = keccak256("corr.notice.proof.1");
        bytes32 proof2 = keccak256("corr.notice.proof.2");

        vm.warp(4);
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(ob, 1, 3, recip1);
        vm.prank(PRODUCER_ADDR);
        noticeExt.deliverNoticeWithProof(ob, 3, proof1);

        // Snapshot raw immutable slot 1 after initial delivery.
        bytes32 origSlot = vm.load(address(noticeExt), keccak256(abi.encode(ob, uint256(1))));

        // Unauthorized caller cannot append correction.
        vm.prank(OUTSIDER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NotAuthorisedActor.selector, OUTSIDER_ADDR));
        noticeExt.recordNoticeCorrection(
            ob, AVANoticeObligationExtension.NoticeCorrectionKind.AmendDetails, 1, 5, recip2, 0, false, bytes32(0), keccak256("unauth")
        );

        // 1. AmendDetails extends dueAt 3 -> 5 and updates recipient without mutating notices[ob].
        vm.warp(10);
        vm.prank(RESOLVER_ADDR);
        uint64 c1 = noticeExt.recordNoticeCorrection(
            ob,
            AVANoticeObligationExtension.NoticeCorrectionKind.AmendDetails,
            1,
            5,
            recip2,
            0,
            false,
            bytes32(0),
            keccak256("corr.amend.details")
        );
        require(c1 == 1, "first notice correction id");
        require(vm.load(address(noticeExt), keccak256(abi.encode(ob, uint256(1)))) == origSlot, "original slot mutated on AmendDetails");
        (bool ex1, bool owed1, bool closed1, bool voided1,, bool onTime1, uint48 trig1, uint48 due1, uint48 act1, uint48 cls1, uint64 latest1)
        = noticeExt.getNoticeState(ob, 10);
        require(
            ex1 && !owed1 && closed1 && !voided1 && onTime1 && trig1 == 1 && due1 == 5 && act1 == 3 && cls1 == 4
                && latest1 == 1,
            "AmendDetails effective state mismatch"
        );
        AVANoticeObligationExtension.EffectiveNotice memory eff1 = noticeExt.effectiveNotice(ob);
        require(
            eff1.exists && eff1.closed && !eff1.voided && eff1.dueAt == 5 && eff1.recipientHash == recip2
                && eff1.deliveryRef == proof1 && eff1.latestCorrectionId == 1,
            "effectiveNotice after AmendDetails mismatch"
        );

        // 2. AmendDelivery reopens delivery (closed=false), then deliverNoticeWithProof appends new closure without overwriting slot 1.
        vm.prank(RESOLVER_ADDR);
        uint64 c2 = noticeExt.recordNoticeCorrection(
            ob,
            AVANoticeObligationExtension.NoticeCorrectionKind.AmendDelivery,
            0,
            0,
            bytes32(0),
            0,
            false,
            bytes32(0),
            keccak256("corr.reopen.delivery")
        );
        require(c2 == 2, "second notice correction id");
        (, bool owed2, bool closed2,,,,,,,, uint64 latest2) = noticeExt.getNoticeState(ob, 10);
        require(owed2 && !closed2 && latest2 == 2, "reopened notice must be owed");
        AVANoticeObligationExtension.EffectiveNotice memory eff2 = noticeExt.effectiveNotice(ob);
        require(!eff2.closed && eff2.deliveryRef == bytes32(0) && eff2.recipientHash == recip2, "effectiveNotice after reopen");

        vm.warp(12);
        vm.prank(PRODUCER_ADDR);
        noticeExt.deliverNoticeWithProof(ob, 6, proof2);
        require(vm.load(address(noticeExt), keccak256(abi.encode(ob, uint256(1)))) == origSlot, "original slot mutated on redelivery");
        (, bool owed3, bool closed3, bool voided3,, bool onTime3,, uint48 due3, uint48 act3, uint48 cls3, uint64 latest3)
        = noticeExt.getNoticeState(ob, 12);
        require(!owed3 && closed3 && !voided3 && !onTime3 && due3 == 5 && act3 == 6 && cls3 == 12 && latest3 == 3, "redelivered state mismatch");
        AVANoticeObligationExtension.EffectiveNotice memory eff3 = noticeExt.effectiveNotice(ob);
        require(eff3.closed && eff3.deliveryRef == proof2 && eff3.recipientHash == recip2 && eff3.latestCorrectionId == 3, "effectiveNotice after redelivery");

        // 3. VoidNotice formally voids the notice while keeping original notices[ob] intact; duplicate VoidNotice reverts NoticeVoided.
        vm.prank(RESOLVER_ADDR);
        uint64 c4 = noticeExt.recordNoticeCorrection(
            ob,
            AVANoticeObligationExtension.NoticeCorrectionKind.VoidNotice,
            0,
            0,
            bytes32(0),
            0,
            false,
            bytes32(0),
            keccak256("corr.void.notice")
        );
        require(c4 == 4, "fourth notice correction id");
        require(vm.load(address(noticeExt), keccak256(abi.encode(ob, uint256(1)))) == origSlot, "original slot mutated on VoidNotice");
        (bool ex4, bool owed4, bool closed4, bool voided4,,,,,,, uint64 latest4) = noticeExt.getNoticeState(ob, 12);
        require(ex4 && !owed4 && !closed4 && voided4 && latest4 == 4, "voided notice state mismatch");
        AVANoticeObligationExtension.EffectiveNotice memory eff4 = noticeExt.effectiveNotice(ob);
        require(eff4.voided && !eff4.closed && eff4.deliveryRef == bytes32(0) && eff4.latestCorrectionId == 4, "effectiveNotice after VoidNotice");
        vm.prank(RESOLVER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeVoided.selector, ob));
        noticeExt.recordNoticeCorrection(
            ob,
            AVANoticeObligationExtension.NoticeCorrectionKind.VoidNotice,
            0,
            0,
            bytes32(0),
            0,
            false,
            bytes32(0),
            keccak256("corr.void.duplicate")
        );
        (uint8 derVoid, bool trigVoid,,,,,,,,,,) = noticeExt.deriveNoticeFromKernel(ob, 1, 1, 12);
        require(derVoid == noticeExt.DERIVATION_NOT_TRIGGERED() && !trigVoid, "voided notice must derive NOT_TRIGGERED");
    }

    function testProducedAppendOnlyCorrectionsPreserveOriginalReport() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("corr.produced.origin");
        bytes32 ob = keccak256("corr.produced.ob");
        bytes32 eff0 = keccak256("corr.produced.eff0");
        bytes32 eff1 = keccak256("corr.produced.eff1");
        bytes32 eff2 = keccak256("corr.produced.eff2");

        SlotSpec memory spec0 = _defaultSlot(ob, eff0, originStateId, originTxId);
        _settleSingleSlot(960, spec0);

        vm.warp(1_050);
        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(ob, eff0, 1_040);
        require(trackGuard.obligationEffectHash(ob) == eff0 && trackGuard.obligationProducedAt(ob) == 1_040, "orig report");

        // 1. AmendEffect appends correction without mutating immutable obligationEffectHash / obligationProducedAt.
        vm.warp(1_060);
        vm.prank(RESOLVER_ADDR);
        uint64 pc1 = trackGuard.recordProducedCorrection(
            ob, AVADispatchTrackGuard.ProducedCorrectionKind.AmendEffect, eff1, 1_045, keccak256("corr.amend.eff")
        );
        require(pc1 == 1, "first produced correction id");
        require(trackGuard.obligationEffectHash(ob) == eff0 && trackGuard.obligationProducedAt(ob) == 1_040, "original produced record mutated");
        (bool prod1, bool disp1, bytes32 eh1, uint48 occ1, uint64 lcid1) = trackGuard.effectiveProducedRecord(ob);
        require(prod1 && !disp1 && eh1 == eff1 && occ1 == 1_045 && lcid1 == 1, "AmendEffect effective record mismatch");

        // Old eff0 leaf is rejected because effectiveEffectHash is now eff1.
        bytes32[] memory emptySibs = new bytes32[](0);
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leaf0 = _buildLeaf(spec0, false, 0);
        vm.expectRevert(
            abi.encodeWithSelector(AVABatchCommitmentExtension.LeafAttemptExcluded.selector, ob, uint64(0), uint64(0))
        );
        batchExt.materializeLeaf(960, 0, leaf0, emptySibs);

        // 2. DisputeProduced marks effective produced record disputed.
        vm.prank(RESOLVER_ADDR);
        uint64 pc2 = trackGuard.recordProducedCorrection(
            ob, AVADispatchTrackGuard.ProducedCorrectionKind.DisputeProduced, bytes32(0), 0, keccak256("corr.dispute")
        );
        require(pc2 == 2, "second produced correction id");
        (bool prod2, bool disp2, bytes32 eh2,, uint64 lcid2) = trackGuard.effectiveProducedRecord(ob);
        require(prod2 && disp2 && eh2 == eff1 && lcid2 == 2, "DisputeProduced state mismatch");

        // 3. VoidAndReopen advances handoffEpoch 0 -> 1, reopens dispatch, and preserves original report even after epoch-1 production!
        vm.prank(RESOLVER_ADDR);
        uint64 pc3 = trackGuard.recordProducedCorrection(
            ob, AVADispatchTrackGuard.ProducedCorrectionKind.VoidAndReopen, bytes32(0), 0, keccak256("corr.void.reopen")
        );
        require(pc3 == 3, "third produced correction id");
        (uint8 tr3, uint8 st3,, uint64 ep3) = trackGuard.dispatchStates(ob);
        require(tr3 == trackGuard.TRACK_NONE() && st3 == trackGuard.STAGE_NONE() && ep3 == 1, "reopened dispatch state");
        (bool prod3,,,,) = trackGuard.effectiveProducedRecord(ob);
        require(!prod3, "reopened obligation must not report produced");

        // Settle & produce epoch 1 with eff2 -> original obligationEffectHash stays eff0, effectiveProducedRecord returns eff2!
        SlotSpec memory spec1 = _defaultSlot(ob, eff2, originStateId, originTxId);
        SlotSpec[] memory slots1 = new SlotSpec[](1);
        slots1[0] = spec1;
        bytes memory da1 = _encodeDa(slots1);
        uint64[] memory epochs1 = _singleEpoch(1);
        (AVABatchCommitmentExtension.BatchAuth memory auth1, bytes memory sig1) = _signBatch(961, da1, epochs1);
        batchExt.settleBatch(961, da1, epochs1, auth1, sig1);

        vm.warp(1_070);
        vm.prank(PRODUCER_ADDR);
        trackGuard.markObligationProduced(ob, eff2, 1_065);
        require(trackGuard.obligationEffectHash(ob) == eff0 && trackGuard.obligationProducedAt(ob) == 1_040, "immutable first report overwritten");
        (bool prod4, bool disp4, bytes32 eh4, uint48 occ4, uint64 lcid4) = trackGuard.effectiveProducedRecord(ob);
        require(prod4 && !disp4 && eh4 == eff2 && occ4 == 1_065 && lcid4 == 3, "epoch-1 effective produced record mismatch");

        // Epoch-1 leaf materializes cleanly with eff2!
        uint256 matId = batchExt.materializeLeaf(961, 0, _buildLeaf(spec1, false, 1), emptySibs);
        require(kernel.getRecognisedStateReference(matId).status == AVACoreTypes.RecognisedStateStatus.Challengeable, "epoch-1 materialize");
    }

    function testAssessmentCurrentChecksEvidenceAndDependenciesAndMaterializeLeafPinsOrigin() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);

        // 1. Upstream state A -> dependent origin state B.
        (uint64 upstreamState, uint64 upstreamTx) = _createVestedOrigin("dep.upstream.A");
        (uint64 depOriginState, uint64 depOriginTx) = _createDependentVestedOrigin("dep.origin.B", upstreamState, upstreamTx);
        require(batchExt.isAssessmentCurrent(depOriginState, depOriginTx), "live dependent origin must be current");

        // Settle leaf referencing live depOriginState and materialize -> pins (depOriginState, depOriginTx) in Core DEPENDENCIES!
        bytes32 obDep = keccak256("dep.mat.ob");
        SlotSpec memory specDep = _defaultSlot(obDep, keccak256("dep.mat.eff"), depOriginState, depOriginTx);
        _settleSingleSlot(970, specDep);

        bytes32[] memory emptySibs = new bytes32[](0);
        uint256 matStateId = batchExt.materializeLeaf(970, 0, _buildLeaf(specDep, false, 0), emptySibs);
        uint256 matObjId = kernel.getRecognisedStateReference(matStateId).governedObjectId;
        AVACoreTypes.SourceOccurrence[] memory pinned = kernel.DEPENDENCIES().getDependencies(matObjId);
        require(
            pinned.length == 1 && pinned[0].recognisedStateId == depOriginState && pinned[0].transitionId == depOriginTx,
            "materializeLeaf must pin live origin in AVARecognitionDependencies"
        );
        require(kernel.DEPENDENCIES().dependenciesCurrent(matObjId), "pinned materialized object must be current initially");

        // Downgrading upstream state A invalidates BOTH isAssessmentCurrent(depOriginState) AND dependenciesCurrent(matObjId)!
        _downgradeVestedState(upstreamState, upstreamTx, requestPackageId, APP, verifierAuth);
        require(!batchExt.isAssessmentCurrent(depOriginState, depOriginTx), "upstream downgrade must invalidate isAssessmentCurrent");
        require(!kernel.DEPENDENCIES().dependenciesCurrent(matObjId), "upstream downgrade must invalidate materialized leaf dependency");

        // 2. Revoking evidence on a live Vested origin immediately fails isAssessmentCurrent and blocks AtExecution!
        (uint64 evOriginState, uint64 evOriginTx) = _createVestedOrigin("dep.evidence.C");
        require(batchExt.isAssessmentCurrent(evOriginState, evOriginTx), "fresh origin current");
        uint256 evId = kernel.getRecognisedStateReference(evOriginState).evidenceReceiptId;
        vm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            evId,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("dep.ev.revoke"),
            "test:revoke"
        );
        require(!batchExt.isAssessmentCurrent(evOriginState, evOriginTx), "revoked evidence must fail isAssessmentCurrent");

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        _expectSingleSlotViolation(
            971,
            _defaultSlot(keccak256("dep.ev.blocked"), keccak256("dep.ev.eff"), evOriginState, evOriginTx),
            uint8(AVACommitmentRuleLib.RefusalCode.ASSESSMENT_INVALID)
        );

        // 3. Under at_selection, an already-downgraded origin leaf still materializes cleanly (dependencyPinned=false) for challengeability!
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        bytes32 obDown = keccak256("dep.down.challengeable");
        SlotSpec memory specDown = _defaultSlot(obDown, keccak256("dep.down.eff"), evOriginState, evOriginTx);
        _settleSingleSlot(972, specDown);
        uint256 matDownState = batchExt.materializeLeaf(972, 0, _buildLeaf(specDown, true, 0), emptySibs);
        uint256 matDownObj = kernel.getRecognisedStateReference(matDownState).governedObjectId;
        require(
            kernel.getRecognisedStateReference(matDownState).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "downgraded at_selection leaf must still materialize as Challengeable"
        );
        require(kernel.DEPENDENCIES().getDependencies(matDownObj).length == 0, "unpinnable downgraded origin skips dep pin");

        // 4. Valid live origin at exact MAX_TRAVERSAL (depth 64) settles under at_execution AND materializes cleanly
        //    by degrading to dependencyPinned=false rather than reverting on the 65th traversal edge.
        (uint64 chainState, uint64 chainTx) = _createVestedOrigin("dep.depth64.0");
        for (uint256 d = 1; d <= 64; ++d) {
            (chainState, chainTx) =
                _createDependentVestedOrigin(string.concat("dep.depth64.", _uintToString(d)), chainState, chainTx);
        }
        require(batchExt.isAssessmentCurrent(chainState, chainTx), "depth-64 live origin must be current");
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        bytes32 obD64 = keccak256("dep.depth64.ob");
        SlotSpec memory specD64 = _defaultSlot(obD64, keccak256("dep.depth64.eff"), chainState, chainTx);
        _settleSingleSlot(973, specD64);
        uint256 matD64State = batchExt.materializeLeaf(973, 0, _buildLeaf(specD64, false, 0), emptySibs);
        uint256 matD64Obj = kernel.getRecognisedStateReference(matD64State).governedObjectId;
        require(
            kernel.getRecognisedStateReference(matD64State).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "depth-64 leaf must still materialize as Challengeable"
        );
        require(
            kernel.DEPENDENCIES().getDependencies(matD64Obj).length == 0,
            "depth-64 leaf falls back cleanly to unpinned registration instead of reverting at edge 65"
        );
    }

    function testMaterializeLeafOnlyDegradesOnInvalidStateAndReRevertsOtherErrors() public {
        (uint64 originState, uint64 originTx) = _createVestedOrigin("dep.narrow.catch");
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        SlotSpec memory spec =
            _defaultSlot(keccak256("dep.narrow.ob"), keccak256("dep.narrow.eff"), originState, originTx);
        _settleSingleSlot(974, spec);
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leaf = _buildLeaf(spec, false, 0);
        bytes32[] memory emptySibs = new bytes32[](0);
        bytes memory depRegCall =
            abi.encodeWithSelector(AVAGovernanceKernel.registerGovernedObjectWithDependencies.selector);

        // 1. Empty revert (e.g. out-of-gas in subcall) must re-revert verbatim instead of degrading to unpinned.
        vm.mockCallRevert(address(kernel), depRegCall, "");
        vm.expectRevert("");
        batchExt.materializeLeaf(974, 0, leaf, emptySibs);
        require(batchExt.materializedStateId(batchExt.leafKeyFor(974, 0)) == 0, "empty revert materialized leaf");

        // 2. Non-InvalidState 36-byte revert must re-revert verbatim.
        bytes memory unknownRefErr =
            abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(originState));
        vm.mockCallRevert(address(kernel), depRegCall, unknownRefErr);
        vm.expectRevert(unknownRefErr);
        batchExt.materializeLeaf(974, 0, leaf, emptySibs);

        // 3. NotAuthorised revert must re-revert verbatim.
        bytes memory notAuthErr = abi.encodeWithSelector(
            AVACoreTypes.NotAuthorised.selector, address(batchExt), AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT
        );
        vm.mockCallRevert(address(kernel), depRegCall, notAuthErr);
        vm.expectRevert(notAuthErr);
        batchExt.materializeLeaf(974, 0, leaf, emptySibs);

        // 4. Clearing mocks lets the real dependency-pinned registration succeed.
        vm.clearMockedCalls();
        uint256 matState = batchExt.materializeLeaf(974, 0, leaf, emptySibs);
        uint256 matObj = kernel.getRecognisedStateReference(matState).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(matObj).length == 1, "live origin should remain pinned");
    }

    function testMaterializeLeafDegradesOnOriginAndAncestorPackageDriftWhileStayingFailClosed() public {
        bytes32 driftWorkflow = keccak256("ava.commitment.test.workflow.drift.v1");
        DriftableApplicationModule driftMod = new DriftableApplicationModule(APP);
        uint256 driftPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                driftWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("ava.commitment.test.drift.compat.v1"),
                "test:drift-pkg"
            ),
            _coreBindings(driftMod)
        );

        // 1. Direct origin state under driftPkgId, dependent child origin under requestPackageId, plus healthy origin.
        (uint64 directState, uint64 directTx) = _createVestedOriginInPackage("drift.direct.origin", driftWorkflow, driftPkgId);
        (uint64 childState, uint64 childTx) = _createDependentVestedOrigin("drift.child.origin", directState, directTx);
        (uint64 healthyState, uint64 healthyTx) = _createVestedOrigin("drift.healthy.origin");

        require(batchExt.isAssessmentCurrent(directState, directTx), "direct drift origin initially current");
        require(batchExt.isAssessmentCurrent(childState, childTx), "child origin initially current");

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        SlotSpec memory specDirect =
            _defaultSlot(keccak256("drift.direct.ob"), keccak256("drift.direct.eff"), directState, directTx);
        SlotSpec memory specChild =
            _defaultSlot(keccak256("drift.child.ob"), keccak256("drift.child.eff"), childState, childTx);
        SlotSpec memory specHealthy =
            _defaultSlot(keccak256("drift.healthy.ob"), keccak256("drift.healthy.eff"), healthyState, healthyTx);
        _settleSingleSlot(975, specDirect);
        _settleSingleSlot(976, specChild);
        _settleSingleSlot(977, specHealthy);

        bytes32[] memory emptySibs = new bytes32[](0);
        bytes32 leafMatTopic =
            keccak256("LeafMaterialized(uint256,uint256,uint256,bytes32,bytes32,bool,bool,address)");

        // 2. Drift driftPkgId after batch settlement.
        driftMod.drift(keccak256("drifted.module.config.v2"));

        // (a1) Direct origin package drift: isAssessmentCurrent stays fail-closed (reverts InvalidState),
        //      while materializeLeaf succeeds cleanly with dependencyPinned == false.
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, driftPkgId));
        batchExt.isAssessmentCurrent(directState, directTx);

        vm.recordLogs();
        uint256 matDirectState = batchExt.materializeLeaf(975, 0, _buildLeaf(specDirect, false, 0), emptySibs);
        require(
            kernel.getRecognisedStateReference(matDirectState).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "direct drifted origin leaf must materialize as Challengeable"
        );
        uint256 matDirectObj = kernel.getRecognisedStateReference(matDirectState).governedObjectId;
        require(
            kernel.DEPENDENCIES().getDependencies(matDirectObj).length == 0,
            "direct drifted origin must degrade to unpinned"
        );
        require(!_readLeafMaterializedPinned(vm.getRecordedLogs(), leafMatTopic, 975), "direct event dependencyPinned must be false");

        // (a2) Ancestor package drift: isAssessmentCurrent stays fail-closed (reverts InvalidState),
        //      while materializeLeaf succeeds cleanly with dependencyPinned == false.
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, driftPkgId));
        batchExt.isAssessmentCurrent(childState, childTx);

        vm.recordLogs();
        uint256 matChildState = batchExt.materializeLeaf(976, 0, _buildLeaf(specChild, false, 0), emptySibs);
        require(
            kernel.getRecognisedStateReference(matChildState).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "ancestor drifted origin leaf must materialize as Challengeable"
        );
        uint256 matChildObj = kernel.getRecognisedStateReference(matChildState).governedObjectId;
        require(
            kernel.DEPENDENCIES().getDependencies(matChildObj).length == 0,
            "ancestor drifted origin must degrade to unpinned"
        );
        require(!_readLeafMaterializedPinned(vm.getRecordedLogs(), leafMatTopic, 976), "child event dependencyPinned must be false");

        // (b) Non-InvalidState errors from EVIDENCE.isEvidenceAvailableForPackage during materializeLeaf
        //     must re-revert verbatim (never silently degrade).
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafHealthy = _buildLeaf(specHealthy, false, 0);
        uint256 healthyEvId = kernel.getRecognisedStateReference(healthyState).evidenceReceiptId;
        bytes memory evAvailCall = abi.encodeWithSelector(
            AVAEvidenceRegistry.isEvidenceAvailableForPackage.selector, healthyEvId, requestPackageId
        );

        // Empty revert (e.g. OOG) re-reverts verbatim.
        vm.mockCallRevert(address(evidenceRegistry), evAvailCall, "");
        vm.expectRevert("");
        batchExt.materializeLeaf(977, 0, leafHealthy, emptySibs);
        require(batchExt.materializedStateId(batchExt.leafKeyFor(977, 0)) == 0, "empty evidence revert materialized leaf");

        // Non-InvalidState 36-byte error re-reverts verbatim.
        bytes memory unknownRefErr = abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, healthyEvId);
        vm.mockCallRevert(address(evidenceRegistry), evAvailCall, unknownRefErr);
        vm.expectRevert(unknownRefErr);
        batchExt.materializeLeaf(977, 0, leafHealthy, emptySibs);

        // Arbitrary custom policy error re-reverts verbatim.
        bytes memory customPolicyErr = abi.encodeWithSignature("UnexpectedPolicyFailure(uint256)", uint256(77));
        vm.mockCallRevert(address(evidenceRegistry), evAvailCall, customPolicyErr);
        vm.expectRevert(customPolicyErr);
        batchExt.materializeLeaf(977, 0, leafHealthy, emptySibs);
        require(batchExt.materializedStateId(batchExt.leafKeyFor(977, 0)) == 0, "custom policy revert materialized leaf");

        // Clearing mocks lets the healthy leaf materialize with dependencyPinned == true.
        vm.clearMockedCalls();
        vm.recordLogs();
        uint256 matHealthyState = batchExt.materializeLeaf(977, 0, leafHealthy, emptySibs);
        uint256 matHealthyObj = kernel.getRecognisedStateReference(matHealthyState).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(matHealthyObj).length == 1, "healthy leaf must stay pinned");
        require(_readLeafMaterializedPinned(vm.getRecordedLogs(), leafMatTopic, 977), "healthy event dependencyPinned must be true");
    }

    function testMaterializeLeafPreservesDependencyWhenEvidencePolicyRevertsInvalidState() public {
        address evPolicy = packageRegistry.getModule(requestPackageId, AVACapabilityKeys.EVIDENCE_POLICY);
        bytes32[] memory sibs = new bytes32[](0);

        // 1. Direct origin: two distinct leaves sharing the same live vested origin.
        (uint64 s, uint64 t) = _createVestedOrigin("policy.fault.direct.origin");
        SlotSpec memory spec1 = _defaultSlot(keccak256("ob-pol-1"), keccak256("eff-pol-1"), s, t);
        SlotSpec memory spec2 = _defaultSlot(keccak256("ob-pol-2"), keccak256("eff-pol-2"), s, t);
        SlotSpec memory spec3 = _defaultSlot(keccak256("ob-pol-3"), keccak256("eff-pol-3"), s, t);
        _settleSingleSlot(5411, spec1);
        _settleSingleSlot(5412, spec2);

        uint256 m1 = batchExt.materializeLeaf(5411, 0, _buildLeaf(spec1, false, 0), sibs);
        uint256 o1 = kernel.getRecognisedStateReference(m1).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(o1).length == 1, "healthy first leaf must pin origin");

        bytes memory directPolicyCall = _encodeEvidenceUseCallForState(s);
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leaf2 = _buildLeaf(spec2, false, 0);
        SlotSpec[] memory otherSlots = new SlotSpec[](1);
        otherSlots[0] = spec3;
        bytes memory otherDa = _encodeDa(otherSlots);
        uint64[] memory otherEpochs = _singleEpoch(0);
        (AVABatchCommitmentExtension.BatchAuth memory otherAuth, bytes memory otherSig) =
            _signBatch(5413, otherDa, otherEpochs);

        // Simulate transient InvalidState(789012) AND spoofed InvalidState(requestPackageId) from evidence policy.
        uint256[2] memory directFaultIds = [uint256(789012), requestPackageId];
        for (uint256 i = 0; i < directFaultIds.length; ++i) {
            bytes memory policyErr = abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, directFaultIds[i]);
            vm.mockCallRevert(evPolicy, directPolicyCall, policyErr);

            // Registry itself propagates the policy error.
            uint256 evId = kernel.getRecognisedStateReference(s).evidenceReceiptId;
            vm.expectRevert(policyErr);
            evidenceRegistry.isEvidenceAvailableForPackage(evId, requestPackageId);

            vm.expectRevert(policyErr);
            batchExt.isAssessmentCurrent(s, t);

            vm.expectRevert(policyErr);
            batchExt.materializeLeaf(5412, 0, leaf2, sibs);
            require(batchExt.materializedStateId(batchExt.leafKeyFor(5412, 0)) == 0, "policy fault must not materialize unpinned leaf");

            batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
            vm.expectRevert(policyErr);
            batchExt.settleBatch(5413, otherDa, otherEpochs, otherAuth, otherSig);

            batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
            vm.expectRevert(policyErr);
            batchExt.settleBatch(5413, otherDa, otherEpochs, otherAuth, otherSig);
        }

        // Clear mock -> source is current, second leaf materializes exactly once with 1 pin, duplicate reverts, downgrade invalidates both.
        vm.clearMockedCalls();
        require(batchExt.isAssessmentCurrent(s, t), "recovered direct origin must be current");
        uint256 m2 = batchExt.materializeLeaf(5412, 0, leaf2, sibs);
        uint256 o2 = kernel.getRecognisedStateReference(m2).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(o2).length == 1, "recovered second leaf must pin origin");
        vm.expectRevert(
            abi.encodeWithSelector(AVABatchCommitmentExtension.AlreadyMaterialized.selector, batchExt.leafKeyFor(5412, 0), m2)
        );
        batchExt.materializeLeaf(5412, 0, leaf2, sibs);

        _downgradeVestedState(s, t, requestPackageId, APP, _authority(ROLE_VERIFIER));
        require(!kernel.DEPENDENCIES().dependenciesCurrent(o1), "downgrade must invalidate first leaf");
        require(!kernel.DEPENDENCIES().dependenciesCurrent(o2), "downgrade must invalidate recovered second leaf");

        // 2. Ancestor evidence policy fault during registerGovernedObjectWithDependencies:
        //    also verify an unrelated drifted package ID cannot be spoofed to bypass pinning.
        bytes32 unrelatedWorkflow = keccak256("ava.commitment.test.workflow.unrelated.drift.v1");
        DriftableApplicationModule unrelatedDriftMod = new DriftableApplicationModule(APP);
        uint256 unrelatedDriftPkg = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                unrelatedWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("ava.commitment.test.unrelated.drift.compat.v1"),
                "test:unrelated-drift"
            ),
            _coreBindings(unrelatedDriftMod)
        );
        unrelatedDriftMod.drift(keccak256("unrelated.drifted.v2"));

        (uint64 upState, uint64 upTx) = _createVestedOrigin("policy.fault.ancestor.up");
        (uint64 childState, uint64 childTx) = _createDependentVestedOrigin("policy.fault.ancestor.child", upState, upTx);
        SlotSpec memory specChild = _defaultSlot(keccak256("ob-pol-child"), keccak256("eff-pol-child"), childState, childTx);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        _settleSingleSlot(5414, specChild);
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafChild = _buildLeaf(specChild, false, 0);

        bytes memory ancestorPolicyCall = _encodeEvidenceUseCallForState(upState);
        uint256 nextObjId = kernel.nextGovernedObjectId();
        uint256[4] memory ancFaultIds = [uint256(789012), requestPackageId, nextObjId, unrelatedDriftPkg];
        for (uint256 i = 0; i < ancFaultIds.length; ++i) {
            bytes memory ancErr = abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, ancFaultIds[i]);
            vm.mockCallRevert(evPolicy, ancestorPolicyCall, ancErr);

            vm.expectRevert(ancErr);
            batchExt.materializeLeaf(5414, 0, leafChild, sibs);
            require(
                batchExt.materializedStateId(batchExt.leafKeyFor(5414, 0)) == 0,
                "ancestor policy fault must not materialize unpinned leaf"
            );
        }

        // Clear mock -> child leaf materializes cleanly once with 1 pin, and upstream downgrade invalidates it.
        vm.clearMockedCalls();
        uint256 mChild = batchExt.materializeLeaf(5414, 0, leafChild, sibs);
        uint256 oChild = kernel.getRecognisedStateReference(mChild).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(oChild).length == 1, "recovered child leaf must pin origin");
        _downgradeVestedState(upState, upTx, requestPackageId, APP, _authority(ROLE_VERIFIER));
        require(!kernel.DEPENDENCIES().dependenciesCurrent(oChild), "upstream downgrade must invalidate recovered child leaf");
    }

    function testMaterializeLeafPreservesDependencyOnTemporaryModuleReadFailures() public {
        bytes32 faultWorkflow = keccak256("ava.commitment.test.workflow.modfault.v1");
        DriftableApplicationModule faultMod = new DriftableApplicationModule(APP);
        uint256 faultPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                faultWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("ava.commitment.test.modfault.compat.v1"),
                "test:modfault-pkg"
            ),
            _coreBindings(faultMod)
        );
        kernel.bindSourceBoundTransitionRequester(faultPkgId, address(transitionRequester));

        // Live origin in faultPkgId, dependent child origin in requestPackageId, and a normally materialized control.
        (uint64 originState, uint64 originTx) =
            _createVestedOriginInPackage("modfault.origin", faultWorkflow, faultPkgId);
        (uint64 childState, uint64 childTx) = _createDependentVestedOrigin("modfault.child", originState, originTx);

        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        SlotSpec memory specControl =
            _defaultSlot(keccak256("modfault.ctrl.ob"), keccak256("modfault.ctrl.eff"), originState, originTx);
        SlotSpec memory specDirect =
            _defaultSlot(keccak256("modfault.direct.ob"), keccak256("modfault.direct.eff"), originState, originTx);
        SlotSpec memory specChild =
            _defaultSlot(keccak256("modfault.child.ob"), keccak256("modfault.child.eff"), childState, childTx);
        _settleSingleSlot(5421, specControl);
        _settleSingleSlot(5422, specDirect);
        _settleSingleSlot(5423, specChild);

        bytes32[] memory sibs = new bytes32[](0);
        uint256 mControl = batchExt.materializeLeaf(5421, 0, _buildLeaf(specControl, false, 0), sibs);
        uint256 oControl = kernel.getRecognisedStateReference(mControl).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(oControl).length == 1, "healthy control must pin origin");

        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafDirect = _buildLeaf(specDirect, false, 0);
        AVABatchCommitmentExtension.SettledCommitmentLeaf memory leafChild = _buildLeaf(specChild, false, 0);
        bytes memory matchedInvalidState = abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, faultPkgId);

        // 1. Temporary moduleIdentityHash() read failure reverting InvalidState(faultPkgId) on BOTH direct and child paths.
        require(!packageRegistry.hasVerifiedPackageDrift(faultPkgId), "healthy package must report non-drifted");
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(0)));
        packageRegistry.hasVerifiedPackageDrift(0);

        faultMod.setIdentityRevert(matchedInvalidState);
        vm.expectRevert(matchedInvalidState);
        packageRegistry.hasVerifiedPackageDrift(faultPkgId);
        vm.expectRevert(matchedInvalidState);
        batchExt.isAssessmentCurrent(originState, originTx);
        vm.expectRevert(matchedInvalidState);
        batchExt.isAssessmentCurrent(childState, childTx);

        vm.expectRevert(matchedInvalidState);
        batchExt.materializeLeaf(5422, 0, leafDirect, sibs);
        require(
            batchExt.materializedStateId(batchExt.leafKeyFor(5422, 0)) == 0,
            "temporary identity revert must not materialize direct leaf"
        );

        vm.expectRevert(matchedInvalidState);
        batchExt.materializeLeaf(5423, 0, leafChild, sibs);
        require(
            batchExt.materializedStateId(batchExt.leafKeyFor(5423, 0)) == 0,
            "temporary identity revert must not materialize child leaf"
        );
        faultMod.setIdentityRevert("");

        // 2. Temporary applicationId() read failure reverting InvalidState(faultPkgId) on BOTH direct and child paths.
        faultMod.setAppIdRevert(matchedInvalidState);
        vm.expectRevert(matchedInvalidState);
        packageRegistry.hasVerifiedPackageDrift(faultPkgId);
        vm.expectRevert(matchedInvalidState);
        batchExt.isAssessmentCurrent(originState, originTx);
        vm.expectRevert(matchedInvalidState);
        batchExt.isAssessmentCurrent(childState, childTx);

        vm.expectRevert(matchedInvalidState);
        batchExt.materializeLeaf(5422, 0, leafDirect, sibs);
        require(
            batchExt.materializedStateId(batchExt.leafKeyFor(5422, 0)) == 0,
            "temporary appId revert must not materialize direct leaf"
        );

        vm.expectRevert(matchedInvalidState);
        batchExt.materializeLeaf(5423, 0, leafChild, sibs);
        require(
            batchExt.materializedStateId(batchExt.leafKeyFor(5423, 0)) == 0,
            "temporary appId revert must not materialize child leaf"
        );
        faultMod.setAppIdRevert("");

        // 3. Recovery with unchanged module identity: both leaves materialize once with 1 pin, duplicates revert,
        //    and an authorised source correction invalidates control, direct, and child paths.
        require(batchExt.isAssessmentCurrent(originState, originTx), "recovered origin must be current");
        require(batchExt.isAssessmentCurrent(childState, childTx), "recovered child must be current");

        uint256 mDirect = batchExt.materializeLeaf(5422, 0, leafDirect, sibs);
        uint256 oDirect = kernel.getRecognisedStateReference(mDirect).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(oDirect).length == 1, "recovered direct leaf must pin origin");
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.AlreadyMaterialized.selector, batchExt.leafKeyFor(5422, 0), mDirect
            )
        );
        batchExt.materializeLeaf(5422, 0, leafDirect, sibs);

        uint256 mChild = batchExt.materializeLeaf(5423, 0, leafChild, sibs);
        uint256 oChild = kernel.getRecognisedStateReference(mChild).governedObjectId;
        require(kernel.DEPENDENCIES().getDependencies(oChild).length == 1, "recovered child leaf must pin origin");
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.AlreadyMaterialized.selector, batchExt.leafKeyFor(5423, 0), mChild
            )
        );
        batchExt.materializeLeaf(5423, 0, leafChild, sibs);

        _downgradeVestedState(originState, originTx, faultPkgId, APP, _authority(ROLE_VERIFIER));
        require(!kernel.DEPENDENCIES().dependenciesCurrent(oControl), "source correction must invalidate control");
        require(!kernel.DEPENDENCIES().dependenciesCurrent(oDirect), "source correction must invalidate direct leaf");
        require(!kernel.DEPENDENCIES().dependenciesCurrent(oChild), "source correction must invalidate child leaf");

        // 4. Genuine applicationId() drift and zero moduleIdentityHash() still verify as drift and allow unpinned review.
        (uint64 appDriftOrigin, uint64 appDriftTx) =
            _createVestedOriginInPackage("modfault.appdrift.origin", faultWorkflow, faultPkgId);
        (uint64 appDriftChild, uint64 appDriftChildTx) =
            _createDependentVestedOrigin("modfault.appdrift.child", appDriftOrigin, appDriftTx);
        SlotSpec memory specAppDirect = _defaultSlot(
            keccak256("modfault.appdrift.direct.ob"),
            keccak256("modfault.appdrift.direct.eff"),
            appDriftOrigin,
            appDriftTx
        );
        SlotSpec memory specAppChild = _defaultSlot(
            keccak256("modfault.appdrift.child.ob"),
            keccak256("modfault.appdrift.child.eff"),
            appDriftChild,
            appDriftChildTx
        );
        _settleSingleSlot(5424, specAppDirect);
        _settleSingleSlot(5425, specAppChild);

        faultMod.setAppIdOverride(keccak256("drifted.app.id"));
        require(packageRegistry.hasVerifiedPackageDrift(faultPkgId), "genuine appId drift must report true");
        uint256 mAppDirect = batchExt.materializeLeaf(5424, 0, _buildLeaf(specAppDirect, false, 0), sibs);
        uint256 oAppDirect = kernel.getRecognisedStateReference(mAppDirect).governedObjectId;
        require(
            kernel.DEPENDENCIES().getDependencies(oAppDirect).length == 0,
            "genuine appId drift must degrade direct leaf to unpinned"
        );
        uint256 mAppChild = batchExt.materializeLeaf(5425, 0, _buildLeaf(specAppChild, false, 0), sibs);
        uint256 oAppChild = kernel.getRecognisedStateReference(mAppChild).governedObjectId;
        require(
            kernel.DEPENDENCIES().getDependencies(oAppChild).length == 0,
            "genuine appId drift must degrade child leaf to unpinned"
        );
        faultMod.setAppIdOverride(bytes32(0));

        // 5. Genuine zero moduleIdentityHash() also verifies as drift and allows unpinned review.
        (uint64 zeroOrigin, uint64 zeroTx) =
            _createVestedOriginInPackage("modfault.zero.origin", faultWorkflow, faultPkgId);
        SlotSpec memory specZero =
            _defaultSlot(keccak256("modfault.zero.ob"), keccak256("modfault.zero.eff"), zeroOrigin, zeroTx);
        _settleSingleSlot(5426, specZero);
        faultMod.setReturnZeroIdentity(true);
        require(packageRegistry.hasVerifiedPackageDrift(faultPkgId), "genuine zero identity must report true");
        uint256 mZero = batchExt.materializeLeaf(5426, 0, _buildLeaf(specZero, false, 0), sibs);
        uint256 oZero = kernel.getRecognisedStateReference(mZero).governedObjectId;
        require(
            kernel.DEPENDENCIES().getDependencies(oZero).length == 0,
            "genuine zero identity must degrade direct leaf to unpinned"
        );
        faultMod.setReturnZeroIdentity(false);

        // 6. Legacy AVACoreRulePackageRegistry lacking hasVerifiedPackageDrift is rejected by constructor.
        LegacyPackageRegistryWithoutDriftView legacyPkgReg = new LegacyPackageRegistryWithoutDriftView(packageRegistry);
        LegacyKernelWithCustomPackageRegistry legacyPkgKernel =
            new LegacyKernelWithCustomPackageRegistry(kernel, AVACoreRulePackageRegistry(address(legacyPkgReg)));
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            AVAGovernanceKernel(address(legacyPkgKernel)),
            trackGuard,
            AVANoticeObligationExtension(address(0)),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
    }

    function _encodeEvidenceUseCallForState(uint256 stateId) private view returns (bytes memory) {
        AVAGovernanceKernel.RecognisedStateReference memory st = kernel.getRecognisedStateReference(stateId);
        AVACoreTypes.EvidenceRecord memory ev = evidenceRegistry.getEvidence(st.evidenceReceiptId);
        return abi.encodeCall(
            IAVAEvidencePolicyModule.validateEvidenceUse,
            (
                IAVAApplicationModule.EvidenceUseContext({
                    appId: ev.appId,
                    workflowKey: ev.workflowKey,
                    packageId: ev.packageId,
                    actionKey: evidenceRegistry.ACTION_REQUIRE_USABLE_EVIDENCE(),
                    roleKey: bytes32(0),
                    stage: AVACoreTypes.Stage.None,
                    targetId: 0,
                    objectTypeKey: bytes32(0),
                    subjectId: ev.subjectId,
                    evidenceId: st.evidenceReceiptId,
                    evidenceTypeHash: ev.evidenceTypeHash,
                    disclosurePolicyId: ev.disclosurePolicyId,
                    evidenceStatus: ev.status,
                    authorityId: bytes32(0),
                    actor: address(0)
                })
            )
        );
    }

    function _readLeafMaterializedPinned(
        CommitmentTestVm.Log[] memory logs,
        bytes32 leafMatTopic,
        uint256 batchId
    ) private view returns (bool) {
        for (uint256 i = 0; i < logs.length; ++i) {
            if (
                logs[i].emitter == address(batchExt) && logs[i].topics.length >= 2 && logs[i].topics[0] == leafMatTopic
                    && uint256(logs[i].topics[1]) == batchId
            ) {
                (,,, bool depPinned,) = abi.decode(logs[i].data, (bytes32, bytes32, bool, bool, address));
                return depPinned;
            }
        }
        revert("LeafMaterialized event not found");
    }

    function _createVestedOriginInPackage(string memory tag, bytes32 wfKey, uint256 pkgId)
        private
        returns (uint64 stateId, uint64 txId)
    {
        bytes32 commitment = keccak256(bytes(tag));
        bytes32 srcAuth = _authority(ROLE_SOURCE);
        bytes32 verAuth = _authority(ROLE_VERIFIER);
        vm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: wfKey,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                subjectId: srcAuth,
                commitment: keccak256(abi.encode(commitment, "ev")),
                evidenceTypeHash: keccak256("drift.origin.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: srcAuth,
                uri: "test:drift:ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: wfKey,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: srcAuth,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: srcAuth,
                uri: ""
            })
        );
        vm.stopPrank();
        vm.startPrank(VERIFIER_ACTOR);
        uint256 sId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: verAuth,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode(commitment, "form")),
                reasonURI: ""
            }),
            keccak256(abi.encode(commitment, "chal")),
            ""
        );
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: sId,
                roleKey: ROLE_VERIFIER,
                authorityId: verAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256(abi.encode(commitment, "vest")),
                reasonURI: ""
            })
        );
        vm.stopPrank();
        stateId = uint64(sId);
        txId = uint64(kernel.getRecognisedStateReference(sId).lastTransitionId);
    }

    function _createDependentVestedOrigin(string memory tag, uint64 parentStateId, uint64 parentTxId)
        private
        returns (uint64 stateId, uint64 txId)
    {
        bytes32 commitment = keccak256(bytes(tag));
        bytes32 srcAuth = _authority(ROLE_SOURCE);
        bytes32 verAuth = _authority(ROLE_VERIFIER);
        vm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: srcAuth,
                commitment: keccak256(abi.encode(commitment, "ev")),
                evidenceTypeHash: keccak256("dep.origin.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: srcAuth,
                uri: "test:dep:ev"
            })
        );
        AVACoreTypes.SourceOccurrence[] memory deps = new AVACoreTypes.SourceOccurrence[](1);
        deps[0] = AVACoreTypes.SourceOccurrence({recognisedStateId: parentStateId, transitionId: parentTxId});
        uint256 objId = kernel.registerGovernedObjectWithDependencies(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: srcAuth,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: srcAuth,
                uri: ""
            }),
            deps
        );
        vm.stopPrank();
        vm.startPrank(VERIFIER_ACTOR);
        uint256 sId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: verAuth,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode(commitment, "form")),
                reasonURI: ""
            }),
            keccak256(abi.encode(commitment, "chal")),
            ""
        );
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: sId,
                roleKey: ROLE_VERIFIER,
                authorityId: verAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256(abi.encode(commitment, "vest")),
                reasonURI: ""
            })
        );
        vm.stopPrank();
        stateId = uint64(sId);
        txId = uint64(kernel.getRecognisedStateReference(sId).lastTransitionId);
    }

    function _uintToString(uint256 v) private pure returns (string memory) {
        if (v == 0) return "0";
        uint256 tmp = v;
        uint256 digits;
        while (tmp != 0) {
            ++digits;
            tmp /= 10;
        }
        bytes memory buf = new bytes(digits);
        while (v != 0) {
            digits -= 1;
            buf[digits] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
        return string(buf);
    }

    function _nodeHash(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _createVestedOrigin(string memory tag) private returns (uint64 stateId, uint64 txId) {
        uint256 sId = _createStateForCommitment(keccak256(bytes(tag)));
        uint256 tId = kernel.getRecognisedStateReference(sId).lastTransitionId;
        stateId = uint64(sId);
        txId = uint64(tId);
    }

    function _createAndDowngradeOtherAppState() private returns (uint256 stateId, uint256 originTxId) {
        applicationRegistry.registerApplication(
            OTHER_APP, keccak256("other.app"), keccak256("other.auth"), address(this), "test:other-app"
        );
        bytes32 otherPkgAuth = keccak256(abi.encode(OTHER_APP, ROLE_PACKAGE));
        bytes32 otherSrcAuth = keccak256(abi.encode(OTHER_APP, ROLE_SOURCE));
        bytes32 otherVerAuth = keccak256(abi.encode(OTHER_APP, ROLE_VERIFIER));

        identityRegistry.assignSubject(address(this), OTHER_APP, ROLE_PACKAGE, otherPkgAuth, "test:o:pkg");
        identityRegistry.assignSubject(SOURCE_ACTOR, OTHER_APP, ROLE_SOURCE, otherSrcAuth, "test:o:src");
        identityRegistry.assignSubject(VERIFIER_ACTOR, OTHER_APP, ROLE_VERIFIER, otherVerAuth, "test:o:ver");

        authorityMatrix.setPermission(OTHER_APP, ROLE_PACKAGE, AVACoreTypes.ACTION_REGISTER_RULE_PACKAGE, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_DISCLOSURE_POLICY, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_VERIFIER, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_VERIFIER, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);

        uint256 otherPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                OTHER_APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                otherPkgAuth,
                1,
                keccak256("other.compat"),
                "test:other-rules"
            ),
            _coreBindings(new PermissiveApplicationModule(OTHER_APP))
        );
        kernel.bindSourceBoundTransitionRequester(otherPkgId, address(transitionRequester));

        vm.startPrank(SOURCE_ACTOR);
        uint256 otherDiscId = disclosureRegistry.registerPolicy(
            OTHER_APP, ROLE_SOURCE, otherSrcAuth, keccak256("other.disc"), "Other", "test:other-disc"
        );
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: OTHER_APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: otherPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: otherSrcAuth,
                commitment: keccak256("other.ev"),
                evidenceTypeHash: keccak256("other.ev.type"),
                disclosurePolicyId: otherDiscId,
                authorityId: otherSrcAuth,
                uri: "test:other-ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: OTHER_APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: otherPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: keccak256("other.obj"),
                parentObjectId: 0,
                subjectId: otherSrcAuth,
                evidenceReceiptId: evId,
                disclosurePolicyId: otherDiscId,
                metadataHash: keccak256("other.meta"),
                authorityId: otherSrcAuth,
                uri: ""
            })
        );
        vm.stopPrank();

        vm.startPrank(VERIFIER_ACTOR);
        stateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: otherVerAuth,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("other.form"),
                reasonURI: ""
            }),
            keccak256("other.chal"),
            ""
        );
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: otherVerAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("other.vest"),
                reasonURI: ""
            })
        );
        originTxId = kernel.getRecognisedStateReference(stateId).lastTransitionId;
        vm.stopPrank();
        _downgradeVestedState(stateId, originTxId, otherPkgId, OTHER_APP, otherVerAuth);
    }

    function _downgradeVestedState(
        uint256 stateId,
        uint256 expectedTransitionId,
        uint256 pkgId,
        bytes32 appId_,
        bytes32 verifierAuth
    ) private {
        uint256 evId = kernel.getRecognisedStateReference(stateId).evidenceReceiptId;
        vm.prank(VERIFIER_ACTOR);
        transitionRequester.downgrade(
            kernel,
            AVAGovernanceKernel.SourceBoundTransitionInput({
                recognisedStateId: stateId,
                expectedTransitionId: expectedTransitionId,
                decisionPackageId: pkgId,
                sourceRecordId: 1,
                decisionEvidenceReceiptId: evId,
                disclosureTargetId: 0,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                actionKey: AVACoreTypes.ACTION_RESOLVE_CHALLENGE,
                decisionHash: keccak256(abi.encode(appId_, stateId, "downgrade")),
                toStatus: AVACoreTypes.RecognisedStateStatus.Downgraded,
                kind: AVACoreTypes.TransitionKind.ChallengeCorrection,
                reasonHash: keccak256(abi.encode(appId_, stateId, "reason.downgrade")),
                reasonURI: ""
            })
        );
    }

    function _restoreDowngradedState(
        uint256 stateId,
        uint256 expectedTransitionId,
        uint256 pkgId,
        bytes32 appId_,
        bytes32 verifierAuth
    ) private {
        uint256 evId = kernel.getRecognisedStateReference(stateId).evidenceReceiptId;
        vm.prank(VERIFIER_ACTOR);
        transitionRequester.downgrade(
            kernel,
            AVAGovernanceKernel.SourceBoundTransitionInput({
                recognisedStateId: stateId,
                expectedTransitionId: expectedTransitionId,
                decisionPackageId: pkgId,
                sourceRecordId: 2,
                decisionEvidenceReceiptId: evId,
                disclosureTargetId: 0,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                actionKey: AVACoreTypes.ACTION_APPLY_RESTORATION,
                decisionHash: keccak256(abi.encode(appId_, stateId, "restore")),
                toStatus: AVACoreTypes.RecognisedStateStatus.Restored,
                kind: AVACoreTypes.TransitionKind.Restoration,
                reasonHash: keccak256(abi.encode(appId_, stateId, "reason.restore")),
                reasonURI: ""
            })
        );
    }

    function _restoreToChallengeable(
        uint256 stateId,
        uint256 expectedTransitionId,
        uint256 pkgId,
        bytes32 appId_,
        bytes32 verifierAuth
    ) private {
        uint256 evId = kernel.getRecognisedStateReference(stateId).evidenceReceiptId;
        vm.prank(VERIFIER_ACTOR);
        transitionRequester.downgrade(
            kernel,
            AVAGovernanceKernel.SourceBoundTransitionInput({
                recognisedStateId: stateId,
                expectedTransitionId: expectedTransitionId,
                decisionPackageId: pkgId,
                sourceRecordId: 3,
                decisionEvidenceReceiptId: evId,
                disclosureTargetId: 0,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                actionKey: AVACoreTypes.ACTION_APPLY_RESTORATION,
                decisionHash: keccak256(abi.encode(appId_, stateId, "restore-chal")),
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                kind: AVACoreTypes.TransitionKind.Restoration,
                reasonHash: keccak256(abi.encode(appId_, stateId, "reason.restore-chal")),
                reasonURI: ""
            })
        );
    }

    function _createChallengeableState(bytes32 commitment) private returns (uint256 stateId) {
        bytes32 srcAuth = _authority(ROLE_SOURCE);
        bytes32 verAuth = _authority(ROLE_VERIFIER);
        vm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: srcAuth,
                commitment: keccak256(abi.encode(commitment, "ev")),
                evidenceTypeHash: keccak256("r2.chal.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: srcAuth,
                uri: "test:r2:ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: srcAuth,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: srcAuth,
                uri: ""
            })
        );
        vm.stopPrank();
        vm.prank(VERIFIER_ACTOR);
        stateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: verAuth,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode(commitment, "form")),
                reasonURI: ""
            }),
            keccak256(abi.encode(commitment, "chal")),
            ""
        );
    }

    function _advanceTransitions(uint256 fillerStateId, bytes32 verifierAuth, uint256 count) private {
        AVACoreTypes.RecognisedStateStatus cur = kernel.getRecognisedStateReference(fillerStateId).status;
        vm.startPrank(VERIFIER_ACTOR);
        for (uint256 i = 0; i < count; ++i) {
            AVACoreTypes.RecognisedStateStatus nextStatus = cur == AVACoreTypes.RecognisedStateStatus.Challengeable
                ? AVACoreTypes.RecognisedStateStatus.Frozen
                : AVACoreTypes.RecognisedStateStatus.Challengeable;
            kernel.transitionRecognisedState(
                AVAGovernanceKernel.RecognisedStateTransitionInput({
                    recognisedStateId: fillerStateId,
                    roleKey: ROLE_VERIFIER,
                    authorityId: verifierAuth,
                    toStatus: nextStatus,
                    reasonHash: keccak256(abi.encode("advance.filler", i)),
                    reasonURI: ""
                })
            );
            cur = nextStatus;
        }
        vm.stopPrank();
    }

    function testStandingWithoutActiveSubjectRejectsZeroActorOrSubjectAsInvalidFormation() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("standing.zero.identity.origin");
        batchExt.setActiveRule(
            AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false
        );

        // Zero actor under RULE_STANDING && !requireActiveSubjectOnS must fail with INVALID_FORMATION (code 12).
        SlotSpec[] memory zeroActorSlots = new SlotSpec[](1);
        zeroActorSlots[0] =
            _defaultSlot(keccak256("standing.zero.actor.ob"), keccak256("standing.zero.actor.eff"), originStateId, originTxId);
        zeroActorSlots[0].actor = address(0);
        bytes memory daZeroActor = _encodeDa(zeroActorSlots);
        uint64[] memory epochs = _singleEpoch(0);
        (AVABatchCommitmentExtension.BatchAuth memory auth1, bytes memory sig1) = _signBatch(9_401, daZeroActor, epochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.INVALID_FORMATION)
            )
        );
        batchExt.settleBatch(9_401, daZeroActor, epochs, auth1, sig1);

        // Zero expectedSubjectId under RULE_STANDING && !requireActiveSubjectOnS must fail with INVALID_FORMATION (code 12).
        SlotSpec[] memory zeroSubjectSlots = new SlotSpec[](1);
        zeroSubjectSlots[0] = _defaultSlot(
            keccak256("standing.zero.subject.ob"), keccak256("standing.zero.subject.eff"), originStateId, originTxId
        );
        zeroSubjectSlots[0].expectedSubjectId = bytes32(0);
        bytes memory daZeroSubject = _encodeDa(zeroSubjectSlots);
        (AVABatchCommitmentExtension.BatchAuth memory auth2, bytes memory sig2) =
            _signBatch(9_402, daZeroSubject, epochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.INVALID_FORMATION)
            )
        );
        batchExt.settleBatch(9_402, daZeroSubject, epochs, auth2, sig2);

        // Under RULE_LIVE, zero expectedSubjectId still preserves priority-7 SUBJECT_MISMATCH.
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_LIVE, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.SUBJECT_MISMATCH)
            )
        );
        batchExt.settleBatch(9_402, daZeroSubject, epochs, auth2, sig2);
    }

    function _defaultSlot(bytes32 obId, bytes32 effectHash, uint64 originStateId, uint64 originTxId)
        private
        view
        returns (SlotSpec memory)
    {
        return SlotSpec({
            obligationId: obId,
            termsHash: keccak256("terms.default"),
            effectHash: effectHash,
            caseScope: keccak256("scope.case.default"),
            enclosingScope: keccak256("scope.enclosing.default"),
            actor: ACTOR_ADDR,
            roleKey: ROLE_ACTOR,
            actionKey: ACTION_FULFILL,
            expectedSubjectId: SUBJ_ACTOR,
            originStateId: originStateId,
            originTransitionId: originTxId,
            revocationEpochAtSelection: 0,
            selectedAt: uint40(block.timestamp > 10 ? block.timestamp - 10 : 1),
            dueTick: uint40(block.timestamp + 1_000),
            mode: 1,
            formFlags: 0x0F // enabled | orderExists | authAtSelection | assessmentValidAtSelection
        });
    }

    function _encodeDa(SlotSpec[] memory slots) private pure returns (bytes memory out) {
        out = abi.encodePacked(bytes4(0x41564142), uint8(1), uint8(1), uint16(slots.length));
        for (uint256 i = 0; i < slots.length; ++i) {
            SlotSpec memory s = slots[i];
            bytes memory rec = abi.encodePacked(
                s.obligationId,
                s.termsHash,
                s.effectHash,
                s.caseScope,
                s.enclosingScope,
                s.actor,
                s.roleKey,
                s.actionKey,
                s.expectedSubjectId,
                s.originStateId,
                s.originTransitionId,
                s.revocationEpochAtSelection,
                s.selectedAt,
                s.dueTick,
                s.mode,
                s.formFlags
            );
            require(rec.length == 312, "AVAB record length must be 312B");
            out = bytes.concat(out, rec);
        }
    }

    function _singleEpoch(uint64 e0) private pure returns (uint64[] memory arr) {
        arr = new uint64[](1);
        arr[0] = e0;
    }

    function _twoEpochs(uint64 e0, uint64 e1) private pure returns (uint64[] memory arr) {
        arr = new uint64[](2);
        arr[0] = e0;
        arr[1] = e1;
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
        bytes32 digest =
            batchExt.batchFormationAuthDigest(batchId, formationRoot, itemCount, daHash, keccak256(abi.encode(epochs)), auth);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AUTHORISER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _settleSingleSlot(uint256 batchId, SlotSpec memory spec) private {
        SlotSpec[] memory slots = new SlotSpec[](1);
        slots[0] = spec;
        bytes memory da = _encodeDa(slots);
        uint64[] memory epochs = _singleEpoch(0);
        (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig) = _signBatch(batchId, da, epochs);
        batchExt.settleBatch(batchId, da, epochs, auth, sig);
    }

    function _expectSingleSlotViolation(uint256 batchId, SlotSpec memory spec, uint8 expectedCode) private {
        SlotSpec[] memory slots = new SlotSpec[](1);
        slots[0] = spec;
        bytes memory da = _encodeDa(slots);
        uint64[] memory epochs = _singleEpoch(0);
        (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig) = _signBatch(batchId, da, epochs);
        vm.expectRevert(
            abi.encodeWithSelector(AVABatchCommitmentExtension.RuleViolation.selector, uint16(0), expectedCode)
        );
        batchExt.settleBatch(batchId, da, epochs, auth, sig);
    }

    function _buildLeaf(SlotSpec memory s, bool noticeDue, uint64 handoffEpoch)
        private
        view
        returns (AVABatchCommitmentExtension.SettledCommitmentLeaf memory)
    {
        bytes32 metaHash = batchExt.computeFormationMetaHash(
            s.termsHash,
            s.caseScope,
            s.enclosingScope,
            s.actor,
            s.roleKey,
            s.actionKey,
            s.expectedSubjectId,
            address(batchExt),
            s.selectedAt
        );
        return AVABatchCommitmentExtension.SettledCommitmentLeaf({
            obligationId: s.obligationId,
            effectHash: s.effectHash,
            mode: s.mode,
            noticeDue: noticeDue,
            dueTick: s.dueTick,
            originStateId: s.originStateId,
            originTransitionId: s.originTransitionId,
            handoffEpoch: handoffEpoch,
            formationMetaHash: metaHash
        });
    }

    function testUnavailableReadsLegacyInterfacesAndPerStateDerivation() public {
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);

        // 1. Installation capability checks reject legacy Kernel (missing getRecognisedStateTransitionLink),
        //    legacy DispatchTrackGuard (missing effectiveProducedRecord), and legacy AuthorityMatrix (missing permissionState).
        LegacyKernelWithoutTransitionLink legacyKernel = new LegacyKernelWithoutTransitionLink(kernel);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.InvalidCoreBinding.selector));
        new AVANoticeObligationExtension(
            AVAGovernanceKernel(address(legacyKernel)), authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY
        );

        LegacyGuardWithoutEffectiveProduced legacyGuard = new LegacyGuardWithoutEffectiveProduced(trackGuard);
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            kernel,
            AVADispatchTrackGuard(address(legacyGuard)),
            noticeExt,
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );

        LegacyAuthorityWithoutPermissionState legacyAuth = new LegacyAuthorityWithoutPermissionState(authorityMatrix);
        LegacyKernelWithCustomAuthority legacyAuthKernel =
            new LegacyKernelWithCustomAuthority(kernel, AVAAuthorityMatrix(address(legacyAuth)));
        LegacyGuardWithCustomAuthority legacyAuthGuard =
            new LegacyGuardWithCustomAuthority(trackGuard, AVAAuthorityMatrix(address(legacyAuth)));
        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        new AVABatchCommitmentExtension(
            AVAGovernanceKernel(address(legacyAuthKernel)),
            AVADispatchTrackGuard(address(legacyAuthGuard)),
            AVANoticeObligationExtension(address(0)),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );

        // 2. Proxy Kernel that passes constructor, then suffers genuine read failures on state ref, trigger link,
        //    origin link, or intermediate hop: MUST return DERIVATION_UNKNOWN (never NOT_TRIGGERED), while
        //    verified invalid inputs, wrong-app states, and verified negatives STILL return DERIVATION_NOT_TRIGGERED.
        FlakyKernelProxy flakyKernel = new FlakyKernelProxy(kernel);
        AVANoticeObligationExtension flakyNotice = new AVANoticeObligationExtension(
            AVAGovernanceKernel(address(flakyKernel)), authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY
        );
        flakyNotice.setProducer(PRODUCER_ADDR, true);
        vm.warp(60_000);
        flakyNotice.setNoticeWindow(100);

        (uint64 stHealthy, uint64 origTxHealthy) = _createVestedOrigin("notice.flaky.origin");
        vm.warp(60_020);
        _restoreDowngradedState(stHealthy, origTxHealthy, requestPackageId, APP, verifierAuth);
        uint256 midTxHealthy = kernel.getRecognisedStateReference(stHealthy).lastTransitionId;
        vm.warp(60_040);
        _downgradeVestedState(stHealthy, midTxHealthy, requestPackageId, APP, verifierAuth);
        uint256 trigTxHealthy = kernel.getRecognisedStateReference(stHealthy).lastTransitionId;

        bytes32 obAuto = keccak256("notice.flaky.auto");
        bytes32 obManual = keccak256("notice.flaky.manual");

        // (a) State reference read failure (empty revert, unexpected error, truncated, zero-filled, zero lastTxId, mismatched id) -> DERIVATION_UNKNOWN.
        for (uint8 mode = 1; mode <= 6; ++mode) {
            flakyKernel.setModes(mode, 0, 0);
            (uint8 autoSt, bool autoTrig,,,,,,,,,,) =
                flakyNotice.deriveNoticeFromKernel(obAuto, stHealthy, origTxHealthy, 60_050);
            (uint8 expSt, bool expTrig,,,,,,,,,,) =
                flakyNotice.deriveNoticeForTransition(obAuto, stHealthy, origTxHealthy, trigTxHealthy, 60_050);
            require(
                autoSt == flakyNotice.DERIVATION_UNKNOWN() && !autoTrig && expSt == flakyNotice.DERIVATION_UNKNOWN()
                    && !expTrig,
                "failed state ref read must return DERIVATION_UNKNOWN on both paths"
            );
            vm.prank(PRODUCER_ADDR);
            vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeDerivationUnknown.selector, obAuto));
            flakyNotice.materializeNoticeFromKernel(obAuto, stHealthy, origTxHealthy, recip);
            vm.prank(PRODUCER_ADDR);
            vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeDerivationUnknown.selector, obAuto));
            flakyNotice.materializeNoticeForTransition(obAuto, stHealthy, origTxHealthy, trigTxHealthy, recip);
            vm.prank(PRODUCER_ADDR);
            require(!flakyNotice.tryMaterializeNoticeFromKernel(obAuto, stHealthy, origTxHealthy, recip), "tryMaterialize must return false on failed state ref");
        }

        // (b) Transition link read failure (empty revert, unexpected error, truncated, zero-filled, zero toStatus) on trigger, origin, and intermediate hop -> DERIVATION_UNKNOWN.
        for (uint8 mode = 1; mode <= 5; ++mode) {
            // Fail ONLY trigger link -> explicit path returns UNKNOWN (auto also walks trigger first -> UNKNOWN).
            flakyKernel.setModes(0, mode, trigTxHealthy);
            (uint8 expTrigFail,,,,,,,,,,,) =
                flakyNotice.deriveNoticeForTransition(obAuto, stHealthy, origTxHealthy, trigTxHealthy, 60_050);
            (uint8 autoTrigFail,,,,,,,,,,,) =
                flakyNotice.deriveNoticeFromKernel(obAuto, stHealthy, origTxHealthy, 60_050);
            require(
                expTrigFail == flakyNotice.DERIVATION_UNKNOWN() && autoTrigFail == flakyNotice.DERIVATION_UNKNOWN(),
                "failed trigger link read must return DERIVATION_UNKNOWN"
            );

            // Fail ONLY origin link -> BOTH automatic and explicit paths return UNKNOWN.
            flakyKernel.setModes(0, mode, origTxHealthy);
            (uint8 expOrigFail,,,,,,,,,,,) =
                flakyNotice.deriveNoticeForTransition(obAuto, stHealthy, origTxHealthy, trigTxHealthy, 60_050);
            (uint8 autoOrigFail,,,,,,,,,,,) =
                flakyNotice.deriveNoticeFromKernel(obAuto, stHealthy, origTxHealthy, 60_050);
            require(
                expOrigFail == flakyNotice.DERIVATION_UNKNOWN() && autoOrigFail == flakyNotice.DERIVATION_UNKNOWN(),
                "failed origin link read must return DERIVATION_UNKNOWN"
            );

            // Fail ONLY intermediate hop -> BOTH paths return UNKNOWN.
            flakyKernel.setModes(0, mode, midTxHealthy);
            (uint8 expMidFail,,,,,,,,,,,) =
                flakyNotice.deriveNoticeForTransition(obAuto, stHealthy, origTxHealthy, trigTxHealthy, 60_050);
            (uint8 autoMidFail,,,,,,,,,,,) =
                flakyNotice.deriveNoticeFromKernel(obAuto, stHealthy, origTxHealthy, 60_050);
            require(
                expMidFail == flakyNotice.DERIVATION_UNKNOWN() && autoMidFail == flakyNotice.DERIVATION_UNKNOWN(),
                "failed intermediate link read must return DERIVATION_UNKNOWN"
            );
        }

        // (c) Manual recovery route works during read outage, and retry after recovery MUST NOT duplicate obligation.
        flakyKernel.setModes(0, 1, origTxHealthy);
        vm.prank(RESOLVER_ADDR);
        flakyNotice.recordNoticeObligation(obManual, 60_040, 60_140, recip);
        (uint8 manStDuring, bool manTrigDuring, bool manRecDuring,,,,,,,,, ) =
            flakyNotice.deriveNoticeFromKernel(obManual, stHealthy, origTxHealthy, 60_050);
        require(
            manStDuring == flakyNotice.DERIVATION_TRIGGERED() && manTrigDuring && manRecDuring,
            "manual recovery notice must be authoritative during outage"
        );

        // (d) Restore healthy Kernel reads -> auto path recovers ONCE; retrying either obAuto or obManual does not duplicate.
        flakyKernel.setModes(0, 0, 0);
        (uint8 autoRecSt, bool autoRecTrig,,,,,, , uint48 autoRecAt, uint48 autoRecDue,,) =
            flakyNotice.deriveNoticeFromKernel(obAuto, stHealthy, origTxHealthy, 60_050);
        require(
            autoRecSt == flakyNotice.DERIVATION_TRIGGERED() && autoRecTrig && autoRecAt == 60_040
                && autoRecDue == 60_140,
            "auto derivation must recover cleanly after transient failure"
        );
        vm.prank(PRODUCER_ADDR);
        flakyNotice.materializeNoticeFromKernel(obAuto, stHealthy, origTxHealthy, recip);
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeAlreadyRecorded.selector, obAuto));
        flakyNotice.materializeNoticeFromKernel(obAuto, stHealthy, origTxHealthy, recip);
        vm.prank(PRODUCER_ADDR);
        require(!flakyNotice.tryMaterializeNoticeFromKernel(obAuto, stHealthy, origTxHealthy, recip), "auto retry must not duplicate");

        // Manual obligation also cannot be duplicated after read recovery.
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeAlreadyRecorded.selector, obManual));
        flakyNotice.materializeNoticeFromKernel(obManual, stHealthy, origTxHealthy, recip);
        vm.prank(PRODUCER_ADDR);
        require(!flakyNotice.tryMaterializeNoticeFromKernel(obManual, stHealthy, origTxHealthy, recip), "manual retry must not duplicate");

        // (e) Verified invalid inputs, verified UnknownReference, wrong-application states, and verified negatives -> NOT_TRIGGERED.
        bytes32 obNeg = keccak256("notice.verified.negative");
        (uint8 zeroSt,,,,,,,,,,,) = flakyNotice.deriveNoticeFromKernel(obNeg, 0, origTxHealthy, 60_050);
        (uint8 unknownStateSt,,,,,,,,,,,) = flakyNotice.deriveNoticeFromKernel(obNeg, 999_999, 1, 60_050);
        (uint8 unknownStateExp,,,,,,,,,,,) = flakyNotice.deriveNoticeForTransition(obNeg, 999_999, 1, 2, 60_050);
        (uint8 badOrderExp,,,,,,,,,,,) =
            flakyNotice.deriveNoticeForTransition(obNeg, stHealthy, origTxHealthy, origTxHealthy, 60_050);
        (uint8 nonNarrowExp,,,,,,,,,,,) =
            flakyNotice.deriveNoticeForTransition(obNeg, stHealthy, origTxHealthy, midTxHealthy, 60_050);
        require(
            zeroSt == flakyNotice.DERIVATION_NOT_TRIGGERED() && unknownStateSt == flakyNotice.DERIVATION_NOT_TRIGGERED()
                && unknownStateExp == flakyNotice.DERIVATION_NOT_TRIGGERED()
                && badOrderExp == flakyNotice.DERIVATION_NOT_TRIGGERED()
                && nonNarrowExp == flakyNotice.DERIVATION_NOT_TRIGGERED(),
            "verified invalid/negative/unknown-ref reads must remain DERIVATION_NOT_TRIGGERED"
        );
        // Unchanged Vested state -> verified negative NOT_TRIGGERED.
        (uint64 stLive, uint64 origTxLive) = _createVestedOrigin("notice.live.unchanged");
        (uint8 liveSt,,,,,,,,,,,) = flakyNotice.deriveNoticeFromKernel(obNeg, stLive, origTxLive, 60_050);
        require(liveSt == flakyNotice.DERIVATION_NOT_TRIGGERED(), "unchanged Vested origin must be NOT_TRIGGERED");

        // Wrong-application state -> verified NOT_TRIGGERED, AND unrelated application traffic (>70 global transitions)
        // cannot interfere with per-state derivation on APP!
        (uint256 otherStateId, uint256 otherOriginTx) = _createAndDowngradeOtherAppState();
        (uint8 wrongAppSt,,,,,,,,,,,) =
            flakyNotice.deriveNoticeFromKernel(obNeg, otherStateId, otherOriginTx, 60_050);
        require(wrongAppSt == flakyNotice.DERIVATION_NOT_TRIGGERED(), "wrong-app state must return NOT_TRIGGERED");

        // Flood 70 transitions on OTHER_APP (> MAX_STATE_TRANSITION_HOPS=64 global traffic) -> APP derivation unaffected!
        bytes32 otherVer = keccak256(abi.encode(OTHER_APP, ROLE_VERIFIER));
        AVAGovernanceKernel.RecognisedStateReference memory otherRef = kernel.getRecognisedStateReference(otherStateId);
        authorityMatrix.setPermission(OTHER_APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        _restoreToChallengeable(otherStateId, otherRef.lastTransitionId, otherRef.packageId, OTHER_APP, otherVer);
        _advanceTransitions(otherStateId, otherVer, 70);
        (uint8 afterFloodSt, bool afterFloodTrig,,,,,,,,,,) =
            flakyNotice.deriveNoticeFromKernel(keccak256("notice.after.flood"), stHealthy, origTxHealthy, 60_050);
        require(
            afterFloodSt == flakyNotice.DERIVATION_TRIGGERED() && afterFloodTrig,
            "unrelated application traffic must not starve per-state derivation"
        );

        // 3. Same-state 64 vs 65 hops with intermediate Frozen/Challengeable cycles AND earliest valid narrowing!
        vm.warp(61_000);
        (uint64 stHops, uint64 hopsOriginTx) = _createVestedOrigin("notice.hops64.origin");
        // Hop 1: earliest valid narrowing (Vested -> Downgraded at t=61_010).
        vm.warp(61_010);
        _downgradeVestedState(stHops, hopsOriginTx, requestPackageId, APP, verifierAuth);
        uint256 firstNarrowTx = kernel.getRecognisedStateReference(stHops).lastTransitionId;
        // Hop 2: Downgraded -> Challengeable.
        vm.warp(61_020);
        _restoreToChallengeable(stHops, firstNarrowTx, requestPackageId, APP, verifierAuth);
        // Hops 3..62 (60 alternating Frozen <-> Challengeable transitions, ending at Challengeable).
        _advanceTransitions(stHops, verifierAuth, 60);
        // Hop 63: Challengeable -> Vested; Hop 64: Vested -> Downgraded (second narrowing at t=61_090).
        vm.warp(61_080);
        vm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stHops,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("notice.hops64.revest"),
                reasonURI: ""
            })
        );
        uint256 revestTx = kernel.getRecognisedStateReference(stHops).lastTransitionId;
        vm.warp(61_090);
        _downgradeVestedState(stHops, revestTx, requestPackageId, APP, verifierAuth);
        uint256 secondNarrowTx = kernel.getRecognisedStateReference(stHops).lastTransitionId;

        bytes32 obHops64 = keccak256("notice.hops64.ob");
        // At exact 64 same-state hops: auto derivation succeeds and pins earliest narrowing (t=61_010, NOT 61_090)!
        (uint8 st64, bool trig64,,,,,, , uint48 ta64,,,) =
            flakyNotice.deriveNoticeFromKernel(obHops64, stHops, hopsOriginTx, 61_100);
        require(
            st64 == flakyNotice.DERIVATION_TRIGGERED() && trig64 && ta64 == 61_010,
            "64 same-state hops with intermediate freezes/challenges must derive earliest narrowing"
        );
        // Explicit check confirms firstNarrowTx is TRIGGERED while later secondNarrowTx is NOT_TRIGGERED!
        (uint8 expFirstSt, bool expFirstTrig,,,,,,,,,,) =
            flakyNotice.deriveNoticeForTransition(obHops64, stHops, hopsOriginTx, firstNarrowTx, 61_100);
        (uint8 expSecondSt, bool expSecondTrig,,,,,,,,,,) =
            flakyNotice.deriveNoticeForTransition(obHops64, stHops, hopsOriginTx, secondNarrowTx, 61_100);
        require(
            expFirstSt == flakyNotice.DERIVATION_TRIGGERED() && expFirstTrig
                && expSecondSt == flakyNotice.DERIVATION_NOT_TRIGGERED() && !expSecondTrig,
            "explicit path must accept earliest narrowing and reject later narrowing"
        );

        // Hop 65: Downgraded -> Challengeable (now 65 same-state hops past hopsOriginTx) -> auto returns DERIVATION_UNKNOWN!
        vm.warp(61_110);
        _restoreToChallengeable(stHops, secondNarrowTx, requestPackageId, APP, verifierAuth);
        (uint8 st65, bool trig65,,,,,,,,,,) =
            flakyNotice.deriveNoticeFromKernel(obHops64, stHops, hopsOriginTx, 61_120);
        require(
            st65 == flakyNotice.DERIVATION_UNKNOWN() && !trig65,
            "65 same-state hops must return DERIVATION_UNKNOWN on auto path"
        );
        // Explicit path for earliest narrowing firstNarrowTx STILL resolves in 1 hop even after 65 total hops!
        (uint8 expFirstAfter65, bool expFirstAfter65Trig,,,,,,,,,,) =
            flakyNotice.deriveNoticeForTransition(obHops64, stHops, hopsOriginTx, firstNarrowTx, 61_120);
        require(
            expFirstAfter65 == flakyNotice.DERIVATION_TRIGGERED() && expFirstAfter65Trig,
            "explicit path for earliest narrowing must still resolve after 65 total hops"
        );
    }

    function testBatchEvalScopeCacheRecipientHashAndRefusalPriority() public {
        // Verify scratch-memory deriveRecipientHash is bit-identical to ABI encoding.
        bytes32 expectedRecip = keccak256(abi.encode("ava.commitment.recipient.v1", SUBJ_ACTOR, ACTOR_ADDR));
        require(batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR) == expectedRecip, "recipient hash mismatch");

        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("scope.cache.origin");
        bytes32 cleanCase = keccak256("scope.cache.clean.case");
        bytes32 cleanEnc = keccak256("scope.cache.clean.enc");
        bytes32 cancelledCase = keccak256("scope.cache.cancelled.case");
        bytes32 stayedEnc = keccak256("scope.cache.stayed.enc");

        vm.prank(RESOLVER_ADDR);
        batchExt.cancelScope(cancelledCase, keccak256("scope.cache.cancel.reason"));
        vm.prank(RESOLVER_ADDR);
        batchExt.imposeStay(stayedEnc, keccak256("scope.cache.stay.id"), keccak256("scope.cache.stay.reason"));

        // Slot 0 warms cleanCase/cleanEnc in BatchEvalCache; slot 1 switches to cancelledCase -> CANCELLED (3).
        SlotSpec[] memory slots = new SlotSpec[](2);
        slots[0] = _defaultSlot(keccak256("scope.cache.ob.0"), keccak256("scope.cache.eff.0"), originStateId, originTxId);
        slots[0].caseScope = cleanCase;
        slots[0].enclosingScope = cleanEnc;
        slots[1] = _defaultSlot(keccak256("scope.cache.ob.1"), keccak256("scope.cache.eff.1"), originStateId, originTxId);
        slots[1].caseScope = cancelledCase;
        slots[1].enclosingScope = cleanEnc;

        uint64[] memory epochs = _twoEpochs(0, 0);
        bytes memory da = _encodeDa(slots);
        (AVABatchCommitmentExtension.BatchAuth memory auth, bytes memory sig) = _signBatch(9101, da, epochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(1),
                uint8(AVACommitmentRuleLib.RefusalCode.CANCELLED)
            )
        );
        batchExt.settleBatch(9101, da, epochs, auth, sig);

        // Slot 1 switches to stayedEnc -> STAY_ACTIVE (6).
        slots[1].caseScope = cleanCase;
        slots[1].enclosingScope = stayedEnc;
        da = _encodeDa(slots);
        (auth, sig) = _signBatch(9102, da, epochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(1),
                uint8(AVACommitmentRuleLib.RefusalCode.STAY_ACTIVE)
            )
        );
        batchExt.settleBatch(9102, da, epochs, auth, sig);

        // Duplicate obligationId on slot 1 with cancelledCase must preserve CONSUMED (2) > CANCELLED (3) priority.
        slots[1].obligationId = slots[0].obligationId;
        slots[1].caseScope = cancelledCase;
        slots[1].enclosingScope = stayedEnc;
        da = _encodeDa(slots);
        (auth, sig) = _signBatch(9103, da, epochs);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(1),
                uint8(AVACommitmentRuleLib.RefusalCode.CONSUMED)
            )
        );
        batchExt.settleBatch(9103, da, epochs, auth, sig);

        // Two distinct slots sharing cleanCase/cleanEnc hit the scope cache and settle cleanly.
        slots[1].obligationId = keccak256("scope.cache.ob.2");
        slots[1].caseScope = cleanCase;
        slots[1].enclosingScope = cleanEnc;
        da = _encodeDa(slots);
        (auth, sig) = _signBatch(9104, da, epochs);
        batchExt.settleBatch(9104, da, epochs, auth, sig);
        require(batchExt.isObligationConsumed(slots[0].obligationId), "slot 0 not consumed");
        require(batchExt.isObligationConsumed(slots[1].obligationId), "slot 1 not consumed");
    }

    function _leafHash(AVABatchCommitmentExtension.SettledCommitmentLeaf memory leaf) private pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                bytes1(0x00),
                leaf.obligationId,
                leaf.effectHash,
                leaf.mode,
                leaf.noticeDue,
                leaf.dueTick,
                leaf.originStateId,
                leaf.originTransitionId,
                leaf.handoffEpoch,
                leaf.formationMetaHash
            )
        );
    }

    function testNoticeFirstHopNonMonotonicTriggerFailsClosedAsUnknown() public {
        NonMonotonicKernelProxy badKernel = new NonMonotonicKernelProxy(kernel);
        AVANoticeObligationExtension flakyNotice = new AVANoticeObligationExtension(
            AVAGovernanceKernel(address(badKernel)), authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY
        );
        flakyNotice.setProducer(PRODUCER_ADDR, true);
        vm.warp(70_000);
        flakyNotice.setNoticeWindow(100);

        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        bytes32 verifierAuth = keccak256(abi.encode(APP, ROLE_VERIFIER));
        (uint64 stId, uint64 origTxId) = _createVestedOrigin("notice.nonmonotonic.origin");
        vm.warp(70_020);
        _downgradeVestedState(stId, origTxId, requestPackageId, APP, verifierAuth);
        uint256 trigTxId = kernel.getRecognisedStateReference(stId).lastTransitionId;
        vm.warp(70_040);
        _restoreToChallengeable(stId, trigTxId, requestPackageId, APP, verifierAuth);
        uint256 laterTxId = kernel.getRecognisedStateReference(stId).lastTransitionId;
        require(laterTxId > trigTxId && trigTxId > origTxId, "expected strictly increasing transition ids");

        bytes32 obId = keccak256("notice.nonmonotonic.firsthop");
        bytes32 recip = keccak256("notice.nonmonotonic.recip");

        // Corrupt the trigger link so its prevTxId jumps forward to laterTxId (> trigTxId) and
        // laterTxId's prevTxId points back to origTxId: must fail closed as DERIVATION_UNKNOWN,
        // never DERIVATION_TRIGGERED.
        badKernel.setOverrides(trigTxId, laterTxId, origTxId);
        (uint8 fwdSt, bool fwdTrig,,,,,,,,,,) =
            flakyNotice.deriveNoticeForTransition(obId, stId, origTxId, trigTxId, 70_050);
        require(
            fwdSt == flakyNotice.DERIVATION_UNKNOWN() && !fwdTrig,
            "forward-jumping first link must fail closed as DERIVATION_UNKNOWN"
        );
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeDerivationUnknown.selector, obId));
        flakyNotice.materializeNoticeForTransition(obId, stId, origTxId, trigTxId, recip);

        // Self-loop on trigger link (prevTxId == trigTxId) must also fail closed as DERIVATION_UNKNOWN.
        badKernel.setOverrides(trigTxId, trigTxId, 0);
        (uint8 selfSt, bool selfTrig,,,,,,,,,,) =
            flakyNotice.deriveNoticeForTransition(obId, stId, origTxId, trigTxId, 70_050);
        require(
            selfSt == flakyNotice.DERIVATION_UNKNOWN() && !selfTrig,
            "self-loop first link must fail closed as DERIVATION_UNKNOWN"
        );
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeDerivationUnknown.selector, obId));
        flakyNotice.materializeNoticeForTransition(obId, stId, origTxId, trigTxId, recip);
    }

    function testIndirectOriginInvalidationReturnsUnknownAndEmitsDeferred() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);
        bytes32 deferredTopic = keccak256("BatchNoticeMaterializationDeferred(uint256,uint64,uint64,uint256)");
        bytes32[] memory emptySibs = new bytes32[](0);

        noticeExt.setNoticeWindow(500);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);

        // 1. Evidence revocation while originStateId remains Vested at originTransitionId.
        (uint64 evState, uint64 evTx) = _createVestedOrigin("indirect.ev.origin");
        uint256 evId = kernel.getRecognisedStateReference(evState).evidenceReceiptId;
        vm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            evId,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("indirect.ev.revoke"),
            "test:indirect-revoke"
        );
        require(kernel.getRecognisedStateReference(evState).lastTransitionId == evTx, "ev state tx unchanged");
        require(!batchExt.isAssessmentCurrent(evState, evTx), "revoked evidence invalidates assessment");

        bytes32 obEv = keccak256("indirect.ev.ob");
        (uint8 evDerSt, bool evTrig,,, bool evOwed,,,,,,,) =
            noticeExt.deriveNoticeFromKernel(obEv, evState, evTx, uint48(block.timestamp));
        require(
            evDerSt == noticeExt.DERIVATION_UNKNOWN() && !evTrig && !evOwed,
            "revoked evidence must return DERIVATION_UNKNOWN, not NOT_TRIGGERED"
        );
        vm.prank(PRODUCER_ADDR);
        require(!noticeExt.tryMaterializeNoticeFromKernel(obEv, evState, evTx, recip), "tryMaterialize must return false");
        vm.prank(PRODUCER_ADDR);
        vm.expectRevert(abi.encodeWithSelector(AVANoticeObligationExtension.NoticeDerivationUnknown.selector, obEv));
        noticeExt.materializeNoticeFromKernel(obEv, evState, evTx, recip);

        SlotSpec memory specEv = _defaultSlot(obEv, keccak256("indirect.ev.eff"), evState, evTx);
        vm.recordLogs();
        _settleSingleSlot(980, specEv);
        require(_hasDeferredNoticeLog(vm.getRecordedLogs(), deferredTopic, 980, evState, evTx, 1), "expected Deferred log for revoked evidence");
        (,,,,,,,,, uint256 mask980,,,,,) = batchExt.batches(980);
        require(mask980 == 1, "noticeMask must be set for revoked evidence");
        uint256 matEv = batchExt.materializeLeaf(980, 0, _buildLeaf(specEv, true, 0), emptySibs);
        require(
            kernel.DEPENDENCIES().getDependencies(kernel.getRecognisedStateReference(matEv).governedObjectId).length == 0,
            "revoked evidence leaf must remain unpinned"
        );

        // 2. Upstream dependency downgrade while dependent originStateId remains Vested at originTransitionId.
        (uint64 upState, uint64 upTx) = _createVestedOrigin("indirect.dep.upstream");
        (uint64 depState, uint64 depTx) = _createDependentVestedOrigin("indirect.dep.child", upState, upTx);
        _downgradeVestedState(upState, upTx, requestPackageId, APP, verifierAuth);
        require(kernel.getRecognisedStateReference(depState).lastTransitionId == depTx, "dep state tx unchanged");
        require(!batchExt.isAssessmentCurrent(depState, depTx), "upstream downgrade invalidates assessment");

        bytes32 obDep = keccak256("indirect.dep.ob");
        (uint8 depDerSt, bool depTrig,,, bool depOwed,,,,,,,) =
            noticeExt.deriveNoticeFromKernel(obDep, depState, depTx, uint48(block.timestamp));
        require(
            depDerSt == noticeExt.DERIVATION_UNKNOWN() && !depTrig && !depOwed,
            "upstream downgrade must return DERIVATION_UNKNOWN, not NOT_TRIGGERED"
        );

        SlotSpec memory specDep = _defaultSlot(obDep, keccak256("indirect.dep.eff"), depState, depTx);
        vm.recordLogs();
        _settleSingleSlot(981, specDep);
        require(_hasDeferredNoticeLog(vm.getRecordedLogs(), deferredTopic, 981, depState, depTx, 1), "expected Deferred log for upstream downgrade");
        (,,,,,,,,, uint256 mask981,,,,,) = batchExt.batches(981);
        require(mask981 == 1, "noticeMask must be set for upstream downgrade");
    }

    function testNonVerificationVestedOriginRejectedByAssessmentCurrentAndSettleBatch() public {
        bytes32 commitment = keccak256("non.verification.vested.origin");
        bytes32 srcAuth = _authority(ROLE_SOURCE);
        bytes32 verAuth = _authority(ROLE_VERIFIER);

        vm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: srcAuth,
                commitment: keccak256(abi.encode(commitment, "ev")),
                evidenceTypeHash: keccak256("nonver.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: srcAuth,
                uri: "test:nonver:ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: srcAuth,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: srcAuth,
                uri: ""
            })
        );
        vm.stopPrank();

        vm.startPrank(VERIFIER_ACTOR);
        uint256 intakeStateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: verAuth,
                stage: AVACoreTypes.Stage.Attribution,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode(commitment, "form")),
                reasonURI: ""
            }),
            keccak256(abi.encode(commitment, "chal")),
            ""
        );
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: intakeStateId,
                roleKey: ROLE_VERIFIER,
                authorityId: verAuth,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256(abi.encode(commitment, "vest")),
                reasonURI: ""
            })
        );
        vm.stopPrank();

        AVAGovernanceKernel.RecognisedStateReference memory stRef = kernel.getRecognisedStateReference(intakeStateId);
        require(
            stRef.stage == AVACoreTypes.Stage.Attribution && stRef.status == AVACoreTypes.RecognisedStateStatus.Vested,
            "expected Vested state in non-Verification stage"
        );
        uint64 sId = uint64(intakeStateId);
        uint64 txId = uint64(stRef.lastTransitionId);

        // isAssessmentCurrent must reject non-Verification Vested state consistently with materializeLeaf.
        require(!batchExt.isAssessmentCurrent(sId, txId), "non-Verification Vested state must fail isAssessmentCurrent");

        // Under ASSESSMENT_AT_EXECUTION: settleBatch reverts ASSESSMENT_INVALID.
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false);
        SlotSpec memory specExec = _defaultSlot(keccak256("nonver.exec.ob"), keccak256("nonver.exec.eff"), sId, txId);
        _expectSingleSlotViolation(982, specExec, uint8(AVACommitmentRuleLib.RefusalCode.ASSESSMENT_INVALID));

        // Under ASSESSMENT_AT_SELECTION: settleBatch sets noticeMask bit and materializeLeaf skips dependency pinning.
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);
        SlotSpec memory specSel = _defaultSlot(keccak256("nonver.sel.ob"), keccak256("nonver.sel.eff"), sId, txId);
        _settleSingleSlot(983, specSel);
        (,,,,,,,,, uint256 mask983,,,,,) = batchExt.batches(983);
        require(mask983 == 1, "non-Verification Vested state must set noticeMask under AtSelection");

        bytes32[] memory emptySibs = new bytes32[](0);
        uint256 matState = batchExt.materializeLeaf(983, 0, _buildLeaf(specSel, true, 0), emptySibs);
        require(
            kernel.DEPENDENCIES().getDependencies(kernel.getRecognisedStateReference(matState).governedObjectId).length == 0,
            "non-Verification Vested state must not be pinned"
        );
    }

    function testPreRecordedNoticeDoesNotEmitDeferredWhileUnrecordedDoes() public {
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);
        bytes32 recip = batchExt.deriveRecipientHash(SUBJ_ACTOR, ACTOR_ADDR);
        bytes32 deferredTopic = keccak256("BatchNoticeMaterializationDeferred(uint256,uint64,uint64,uint256)");

        noticeExt.setNoticeWindow(500);
        batchExt.setActiveRule(AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false);

        // 1. Downgraded origin with pre-recorded notice (materialized from kernel) must NOT emit Deferred.
        (uint64 s1, uint64 t1) = _createVestedOrigin("prerecorded.origin.1");
        _downgradeVestedState(s1, t1, requestPackageId, APP, verifierAuth);

        bytes32 obPreSingle = keccak256("prerecorded.ob.single");
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(obPreSingle, s1, t1, recip);

        vm.recordLogs();
        _settleSingleSlot(984, _defaultSlot(obPreSingle, keccak256("prerecorded.eff.single"), s1, t1));
        CommitmentTestVm.Log[] memory logsPreSingle = vm.getRecordedLogs();
        require(
            !_hasAnyDeferredNoticeLog(logsPreSingle, deferredTopic),
            "pre-recorded single notice must not emit BatchNoticeMaterializationDeferred"
        );
        (,,,,,,,,, uint256 mask984,,,,,) = batchExt.batches(984);
        require(mask984 == 1, "noticeMask must remain set for downgraded origin");

        // 2. Multi-obligation group sharing one origin where ALL notices are pre-recorded must NOT emit Deferred.
        bytes32 obPreA = keccak256("prerecorded.ob.multi.a");
        bytes32 obPreB = keccak256("prerecorded.ob.multi.b");
        vm.prank(PRODUCER_ADDR);
        noticeExt.materializeNoticeFromKernel(obPreA, s1, t1, recip);
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(obPreB, uint48(block.timestamp), uint48(block.timestamp) + 500, recip);

        SlotSpec[] memory prePair = new SlotSpec[](2);
        prePair[0] = _defaultSlot(obPreA, keccak256("prerecorded.eff.multi.a"), s1, t1);
        prePair[1] = _defaultSlot(obPreB, keccak256("prerecorded.eff.multi.b"), s1, t1);
        uint64[] memory epochs2 = _twoEpochs(0, 0);
        bytes memory daPrePair = _encodeDa(prePair);
        (AVABatchCommitmentExtension.BatchAuth memory authPrePair, bytes memory sigPrePair) =
            _signBatch(985, daPrePair, epochs2);
        vm.recordLogs();
        batchExt.settleBatch(985, daPrePair, epochs2, authPrePair, sigPrePair);
        require(
            !_hasAnyDeferredNoticeLog(vm.getRecordedLogs(), deferredTopic),
            "fully pre-recorded group must not emit BatchNoticeMaterializationDeferred"
        );

        // 3. Unrecorded deferred notice (revoked evidence -> tryMaterialize returns 0) MUST still emit Deferred.
        (uint64 s2, uint64 t2) = _createVestedOrigin("prerecorded.origin.unrec");
        uint256 evId2 = kernel.getRecognisedStateReference(s2).evidenceReceiptId;
        vm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            evId2,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("prerecorded.ev.revoke"),
            "test:prerecorded-revoke"
        );

        bytes32 obUnrec = keccak256("prerecorded.ob.unrecorded");
        vm.recordLogs();
        _settleSingleSlot(986, _defaultSlot(obUnrec, keccak256("prerecorded.eff.unrecorded"), s2, t2));
        require(
            _hasDeferredNoticeLog(vm.getRecordedLogs(), deferredTopic, 986, s2, t2, 1),
            "unrecorded deferred notice must still emit BatchNoticeMaterializationDeferred"
        );

        // 4. Mixed group on unmaterializable origin (1 pre-recorded + 1 unrecorded) MUST still emit Deferred.
        bytes32 obMixPre = keccak256("prerecorded.ob.mix.pre");
        bytes32 obMixUnrec = keccak256("prerecorded.ob.mix.unrec");
        vm.prank(RESOLVER_ADDR);
        noticeExt.recordNoticeObligation(obMixPre, uint48(block.timestamp), uint48(block.timestamp) + 500, recip);

        SlotSpec[] memory mixPair = new SlotSpec[](2);
        mixPair[0] = _defaultSlot(obMixPre, keccak256("prerecorded.eff.mix.pre"), s2, t2);
        mixPair[1] = _defaultSlot(obMixUnrec, keccak256("prerecorded.eff.mix.unrec"), s2, t2);
        bytes memory daMixPair = _encodeDa(mixPair);
        (AVABatchCommitmentExtension.BatchAuth memory authMixPair, bytes memory sigMixPair) =
            _signBatch(987, daMixPair, epochs2);
        vm.recordLogs();
        batchExt.settleBatch(987, daMixPair, epochs2, authMixPair, sigMixPair);
        require(
            _hasDeferredNoticeLog(vm.getRecordedLogs(), deferredTopic, 987, s2, t2, 2),
            "mixed group with unrecorded notice must emit BatchNoticeMaterializationDeferred"
        );
    }

    function testSettleBatchRevertsOnBoundPackageDriftWithoutConsumingObligations() public {
        bytes32 driftWorkflow = keccak256("ava.commitment.test.workflow.settle-drift.v1");
        DriftableApplicationModule driftMod = new DriftableApplicationModule(APP);
        uint256 driftPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                driftWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("ava.commitment.test.settle-drift.compat.v1"),
                "test:settle-drift-pkg"
            ),
            _coreBindings(driftMod)
        );

        AVADispatchTrackGuard driftGuard = new AVADispatchTrackGuard(authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);
        AVABatchCommitmentExtension driftBatchExt = new AVABatchCommitmentExtension(
            kernel,
            driftGuard,
            noticeExt,
            APP,
            driftWorkflow,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        driftBatchExt.bindCoreConfig(driftPkgId, requestPolicyId);
        driftGuard.setTrackContract(address(driftBatchExt), driftGuard.TRACK_BATCH_COMMITMENT());
        driftBatchExt.setActiveRule(
            AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false
        );

        (uint64 originState, uint64 originTx) = _createVestedOrigin("settle.drift.origin");
        bytes32 obId = keccak256("settle.drift.ob");
        SlotSpec[] memory slots = new SlotSpec[](1);
        slots[0] = _defaultSlot(obId, keccak256("settle.drift.eff"), originState, originTx);
        bytes memory da = _encodeDa(slots);
        uint64[] memory epochs = _singleEpoch(0);

        AVABatchCommitmentExtension.BatchAuth memory auth = AVABatchCommitmentExtension.BatchAuth({
            authoriser: authoriserAddr,
            authoriserRoleKey: ROLE_AUTHORISER,
            authoriserAuthorityId: SUBJ_AUTHORISER,
            authDeadline: uint64(block.timestamp + 3_600)
        });
        (bytes32 formationRoot, uint16 itemCount, bytes32 daHash) = driftBatchExt.computeFormationRoot(988, da);
        bytes32 digest = driftBatchExt.batchFormationAuthDigest(
            988, formationRoot, itemCount, daHash, keccak256(abi.encode(epochs)), auth
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AUTHORISER_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        // Drift the bound package after bindCoreConfig.
        driftMod.drift(keccak256("settle.drifted.config.v2"));

        vm.expectRevert(abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidCoreBinding.selector));
        driftBatchExt.settleBatch(988, da, epochs, auth, sig);

        require(!driftBatchExt.isObligationConsumed(obId), "drifted settleBatch must not consume obligation");
        (, uint8 stage,,) = driftGuard.dispatchStates(obId);
        require(stage == 0, "track guard stage must stay untouched");
        (,,,,,,,,,,, uint64 settledAt,,,) = driftBatchExt.batches(988);
        require(settledAt == 0, "drifted batch must not record settlement");
    }

    function testSettleBatchRevertsFailClosedWhenBoundModuleIdentityReverts() public {
        bytes32 driftWorkflow = keccak256("ava.commitment.test.workflow.settle-id-revert.v1");
        DriftableApplicationModule driftMod = new DriftableApplicationModule(APP);
        uint256 driftPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                driftWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("ava.commitment.test.settle-id-revert.compat.v1"),
                "test:settle-id-revert-pkg"
            ),
            _coreBindings(driftMod)
        );

        AVADispatchTrackGuard driftGuard = new AVADispatchTrackGuard(authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);
        AVABatchCommitmentExtension driftBatchExt = new AVABatchCommitmentExtension(
            kernel,
            driftGuard,
            noticeExt,
            APP,
            driftWorkflow,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        driftBatchExt.bindCoreConfig(driftPkgId, requestPolicyId);
        driftGuard.setTrackContract(address(driftBatchExt), driftGuard.TRACK_BATCH_COMMITMENT());
        driftBatchExt.setActiveRule(
            AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION, false
        );

        (uint64 originState, uint64 originTx) = _createVestedOrigin("settle.id-revert.origin");
        bytes32 obId = keccak256("settle.id-revert.ob");
        SlotSpec[] memory slots = new SlotSpec[](1);
        slots[0] = _defaultSlot(obId, keccak256("settle.id-revert.eff"), originState, originTx);
        bytes memory da = _encodeDa(slots);
        uint64[] memory epochs = _singleEpoch(0);

        AVABatchCommitmentExtension.BatchAuth memory auth = AVABatchCommitmentExtension.BatchAuth({
            authoriser: authoriserAddr,
            authoriserRoleKey: ROLE_AUTHORISER,
            authoriserAuthorityId: SUBJ_AUTHORISER,
            authDeadline: uint64(block.timestamp + 3_600)
        });
        (bytes32 formationRoot, uint16 itemCount, bytes32 daHash) = driftBatchExt.computeFormationRoot(989, da);
        bytes32 digest = driftBatchExt.batchFormationAuthDigest(
            989, formationRoot, itemCount, daHash, keccak256(abi.encode(epochs)), auth
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AUTHORISER_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        // Make moduleIdentityHash() revert; settleBatch must fail closed without consuming obligations.
        bytes memory idErr = abi.encodeWithSignature("ModuleIdentityProbeFailed()");
        driftMod.setIdentityRevert(idErr);

        vm.expectRevert(idErr);
        driftBatchExt.settleBatch(989, da, epochs, auth, sig);

        require(!driftBatchExt.isObligationConsumed(obId), "reverting identity probe must not consume obligation");
        (, uint8 stage,,) = driftGuard.dispatchStates(obId);
        require(stage == 0, "track guard stage must stay untouched on identity revert");
        (,,,,,,,,,,, uint64 settledAt,,,) = driftBatchExt.batches(989);
        require(settledAt == 0, "batch must not record settlement on identity revert");
    }

    function _hasAnyDeferredNoticeLog(CommitmentTestVm.Log[] memory logs, bytes32 topic) private view returns (bool) {
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(batchExt) && logs[i].topics.length > 0 && logs[i].topics[0] == topic) {
                return true;
            }
        }
        return false;
    }

    function _hasDeferredNoticeLog(
        CommitmentTestVm.Log[] memory logs,
        bytes32 topic,
        uint256 batchId,
        uint64 originStateId,
        uint64 originTransitionId,
        uint256 expectedCount
    ) private view returns (bool) {
        for (uint256 i = 0; i < logs.length; ++i) {
            if (
                logs[i].emitter == address(batchExt) && logs[i].topics.length == 3 && logs[i].topics[0] == topic
                    && uint256(logs[i].topics[1]) == batchId && uint256(logs[i].topics[2]) == originStateId
            ) {
                (uint64 emittedTx, uint256 emittedCount) = abi.decode(logs[i].data, (uint64, uint256));
                if (emittedTx == originTransitionId && emittedCount == expectedCount) return true;
            }
        }
        return false;
    }

    function testBatchCompactEip2098AndMalleabilityParity() public {
        (uint64 originStateId, uint64 originTxId) = _createVestedOrigin("batch.compact.origin");
        SlotSpec[] memory slots = new SlotSpec[](1);
        slots[0] = _defaultSlot(keccak256("batch.compact.ob"), keccak256("batch.compact.eff"), originStateId, originTxId);
        bytes memory da = _encodeDa(slots);
        uint64[] memory epochs = _singleEpoch(0);
        uint256 batchId = 995;
        AVABatchCommitmentExtension.BatchAuth memory auth = AVABatchCommitmentExtension.BatchAuth({
            authoriser: authoriserAddr,
            authoriserRoleKey: ROLE_AUTHORISER,
            authoriserAuthorityId: SUBJ_AUTHORISER,
            authDeadline: uint64(block.timestamp + 3_600)
        });
        (bytes32 formationRoot, uint16 itemCount, bytes32 daHash) = batchExt.computeFormationRoot(batchId, da);
        bytes32 digest = batchExt.batchFormationAuthDigest(
            batchId, formationRoot, itemCount, daHash, keccak256(abi.encode(epochs)), auth
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AUTHORISER_PK, digest);
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

        bytes memory highSSig = abi.encodePacked(r, bytes32(secp256k1n - uint256(s)), uint8(v == 27 ? 28 : 27));
        vm.expectRevert(
            abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidAuthoriserSignature.selector, authoriserAddr)
        );
        batchExt.settleBatch(batchId, da, epochs, auth, highSSig);

        bytes memory badVSig = abi.encodePacked(r, s, uint8(v - 27));
        vm.expectRevert(
            abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidAuthoriserSignature.selector, authoriserAddr)
        );
        batchExt.settleBatch(batchId, da, epochs, auth, badVSig);

        bytes memory compactSig = abi.encodePacked(r, bytes32((uint256(v - 27) << 255) | uint256(s)));
        batchExt.settleBatch(batchId, da, epochs, auth, compactSig);
        (,,,,,,,,,,, uint64 settledAt,,,) = batchExt.batches(batchId);
        require(settledAt != 0, "compact batch settle failed");
    }
}

contract LegacyKernelWithoutTransitionLink {
    AVAGovernanceKernel public immutable INNER;

    constructor(AVAGovernanceKernel inner_) {
        INNER = inner_;
    }

    function AUTHORITY_MATRIX() external view returns (AVAAuthorityMatrix) {
        return INNER.AUTHORITY_MATRIX();
    }

    function nextTransitionId() external view returns (uint256) {
        return INNER.nextTransitionId();
    }

    function getRecognisedStateReference(uint256 id)
        external
        view
        returns (AVAGovernanceKernel.RecognisedStateReference memory)
    {
        return INNER.getRecognisedStateReference(id);
    }
}

contract LegacyGuardWithoutEffectiveProduced {
    AVADispatchTrackGuard public immutable INNER;

    constructor(AVADispatchTrackGuard inner_) {
        INNER = inner_;
    }

    function APP_ID() external view returns (bytes32) {
        return INNER.APP_ID();
    }

    function AUTHORITY_MATRIX() external view returns (AVAAuthorityMatrix) {
        return INNER.AUTHORITY_MATRIX();
    }

    function dispatchStates(bytes32 obligationId)
        external
        view
        returns (uint8 track, uint8 stage, uint48 updatedAt, uint64 handoffEpoch)
    {
        return INNER.dispatchStates(obligationId);
    }
}

contract LegacyKernelWithoutSourceTuple {
    AVAGovernanceKernel public immutable INNER;

    constructor(AVAGovernanceKernel inner_) {
        INNER = inner_;
    }

    function AUTHORITY_MATRIX() external view returns (address) {
        return address(INNER.AUTHORITY_MATRIX());
    }

    function DEPENDENCIES() external view returns (address) {
        return address(INNER.DEPENDENCIES());
    }

    function EVIDENCE_REGISTRY() external view returns (address) {
        return address(INNER.EVIDENCE_REGISTRY());
    }

    function IDENTITY_REGISTRY() external view returns (address) {
        return address(INNER.IDENTITY_REGISTRY());
    }

    function RULE_PACKAGE_REGISTRY() external view returns (address) {
        return address(INNER.RULE_PACKAGE_REGISTRY());
    }

    function DISCLOSURE_REGISTRY() external view returns (address) {
        return address(INNER.DISCLOSURE_REGISTRY());
    }
}

contract LegacyAuthorityWithoutPermissionState {
    AVAAuthorityMatrix public immutable INNER;

    constructor(AVAAuthorityMatrix inner_) {
        INNER = inner_;
    }

    function APPLICATION_REGISTRY() external view returns (address) {
        return address(INNER.APPLICATION_REGISTRY());
    }
}

contract LegacyKernelWithCustomAuthority {
    AVAGovernanceKernel public immutable INNER;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;

    constructor(AVAGovernanceKernel inner_, AVAAuthorityMatrix authority_) {
        INNER = inner_;
        AUTHORITY_MATRIX = authority_;
    }

    function DEPENDENCIES() external view returns (address) {
        return address(INNER.DEPENDENCIES());
    }

    function EVIDENCE_REGISTRY() external view returns (address) {
        return address(INNER.EVIDENCE_REGISTRY());
    }

    function IDENTITY_REGISTRY() external view returns (address) {
        return address(INNER.IDENTITY_REGISTRY());
    }

    function RULE_PACKAGE_REGISTRY() external view returns (address) {
        return address(INNER.RULE_PACKAGE_REGISTRY());
    }

    function DISCLOSURE_REGISTRY() external view returns (address) {
        return address(INNER.DISCLOSURE_REGISTRY());
    }

    function fetchSourceStateTuple(uint256 id)
        external
        view
        returns (uint256 stateWord, bytes32 appId, bytes32 workflowKey)
    {
        return INNER.fetchSourceStateTuple(id);
    }
}

contract LegacyGuardWithCustomAuthority {
    AVADispatchTrackGuard public immutable INNER;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;

    constructor(AVADispatchTrackGuard inner_, AVAAuthorityMatrix authority_) {
        INNER = inner_;
        AUTHORITY_MATRIX = authority_;
    }

    function APP_ID() external view returns (bytes32) {
        return INNER.APP_ID();
    }

    function effectiveProducedRecord(bytes32 obligationId)
        external
        view
        returns (bool produced, bool disputed, bytes32 effectHash, uint48 occurredAt, uint64 latestCorrectionId)
    {
        return INNER.effectiveProducedRecord(obligationId);
    }
}

contract FlakyKernelProxy {
    error TransientReadFailure();

    AVAGovernanceKernel public immutable INNER;
    uint8 public failStateRefMode;
    uint8 public failLinkMode;
    uint256 public failOnlyTxId;

    constructor(AVAGovernanceKernel inner_) {
        INNER = inner_;
    }

    function setModes(uint8 stateRefMode_, uint8 linkMode_, uint256 onlyTxId_) external {
        failStateRefMode = stateRefMode_;
        failLinkMode = linkMode_;
        failOnlyTxId = onlyTxId_;
    }

    function AUTHORITY_MATRIX() external view returns (AVAAuthorityMatrix) {
        return INNER.AUTHORITY_MATRIX();
    }

    function nextTransitionId() external view returns (uint256) {
        return INNER.nextTransitionId();
    }

    function getRecognisedStateReference(uint256 id) external view {
        uint8 mode = failStateRefMode;
        if (mode == 1) {
            assembly {
                revert(0, 0)
            }
        }
        if (mode == 2) revert TransientReadFailure();
        if (mode == 3) {
            assembly {
                mstore(0, 1)
                return(0, 32)
            }
        }
        if (mode == 4) {
            // Zero-filled 0x160-byte successful response (appId == 0, id == 0, lastTxId == 0).
            bytes memory zeros = new bytes(0x160);
            assembly {
                return(add(zeros, 0x20), 0x160)
            }
        }
        if (mode == 5 || mode == 6) {
            // Valid real state ref corrupted in-flight: mode 5 zeroes lastTransitionId (offset 0x140); mode 6 corrupts id (offset 0x00).
            address innerTarget = address(INNER);
            bytes4 innerSel = AVAGovernanceKernel.getRecognisedStateReference.selector;
            assembly {
                mstore(0, innerSel)
                mstore(4, id)
                let ok := staticcall(gas(), innerTarget, 0, 0x24, 0, 0)
                let size := returndatasize()
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, size)
                if ok {
                    switch mode
                    case 5 { mstore(add(ptr, 0x140), 0) }
                    default { mstore(ptr, add(id, 1)) }
                    return(ptr, size)
                }
                revert(ptr, size)
            }
        }
        address target = address(INNER);
        bytes4 sel = AVAGovernanceKernel.getRecognisedStateReference.selector;
        assembly {
            mstore(0, sel)
            mstore(4, id)
            let ok := staticcall(gas(), target, 0, 0x24, 0, 0)
            let size := returndatasize()
            let ptr := mload(0x40)
            returndatacopy(ptr, 0, size)
            if ok { return(ptr, size) }
            revert(ptr, size)
        }
    }

    function getRecognisedStateTransitionLink(uint256 id) external view {
        uint8 mode = failLinkMode;
        if (mode != 0 && (failOnlyTxId == 0 || failOnlyTxId == id)) {
            if (mode == 1) {
                assembly {
                    revert(0, 0)
                }
            }
            if (mode == 2) revert TransientReadFailure();
            if (mode == 3) {
                assembly {
                    mstore(0, 1)
                    return(0, 32)
                }
            }
            if (mode == 4) {
                // Zero-filled 0xa0-byte successful response (stateId == 0, toStatus == None).
                bytes memory zeros = new bytes(0xa0);
                assembly {
                    return(add(zeros, 0x20), 0xa0)
                }
            }
            if (mode == 5) {
                // Nonzero stateId with invalid toStatus == None (0).
                bytes memory badLink = new bytes(0xa0);
                assembly {
                    mstore(add(badLink, 0x20), 1)
                    return(add(badLink, 0x20), 0xa0)
                }
            }
        }
        address target = address(INNER);
        bytes4 sel = AVAGovernanceKernel.getRecognisedStateTransitionLink.selector;
        assembly {
            mstore(0, sel)
            mstore(4, id)
            let ok := staticcall(gas(), target, 0, 0x24, 0, 0)
            let size := returndatasize()
            let ptr := mload(0x40)
            returndatacopy(ptr, 0, size)
            if ok { return(ptr, size) }
            revert(ptr, size)
        }
    }
}

contract LegacyPackageRegistryWithoutDriftView {
    AVACoreRulePackageRegistry public immutable INNER;

    constructor(AVACoreRulePackageRegistry inner_) {
        INNER = inner_;
    }

    function getActivePackageId(bytes32 appId, bytes32 workflowKey) external view returns (uint256) {
        return INNER.getActivePackageId(appId, workflowKey);
    }
}

contract LegacyKernelWithCustomPackageRegistry {
    AVAGovernanceKernel public immutable INNER;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;

    constructor(AVAGovernanceKernel inner_, AVACoreRulePackageRegistry rulePackageRegistry_) {
        INNER = inner_;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
    }

    function AUTHORITY_MATRIX() external view returns (address) {
        return address(INNER.AUTHORITY_MATRIX());
    }

    function DEPENDENCIES() external view returns (address) {
        return address(INNER.DEPENDENCIES());
    }

    function EVIDENCE_REGISTRY() external view returns (address) {
        return address(INNER.EVIDENCE_REGISTRY());
    }

    function IDENTITY_REGISTRY() external view returns (address) {
        return address(INNER.IDENTITY_REGISTRY());
    }

    function DISCLOSURE_REGISTRY() external view returns (address) {
        return address(INNER.DISCLOSURE_REGISTRY());
    }

    function fetchSourceStateTuple(uint256 id)
        external
        view
        returns (uint256 stateWord, bytes32 appId, bytes32 workflowKey)
    {
        return INNER.fetchSourceStateTuple(id);
    }
}

contract DriftableApplicationModule is IAVAApplicationModule, RuleModuleIdentity {
    bytes32 public immutable APP_ID;
    bytes32 public extraConfig;
    bytes32 public appIdOverride;
    bool public returnZeroIdentity;
    bytes public identityRevertData;
    bytes public appIdRevertData;

    constructor(bytes32 appId) {
        if (appId == bytes32(0)) revert AVACoreTypes.EmptyValue();
        APP_ID = appId;
    }

    function drift(bytes32 nextConfig) external {
        extraConfig = nextConfig;
    }

    function setIdentityRevert(bytes calldata data) external {
        identityRevertData = data;
    }

    function setAppIdRevert(bytes calldata data) external {
        appIdRevertData = data;
    }

    function setAppIdOverride(bytes32 nextAppId) external {
        appIdOverride = nextAppId;
    }

    function setReturnZeroIdentity(bool enabled) external {
        returnZeroIdentity = enabled;
    }

    function moduleIdentityHash() external view override(IRuleModuleIdentity, RuleModuleIdentity) returns (bytes32) {
        bytes memory err = identityRevertData;
        if (err.length != 0) {
            assembly {
                revert(add(err, 0x20), mload(err))
            }
        }
        if (returnZeroIdentity) return bytes32(0);
        return keccak256(abi.encode(keccak256("AVA_RULE_MODULE_IDENTITY_V1"), address(this).codehash, _moduleConfigurationHash()));
    }

    function applicationId() external view returns (bytes32) {
        bytes memory err = appIdRevertData;
        if (err.length != 0) {
            assembly {
                revert(add(err, 0x20), mload(err))
            }
        }
        return appIdOverride == bytes32(0) ? APP_ID : appIdOverride;
    }

    function validateGovernedObject(GovernedObjectContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateRecognisedStateFormation(RecognisedStateFormationContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateRecognisedStateTransition(RecognisedStateTransitionContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateEvidence(EvidenceContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateDownstreamRecord(DownstreamRecordContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(APP_ID, extraConfig));
    }
}

contract NonMonotonicKernelProxy {
    AVAGovernanceKernel public immutable INNER;
    uint256 public overrideFromTxId;
    uint256 public overridePrevToTxId;
    uint256 public overrideHopBackTxId;

    constructor(AVAGovernanceKernel inner_) {
        INNER = inner_;
    }

    function setOverrides(uint256 fromTxId_, uint256 prevToTxId_, uint256 hopBackTxId_) external {
        overrideFromTxId = fromTxId_;
        overridePrevToTxId = prevToTxId_;
        overrideHopBackTxId = hopBackTxId_;
    }

    function AUTHORITY_MATRIX() external view returns (AVAAuthorityMatrix) {
        return INNER.AUTHORITY_MATRIX();
    }

    function nextTransitionId() external view returns (uint256) {
        return INNER.nextTransitionId();
    }

    function getRecognisedStateReference(uint256 id) external view {
        address target = address(INNER);
        bytes4 sel = AVAGovernanceKernel.getRecognisedStateReference.selector;
        assembly {
            mstore(0, sel)
            mstore(4, id)
            let ok := staticcall(gas(), target, 0, 0x24, 0, 0)
            let size := returndatasize()
            let ptr := mload(0x40)
            returndatacopy(ptr, 0, size)
            if ok { return(ptr, size) }
            revert(ptr, size)
        }
    }

    function getRecognisedStateTransitionLink(uint256 id) external view {
        address target = address(INNER);
        bytes4 sel = AVAGovernanceKernel.getRecognisedStateTransitionLink.selector;
        uint256 prevOverride;
        bool hasOverride;
        if (overrideFromTxId != 0 && id == overrideFromTxId) {
            prevOverride = overridePrevToTxId;
            hasOverride = true;
        } else if (overrideHopBackTxId != 0 && id == overridePrevToTxId) {
            prevOverride = overrideHopBackTxId;
            hasOverride = true;
        }
        assembly {
            mstore(0, sel)
            mstore(4, id)
            let ok := staticcall(gas(), target, 0, 0x24, 0, 0)
            let size := returndatasize()
            let ptr := mload(0x40)
            returndatacopy(ptr, 0, size)
            if ok {
                if hasOverride { mstore(add(ptr, 0x20), prevOverride) }
                return(ptr, size)
            }
            revert(ptr, size)
        }
    }
}
