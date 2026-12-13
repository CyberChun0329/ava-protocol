// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEventTime} from "../../src/core/AVAEventTime.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {IAVACorrectionReview} from "../../src/core/interfaces/IAVACorrectionReview.sol";
import {AVAChallengeExtension} from "../../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVAKeeperGateway} from "../../src/extensions/liveness/AVAKeeperGateway.sol";
import {AVALeasePolicy} from "../../src/extensions/liveness/AVALeasePolicy.sol";
import {AVALivenessGuard} from "../../src/extensions/liveness/AVALivenessGuard.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestInvariantHandler, SingleHandlerInvariantTest} from "../helpers/InvariantHarness.sol";

/// @notice Exercises deadlines, keeper calls and lease changes across random call sequences.
/// @dev Tracks forbidden progression and timeouts, independent withdrawal, and lease validity across renewals and revocations.
contract LivenessAndLeaseHandler is RequestInvariantHandler {
    bytes32 private constant APP = keccak256("liveness.lease.invariant.app.v1");
    bytes32 private constant ROLE_TIMEOUT_GATEWAY = keccak256("liveness.lease.inv.role.gateway.v1");
    bytes32 private constant SUBJECT_TIMEOUT_GATEWAY = keccak256("liveness.lease.inv.subj.gateway.v1");
    bytes32 private constant ROLE_REVIEWER = keccak256("liveness.lease.inv.role.reviewer.v1");
    bytes32 private constant SUBJECT_REVIEWER = keccak256("liveness.lease.inv.subj.reviewer.v1");
    bytes32 private constant SUBJECT_CHALLENGER = keccak256("liveness.lease.inv.subj.challenger.v1");
    bytes32 private constant ESCALATION_WORKFLOW = keccak256("liveness.lease.inv.esc.wf.v1");
    bytes32 private constant ESCALATION_POLICY = keccak256("liveness.lease.inv.esc.pol.v1");

    address private constant EXTERNAL_KEEPER = address(0xBEEF11);
    address private constant CHALLENGER_ACTOR = address(0xA402);
    address private constant REVIEWER_ACTOR = address(0xA401);

    uint256 private constant MAX_STATES = 12;
    uint256 private constant MAX_LEASES = 16;

    AVAChallengeExtension public challenges;
    IAVACorrectionReview public corrections;
    AVALivenessGuard public livenessGuard;
    AVALeasePolicy public leasePolicy;
    AVAKeeperGateway public keeperGateway;

    struct TrackedState {
        uint256 stateId;
        uint64 deadline;
        AVALivenessGuard.TimeoutOutcome outcome;
        uint256 openChallengeId;
        uint256 reviewCaseId;
        bool deadlineSet;
        bool everChallenged;
        bool correctedOrVoided;
    }

    struct TrackedLease {
        uint256 leaseId;
        uint64 subjectEpochAtGrant;
        bool everRevoked;
    }

    TrackedState[] private states;
    TrackedLease[] private trackedLeases;
    uint256 private salt;
    bool public invalidSuccess;

    constructor() {
        PermissiveApplicationModule appMod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appMod, keccak256("liveness.lease.inv.obj"));

        challenges =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        corrections = IAVACorrectionReview(address(kernel.CORRECTIONS()));
        livenessGuard = new AVALivenessGuard(kernel, address(0), address(0), address(0), address(challenges));
        leasePolicy = new AVALeasePolicy(authorityMatrix, address(0), address(0));
        keeperGateway = new AVAKeeperGateway(kernel, livenessGuard);

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(livenessGuard));
        bindings[7] = _coreBinding(AVACapabilityKeys.AUTHORITY_POLICY, address(leasePolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "inv:liveness-v2"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(challenges));
        kernel.bindTransitionGuard(requestPackageId, address(challenges));

        // The fixture grants the gateway only the transition permission.
        identityRegistry.assignSubject(
            address(keeperGateway), APP, ROLE_TIMEOUT_GATEWAY, SUBJECT_TIMEOUT_GATEWAY, "inv:keeper-gw"
        );
        authorityMatrix.setPermission(APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        keeperGateway.configureAppGateway(APP, ROLE_TIMEOUT_GATEWAY, SUBJECT_TIMEOUT_GATEWAY, false);
        livenessGuard.setKeeperGateway(APP, address(keeperGateway), true);

        // Require a lease for the verifier and exempt the gateway, source and reviewer roles.
        leasePolicy.setRoleLeaseExempt(APP, REQUEST_WORKFLOW, ROLE_TIMEOUT_GATEWAY, true);
        leasePolicy.setRoleLeaseExempt(APP, REQUEST_WORKFLOW, ROLE_SOURCE, true);
        leasePolicy.setRoleLeaseExempt(APP, REQUEST_WORKFLOW, ROLE_REVIEWER, true);

        identityRegistry.assignSubject(CHALLENGER_ACTOR, APP, ROLE_SOURCE, SUBJECT_CHALLENGER, "inv:challenger");
        identityRegistry.assignSubject(REVIEWER_ACTOR, APP, ROLE_REVIEWER, SUBJECT_REVIEWER, "inv:reviewer");
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_CLOSE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_CLOSE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);
        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);

        // The initial lease becomes usable once setup moves past its start second.
        grantLease(0, 180, 3, 120);
    }

    function seedInitialStates() external {
        createStateWithDeadline(0, 600);
        createStateWithDeadline(1, 600);
        createStateWithDeadline(2, 600);
    }

    function createStateWithDeadline(uint8 outcomeRaw, uint64 deadlineDeltaRaw) public {
        if (states.length >= MAX_STATES) return;
        if (!leasePolicy.hasActiveLease(APP, REQUEST_WORKFLOW, ROLE_VERIFIER, _authority(ROLE_VERIFIER))) return;

        uint256 s = ++salt;
        bytes32 commitment = keccak256(abi.encode("liveness.inv.state", s));

        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(commitment, "ev")),
                evidenceTypeHash: keccak256("liveness.inv.ev"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "inv:ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: requestObjectTypeKey,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: _authority(ROLE_SOURCE),
                uri: "inv:obj"
            })
        );
        requestVm.stopPrank();

        requestVm.prank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode("liveness.inv.form", s)),
                reasonURI: "inv:form"
            }),
            keccak256(abi.encode("liveness.inv.chal", s)),
            "inv:chal"
        );

        AVALivenessGuard.TimeoutOutcome outcome = AVALivenessGuard.TimeoutOutcome((outcomeRaw % 3) + 1);
        uint64 deadline = uint64(block.timestamp + _bound(deadlineDeltaRaw, 60, 1_800));
        bytes32 escWf = outcome == AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry ? ESCALATION_WORKFLOW : bytes32(0);
        bytes32 escPol = outcome == AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry ? ESCALATION_POLICY : bytes32(0);
        livenessGuard.setDeadline(stateId, deadline, outcome, escWf, escPol);

        states.push(TrackedState(stateId, deadline, outcome, 0, 0, true, false, false));
    }

    function attemptVest(uint256 seed) public {
        if (states.length == 0) return;
        TrackedState storage ts = states[seed % states.length];
        AVAGovernanceKernel.RecognisedStateReference memory st = kernel.getRecognisedStateReference(ts.stateId);
        if (st.status != AVACoreTypes.RecognisedStateStatus.Challengeable) return;

        bool hasLease = leasePolicy.hasActiveLease(APP, REQUEST_WORKFLOW, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        (AVAEventTime.Relation rel, bool canProg,,) = livenessGuard.evaluateDeadline(ts.stateId);
        bool openChal = livenessGuard.hasOpenChallenge(ts.stateId);

        if (hasLease && canProg && !openChal) {
            requestVm.prank(VERIFIER_ACTOR);
            kernel.vestRecognisedState(_transitionInput(ts.stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        } else {
            // An invalid vest attempt is recorded for the final invariant check.
            requestVm.prank(VERIFIER_ACTOR);
            (bool ok,) = address(kernel).call(
                abi.encodeCall(
                    AVAGovernanceKernel.vestRecognisedState,
                    (_transitionInput(ts.stateId, AVACoreTypes.RecognisedStateStatus.Vested))
                )
            );
            if (ok) invalidSuccess = true;
            if (rel != AVAEventTime.Relation.Before) {
                require(!canProg, "non-Before relation reported canProgress");
            }
        }
    }

    function openChallenge(uint256 seed) public {
        if (states.length == 0) return;
        TrackedState storage ts = states[seed % states.length];
        if (ts.everChallenged) return;
        AVAGovernanceKernel.RecognisedStateReference memory st = kernel.getRecognisedStateReference(ts.stateId);
        if (st.status != AVACoreTypes.RecognisedStateStatus.Challengeable) return;

        uint256 s = ++salt;
        requestVm.startPrank(CHALLENGER_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: SUBJECT_CHALLENGER,
                commitment: keccak256(abi.encode("liveness.inv.chev", s)),
                evidenceTypeHash: keccak256("liveness.inv.chev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: SUBJECT_CHALLENGER,
                uri: "inv:chev"
            })
        );
        uint256 chObj = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: requestObjectTypeKey,
                objectCommitment: keccak256(abi.encode("liveness.inv.chobj", s)),
                parentObjectId: st.governedObjectId,
                subjectId: SUBJECT_CHALLENGER,
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256(abi.encode("liveness.inv.chobj", s)),
                authorityId: SUBJECT_CHALLENGER,
                uri: "inv:chobj"
            })
        );
        uint256 chState = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chObj,
                roleKey: ROLE_SOURCE,
                authorityId: SUBJECT_CHALLENGER,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256(abi.encode("liveness.inv.chstate", s)),
                reasonURI: "inv:chstate"
            })
        );
        uint256 challengeId = challenges.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                challengeRecognisedStateId: chState,
                challengedRecognisedStateId: ts.stateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256(abi.encode("liveness.inv.chreason", s)),
                reasonURI: "inv:chreason"
            })
        );
        requestVm.stopPrank();

        ts.openChallengeId = challengeId;
        ts.everChallenged = true;
    }

    function screenOrCloseChallenge(uint256 seed, bool doClose) public {
        if (states.length == 0) return;
        TrackedState storage ts = states[seed % states.length];
        if (ts.openChallengeId == 0) return;

        if (doClose && ts.reviewCaseId == 0) {
            requestVm.prank(REVIEWER_ACTOR);
            challenges.closeChallenge(
                ts.openChallengeId,
                ROLE_REVIEWER,
                SUBJECT_REVIEWER,
                keccak256(abi.encode("liveness.inv.close", ++salt)),
                "inv:close"
            );
            ts.openChallengeId = 0;
        } else if (!doClose && ts.reviewCaseId == 0) {
            requestVm.prank(REVIEWER_ACTOR);
            challenges.screenChallenge(ts.openChallengeId, ROLE_REVIEWER, SUBJECT_REVIEWER);
            ts.reviewCaseId = challenges.correctionReviewCaseIdByChallenge(ts.openChallengeId);
        }
    }

    /// @notice Checks that independent withdrawal remains available after the deadline.
    function executeIndependentCorrection(uint256 seed) public {
        if (states.length == 0) return;
        TrackedState storage ts = states[seed % states.length];
        if (ts.reviewCaseId == 0 || ts.correctedOrVoided) return;
        AVAGovernanceKernel.RecognisedStateReference memory st = kernel.getRecognisedStateReference(ts.stateId);
        if (
            st.status == AVACoreTypes.RecognisedStateStatus.Voided
                || st.status == AVACoreTypes.RecognisedStateStatus.Downgraded
                || st.status == AVACoreTypes.RecognisedStateStatus.Frozen
        ) {
            return;
        }

        uint256 s = ++salt;
        requestVm.startPrank(REVIEWER_ACTOR);
        uint256 reviewEvId = evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_REVIEWER,
                subjectId: SUBJECT_REVIEWER,
                commitment: keccak256(abi.encode("liveness.inv.rev-ev", s)),
                evidenceTypeHash: keccak256("liveness.inv.rev-type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: SUBJECT_REVIEWER,
                uri: "inv:rev-ev"
            }),
            corrections,
            ts.reviewCaseId
        );
        corrections.review(
            IAVACorrectionReview.ReviewInput({
                caseId: ts.reviewCaseId,
                expectedTargetVersion: st.lastTransitionId,
                evidenceId: reviewEvId,
                roleKey: ROLE_REVIEWER,
                authorityId: SUBJECT_REVIEWER,
                outcome: IAVACorrectionReview.Outcome.Withdrawn,
                reasonHash: keccak256(abi.encode("liveness.inv.withdrawn", s)),
                asset: address(0),
                recipient: address(0),
                amount: 0,
                finding: IAVACorrectionReview.FindingInput({
                    existingFindingId: 0,
                    supersedesFindingId: 0,
                    claimHash: keccak256(abi.encode("liveness.inv.claim", s)),
                    useScopeHash: keccak256(abi.encode("liveness.inv.scope", s)),
                    burdenHash: keccak256(abi.encode("liveness.inv.burden", s))
                })
            })
        );
        requestVm.stopPrank();

        ts.correctedOrVoided = true;
        ts.openChallengeId = 0;
    }

    function runKeeperSingle(uint256 seed) public {
        if (states.length == 0) return;
        TrackedState storage ts = states[seed % states.length];
        AVAGovernanceKernel.RecognisedStateReference memory st = kernel.getRecognisedStateReference(ts.stateId);
        (AVAEventTime.Relation rel,, bool canTrig,) = livenessGuard.evaluateDeadline(ts.stateId);
        bytes32 commit = keeperGateway.computeTransitionCommitment(ts.stateId);

        if (
            st.status == AVACoreTypes.RecognisedStateStatus.Challengeable && rel == AVAEventTime.Relation.After
                && canTrig
        ) {
            requestVm.prank(EXTERNAL_KEEPER);
            keeperGateway.triggerTimeoutTransition(
                ts.stateId, commit, keccak256(abi.encode("liveness.inv.keeper.single", ++salt))
            );
            require(
                kernel.getRecognisedStateReference(ts.stateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
                "keeper single did not transition to Frozen"
            );
        } else {
            // Record any successful freeze outside the guard's permitted conditions.
            requestVm.prank(EXTERNAL_KEEPER);
            (bool ok,) = address(keeperGateway).call(
                abi.encodeCall(
                    AVAKeeperGateway.triggerTimeoutTransition,
                    (ts.stateId, commit, keccak256(abi.encode("liveness.inv.keeper.neg", ++salt)))
                )
            );
            if (ok) invalidSuccess = true;
        }
    }

    function runKeeperBatch() public {
        uint256[MAX_STATES] memory eligibleIds;
        bytes32[MAX_STATES] memory eligibleCommits;
        uint256 eligibleCount;
        for (uint256 i; i < states.length; ++i) {
            uint256 sid = states[i].stateId;
            AVAGovernanceKernel.RecognisedStateReference memory st = kernel.getRecognisedStateReference(sid);
            if (st.status != AVACoreTypes.RecognisedStateStatus.Challengeable) continue;
            (AVAEventTime.Relation rel,, bool canTrig,) = livenessGuard.evaluateDeadline(sid);
            if (rel == AVAEventTime.Relation.After && canTrig) {
                eligibleIds[eligibleCount] = sid;
                eligibleCommits[eligibleCount] = keeperGateway.computeTransitionCommitment(sid);
                ++eligibleCount;
            }
        }
        if (eligibleCount == 0) return;

        uint256[] memory ids = new uint256[](eligibleCount);
        bytes32[] memory commits = new bytes32[](eligibleCount);
        for (uint256 i; i < eligibleCount; ++i) {
            ids[i] = eligibleIds[i];
            commits[i] = eligibleCommits[i];
        }

        requestVm.prank(EXTERNAL_KEEPER);
        uint256[] memory txIds = keeperGateway.triggerTimeoutTransitionsBatch(
            ids, commits, keccak256(abi.encode("liveness.inv.keeper.batch", ++salt))
        );
        require(txIds.length == eligibleCount, "batch length mismatch");
        for (uint256 i; i < eligibleCount; ++i) {
            require(
                kernel.getRecognisedStateReference(ids[i]).status == AVACoreTypes.RecognisedStateStatus.Frozen,
                "keeper batch did not transition to Frozen"
            );
        }
    }

    function grantLease(uint64 startOffsetRaw, uint64 durRaw, uint32 maxRenewalsRaw, uint64 maxExtRaw) public {
        if (trackedLeases.length >= MAX_LEASES) return;
        bytes32 verifierSubj = _authority(ROLE_VERIFIER);

        uint256 existingId = leasePolicy.activeLeaseIdByScope(
            keccak256(abi.encode(APP, REQUEST_WORKFLOW, ROLE_VERIFIER, verifierSubj))
        );
        if (existingId != 0) {
            AVALeasePolicy.LeaseRecord memory ex = leasePolicy.getLease(existingId);
            uint64 curEpoch = leasePolicy.subjectLeaseEpoch(APP, verifierSubj);
            if (!ex.revoked && ex.subjectEpoch == curEpoch && block.timestamp < ex.leasedUntil) {
                return;
            }
        }

        uint64 startTs = uint64(block.timestamp + _bound(startOffsetRaw, 0, 10));
        uint64 dur = uint64(_bound(durRaw, 60, 1 hours));
        uint64 endTs = startTs + dur;
        uint32 maxRenewals = uint32(_bound(maxRenewalsRaw, 0, 3));
        uint64 maxExt = maxRenewals == 0 ? 0 : uint64(_bound(maxExtRaw, 60, 1 hours));

        uint64 epoch = leasePolicy.subjectLeaseEpoch(APP, verifierSubj);
        uint256 leaseId = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubj,
                leasedAfter: startTs,
                leasedUntil: endTs,
                maxRenewals: maxRenewals,
                maxRenewalExtension: maxExt
            })
        );
        trackedLeases.push(TrackedLease(leaseId, epoch, false));
    }

    function renewLease(uint256 leaseSeed, uint64 extRaw) public {
        if (trackedLeases.length == 0) return;
        TrackedLease storage tl = trackedLeases[leaseSeed % trackedLeases.length];
        AVALeasePolicy.LeaseRecord memory lr = leasePolicy.getLease(tl.leaseId);
        bytes32 verifierSubj = _authority(ROLE_VERIFIER);
        uint64 curEpoch = leasePolicy.subjectLeaseEpoch(APP, verifierSubj);
        uint256 activeId = leasePolicy.activeLeaseIdByScope(
            keccak256(abi.encode(APP, REQUEST_WORKFLOW, ROLE_VERIFIER, verifierSubj))
        );

        bool canRenew = !lr.revoked && lr.subjectEpoch == curEpoch && activeId == tl.leaseId
            && block.timestamp < lr.leasedUntil && lr.renewalsUsed < lr.maxRenewals && lr.maxRenewalExtension > 0;

        if (canRenew) {
            uint64 ext = uint64(_bound(extRaw, 1, lr.maxRenewalExtension));
            leasePolicy.renewLease(tl.leaseId, lr.leasedUntil + ext);
        } else {
            // Record success if renewal bypasses the lease's current status, time or count limit.
            uint64 ext = lr.maxRenewalExtension > 0 ? 1 : 60;
            (bool ok,) = address(leasePolicy).call(
                abi.encodeCall(AVALeasePolicy.renewLease, (tl.leaseId, lr.leasedUntil + ext))
            );
            if (ok) invalidSuccess = true;
        }
    }

    function revokeLease(uint256 leaseSeed) public {
        if (trackedLeases.length == 0) return;
        TrackedLease storage tl = trackedLeases[leaseSeed % trackedLeases.length];
        AVALeasePolicy.LeaseRecord memory lr = leasePolicy.getLease(tl.leaseId);
        if (lr.revoked) return;
        leasePolicy.revokeLease(tl.leaseId, keccak256(abi.encode("liveness.inv.lease.rev", tl.leaseId, ++salt)));
        tl.everRevoked = true;
    }

    function bumpSubjectLeaseEpoch() public {
        leasePolicy.revokeSubjectLeases(
            APP, _authority(ROLE_VERIFIER), keccak256(abi.encode("liveness.inv.epoch", ++salt))
        );
    }

    function warpTime(uint256 deltaRaw, uint8 snapMode, uint256 targetSeed) public {
        uint8 mode = snapMode % 4;
        if (mode == 1 && states.length > 0) {
            // Test the exact deadline second.
            TrackedState storage ts = states[targetSeed % states.length];
            if (ts.deadline > block.timestamp) {
                requestVm.warp(ts.deadline);
                return;
            }
        } else if (mode == 2 && trackedLeases.length > 0) {
            // Test the exact lease expiry second.
            AVALeasePolicy.LeaseRecord memory lr = leasePolicy.getLease(trackedLeases[targetSeed % trackedLeases.length].leaseId);
            if (lr.leasedUntil > block.timestamp) {
                requestVm.warp(lr.leasedUntil);
                return;
            }
        }
        requestVm.warp(block.timestamp + _bound(deltaRaw, 1, 450));
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "forbidden liveness/lease/keeper transition succeeded");

        // Check the transition grant and the three forbidden permissions covered by this fixture.
        require(
            authorityMatrix.isAuthorisedSubject(
                address(keeperGateway),
                APP,
                ROLE_TIMEOUT_GATEWAY,
                AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE,
                SUBJECT_TIMEOUT_GATEWAY
            ),
            "keeper gateway lost transition permission"
        );
        require(
            !authorityMatrix.isAuthorised(address(keeperGateway), APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE)
                && !authorityMatrix.isAuthorised(address(keeperGateway), APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE)
                && !authorityMatrix.isAuthorised(address(keeperGateway), APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_REVIEW_CORRECTION),
            "keeper gateway over-privileged"
        );

        for (uint256 i; i < states.length; ++i) {
            TrackedState storage ts = states[i];
            (AVAEventTime.Relation rel, bool canProg, bool canTrig, AVALivenessGuard.TimeoutOutcome outcome) =
                livenessGuard.evaluateDeadline(ts.stateId);
            require(outcome == ts.outcome, "deadline outcome mutated");

            if (block.timestamp < ts.deadline) {
                require(rel == AVAEventTime.Relation.Before && canProg && !canTrig, "pre-deadline eval violated");
            } else if (block.timestamp == ts.deadline) {
                require(rel == AVAEventTime.Relation.Unknown && !canProg && !canTrig, "exact-cutoff not fail-closed");
            } else {
                require(rel == AVAEventTime.Relation.After && !canProg, "post-deadline progression not blocked");
                if (outcome == AVALivenessGuard.TimeoutOutcome.RejectOnExpiry) {
                    require(!canTrig, "RejectOnExpiry allowed timeout trigger");
                }
                if (canTrig) {
                    require(!livenessGuard.hasOpenChallenge(ts.stateId), "open challenge failed to block timeout trigger");
                }
            }

            // Check that every recorded keeper action came strictly after expiry and used a freeze outcome.
            AVAKeeperGateway.TimeoutExecutionRecord memory exec = keeperGateway.getTimeoutExecution(ts.stateId);
            if (exec.transitionId != 0) {
                require(
                    exec.outcome == AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
                        || exec.outcome == AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry,
                    "keeper executed non-freeze outcome"
                );
                require(exec.triggeredAt > ts.deadline, "keeper executed at or before deadline");
            }
        }

        bytes32 verifierSubj = _authority(ROLE_VERIFIER);
        uint64 liveEpoch = leasePolicy.subjectLeaseEpoch(APP, verifierSubj);
        for (uint256 i; i < trackedLeases.length; ++i) {
            TrackedLease storage tl = trackedLeases[i];
            AVALeasePolicy.LeaseRecord memory lr = leasePolicy.getLease(tl.leaseId);
            require(lr.renewalsUsed <= lr.maxRenewals, "renewalsUsed exceeded maxRenewals");
            if (tl.everRevoked) {
                require(lr.revoked && !leasePolicy.isLeaseActive(tl.leaseId), "lease revocation regressed");
            }
            if (lr.subjectEpoch != liveEpoch) {
                require(!leasePolicy.isLeaseActive(tl.leaseId), "epoch-bumped lease still active");
            }
            if (block.timestamp <= lr.leasedAfter || block.timestamp >= lr.leasedUntil) {
                require(!leasePolicy.isLeaseActive(tl.leaseId), "strict lease boundary violated");
            }
        }
    }
}

contract LivenessAndLeaseInvariantTest is SingleHandlerInvariantTest {
    LivenessAndLeaseHandler private handler;

    function setUp() public {
        invVm.warp(1_700_000_000);
        handler = new LivenessAndLeaseHandler();
        invVm.warp(1_700_000_002);
        handler.seedInitialStates();
        _setHandler(address(handler));
    }

    function _handlerSelectors() internal pure override returns (bytes4[] memory selectors) {
        selectors = new bytes4[](12);
        selectors[0] = LivenessAndLeaseHandler.createStateWithDeadline.selector;
        selectors[1] = LivenessAndLeaseHandler.attemptVest.selector;
        selectors[2] = LivenessAndLeaseHandler.openChallenge.selector;
        selectors[3] = LivenessAndLeaseHandler.screenOrCloseChallenge.selector;
        selectors[4] = LivenessAndLeaseHandler.executeIndependentCorrection.selector;
        selectors[5] = LivenessAndLeaseHandler.runKeeperSingle.selector;
        selectors[6] = LivenessAndLeaseHandler.runKeeperBatch.selector;
        selectors[7] = LivenessAndLeaseHandler.grantLease.selector;
        selectors[8] = LivenessAndLeaseHandler.renewLease.selector;
        selectors[9] = LivenessAndLeaseHandler.revokeLease.selector;
        selectors[10] = LivenessAndLeaseHandler.bumpSubjectLeaseEpoch.selector;
        selectors[11] = LivenessAndLeaseHandler.warpTime.selector;
    }

    function invariantLivenessCorrectionCutoffsKeeperAndLeaseBounds() public view {
        handler.assertInvariants();
    }
}
