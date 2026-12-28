// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVAEventTime} from "../src/core/AVAEventTime.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {IAVACorrectionReview} from "../src/core/interfaces/IAVACorrectionReview.sol";
import {
    IAVAAuthorityPolicyModule,
    IAVATransitionRuleModule
} from "../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVAPostTransitionHook} from "../src/core/interfaces/IAVAPostTransitionHook.sol";
import {IAVATransitionGuard} from "../src/core/interfaces/IAVATransitionGuard.sol";
import {IAVAApplicationModule} from "../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {AVAChallengeExtension} from "../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVALocalRuleRevisionPolicy} from "../src/extensions/governance/AVALocalRuleRevisionPolicy.sol";
import {AVARecognisedRuleGovernance} from "../src/extensions/governance/AVARecognisedRuleGovernance.sol";
import {AVADelegatedAccount} from "../src/extensions/delegation/AVADelegatedAccount.sol";
import {AVADelegationRegistry} from "../src/extensions/delegation/AVADelegationRegistry.sol";
import {AVAHierarchicalDelegatedAccount} from "../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol";
import {AVAHierarchicalDelegation} from "../src/extensions/delegation/AVAHierarchicalDelegation.sol";
import {IAVADelegationPolicy} from "../src/extensions/delegation/IAVADelegationPolicy.sol";
import {AVAKeeperGateway} from "../src/extensions/liveness/AVAKeeperGateway.sol";
import {AVALeasePolicy} from "../src/extensions/liveness/AVALeasePolicy.sol";
import {AVALivenessGuard} from "../src/extensions/liveness/AVALivenessGuard.sol";
import {IAVATimelinePointFeed} from "../src/extensions/liveness/IAVATimelinePointFeed.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";

contract MockTimelinePointFeed is IAVATimelinePointFeed {
    error FeedUnavailable();

    mapping(bytes32 => AVAEventTime.Point) private points;
    bool public shouldRevert;
    uint8 public faultMode; // 0 = normal, 1 = custom revert, 2 = empty revert, 3 = empty return (0B), 4 = truncated return (32B)

    function setShouldRevert(bool revert_) external {
        shouldRevert = revert_;
    }

    function setFaultMode(uint8 mode_) external {
        faultMode = mode_;
    }

    function setPoint(bytes32 key, uint256 secondsSinceEpoch, uint256 orderInSecond, bytes32 returnedTimeline) external {
        points[key] = AVAEventTime.Point(secondsSinceEpoch, orderInSecond, returnedTimeline);
    }

    function currentEventPoint(bytes32 timeline) external view override returns (AVAEventTime.Point memory) {
        if (shouldRevert || faultMode == 1) revert FeedUnavailable();
        if (faultMode == 2) {
            assembly {
                revert(0, 0)
            }
        }
        if (faultMode == 3) {
            assembly {
                return(0, 0)
            }
        }
        if (faultMode == 4) {
            assembly {
                mstore(0x00, 0xdeadbeef)
                return(0x00, 0x20)
            }
        }
        return points[timeline];
    }
}

contract HoldInnerTransitionGuard is IAVATransitionGuard, RuleModuleIdentity {
    error HeldByInnerGuard(uint256 recognisedStateId);

    mapping(uint256 => bool) public held;
    bytes32 public configTag;

    function setHeld(uint256 recognisedStateId, bool isHeld) external {
        held[recognisedStateId] = isHeld;
    }

    function tamperConfigTag(bytes32 newTag) external {
        configTag = newTag;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return configTag;
    }

    function validateTransition(
        uint256,
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind
    ) external view override {
        if (held[recognisedStateId] && toStatus == AVACoreTypes.RecognisedStateStatus.Vested) {
            revert HeldByInnerGuard(recognisedStateId);
        }
    }
}

contract TamperableInnerTransitionRule is IAVATransitionRuleModule, RuleModuleIdentity {
    error BlockedByInnerRule(uint256 recognisedStateId);

    bool public blockAll;
    bytes32 public configTag;

    function setBlockAll(bool blocked) external {
        blockAll = blocked;
    }

    function tamperConfigTag(bytes32 newTag) external {
        configTag = newTag;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return configTag;
    }

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata context)
        external
        view
        override
    {
        if (blockAll) revert BlockedByInnerRule(context.recognisedStateId);
    }
}

/// @notice Supplies configurable challenge counts, errors and malformed returns.
contract MockFailClosedChallengeExtension is IAVATransitionRuleModule, RuleModuleIdentity {
    error ChallengeQueryFailed(uint256 recognisedStateId);

    uint8 public mode; // 0 = return count, 1 = revert custom error, 2 = revert empty, 3 = return invalid ABI length
    uint256 public count;

    function setMode(uint8 mode_, uint256 count_) external {
        mode = mode_;
        count = count_;
    }

    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("mock.failclosed.challenge.v1");
    }

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata)
        external
        pure
        override
    {}

    function openChallengeCountByRecognisedState(uint256 recognisedStateId) external view returns (uint256) {
        if (mode == 1) revert ChallengeQueryFailed(recognisedStateId);
        if (mode == 2) {
            assembly {
                revert(0, 0)
            }
        }
        if (mode == 3) {
            assembly {
                return(0, 0)
            }
        }
        return count;
    }
}

contract TamperableInnerPolicies is IAVAAuthorityPolicyModule, IAVADelegationPolicy, RuleModuleIdentity {
    error BlockedByInnerAuthorityPolicy();
    error BlockedByInnerDelegationPolicy();

    bool public blockAuthority;
    bool public blockDelegation;
    bytes32 public configTag;

    function setBlockAuthority(bool blocked) external {
        blockAuthority = blocked;
    }

    function setBlockDelegation(bool blocked) external {
        blockDelegation = blocked;
    }

    function tamperConfigTag(bytes32 newTag) external {
        configTag = newTag;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return configTag;
    }

    function validateAuthority(AuthorityContext calldata) external view override {
        if (blockAuthority) revert BlockedByInnerAuthorityPolicy();
    }

    function validateDelegation(DelegationExecutionContext calldata) external view override {
        if (blockDelegation) revert BlockedByInnerDelegationPolicy();
    }
}

contract ReentrantPostTransitionHook is IAVAPostTransitionHook, RuleModuleIdentity {
    AVAKeeperGateway public immutable GATEWAY;
    uint256 public reenterTargetStateId;
    bytes32 public reenterCommitment;
    bool public armed;
    bool public reentryAttempted;
    bool public reentryBlocked;

    constructor(AVAKeeperGateway gateway_) {
        GATEWAY = gateway_;
    }

    function arm(uint256 targetStateId, bytes32 commitment) external {
        reenterTargetStateId = targetStateId;
        reenterCommitment = commitment;
        armed = true;
        reentryAttempted = false;
        reentryBlocked = false;
    }

    function onRecognisedStateTransition(TransitionContext calldata) external override {
        if (!armed) return;
        armed = false;
        reentryAttempted = true;
        try GATEWAY.triggerTimeoutTransition(
            reenterTargetStateId, reenterCommitment, keccak256("reentrant.timeout")
        ) {
            reentryBlocked = false;
        } catch {
            reentryBlocked = true;
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(address(GATEWAY)));
    }
}

contract LivenessExecutor {
    uint256 public executions;

    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 response, bytes32 params) external {
        allocation.consume(requestId, response, params, msg.sender);
        ++executions;
        allocation.complete(requestId, keccak256(abi.encode("liveness.effect", requestId, executions)));
    }
}

/// @notice Exercises the transition rule with a gateway that can request out-of-scope transitions.
contract RogueGatewayAttempt {
    function attemptVest(
        AVAGovernanceKernel kernel_,
        uint256 stateId,
        bytes32 roleKey,
        bytes32 subjectId
    ) external {
        kernel_.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: roleKey,
                authorityId: subjectId,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("rogue.vest"),
                reasonURI: "liveness:rogue-vest"
            })
        );
    }

    function attemptUnfreeze(
        AVAGovernanceKernel kernel_,
        uint256 stateId,
        bytes32 roleKey,
        bytes32 subjectId
    ) external {
        kernel_.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: roleKey,
                authorityId: subjectId,
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("rogue.unfreeze"),
                reasonURI: "liveness:rogue-unfreeze"
            })
        );
    }
}

interface LivenessVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes calldata revertData) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
}

contract LivenessAndLeaseExtensionTest is RequestAllocationFixture {
    LivenessVm private constant lvm = LivenessVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.test.liveness-extension.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.test.liveness.object.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.test.liveness.response.v1");
    bytes32 private constant PARAMETERS = keccak256("ava.test.liveness.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.test.liveness.burden.v1");

    bytes32 private constant ROLE_TIMEOUT_GATEWAY = keccak256("ava.test.liveness.role.timeout-gateway.v1");
    bytes32 private constant SUBJECT_TIMEOUT_GATEWAY = keccak256("ava.test.liveness.subject.timeout-gateway.v1");
    bytes32 private constant ROLE_REVIEWER = keccak256("ava.test.liveness.role.reviewer.v1");
    bytes32 private constant SUBJECT_REVIEWER = keccak256("ava.test.liveness.subject.reviewer.v1");
    bytes32 private constant SUBJECT_CHALLENGER = keccak256("ava.test.liveness.subject.challenger.v1");

    bytes32 private constant ESCALATION_WORKFLOW = keccak256("ava.test.liveness.workflow.escalation.v1");
    bytes32 private constant ESCALATION_POLICY = keccak256("ava.test.liveness.policy.escalation.v1");
    bytes32 private constant VERIFIED_TIMELINE = keccak256("ava.test.liveness.timeline.verified.v1");
    bytes32 private constant OTHER_TIMELINE = keccak256("ava.test.liveness.timeline.other.v1");
    bytes32 private constant EVIDENCE_TYPE_DELEGATED = keccak256("ava.test.liveness.evidence.delegated.v1");

    address private constant EXTERNAL_KEEPER = address(0xBEEF01);
    address private constant SECOND_KEEPER = address(0xBEEF02);
    address private constant WORKFLOW_CONFIGURATOR = address(0xC0CF01);
    address private constant UNAUTHORIZED_CALLER = address(0xBAD001);
    address private constant CHALLENGER_ACTOR = address(0xA301);
    address private constant REVIEWER_ACTOR = address(0xA302);
    address private constant RELAYER = address(0x4402);

    uint256 private constant PRINCIPAL_OWNER_PK = 0x7101;
    uint256 private constant DELEGATE_PK = 0x7202;

    PermissiveApplicationModule private appMod;
    AVAChallengeExtension private challenges;
    IAVACorrectionReview private corrections;
    HoldInnerTransitionGuard private innerGuard;
    MockTimelinePointFeed private pointFeed;
    AVALivenessGuard private livenessGuard;
    AVALeasePolicy private leasePolicy;
    AVAKeeperGateway private keeperGateway;
    LivenessExecutor private executor;
    uint256 private salt;

    function setUp() public {
        requestVm.warp(1_700_000_000);
        appMod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appMod, OBJECT_TYPE);

        challenges =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        corrections = IAVACorrectionReview(address(kernel.CORRECTIONS()));
        innerGuard = new HoldInnerTransitionGuard();
        pointFeed = new MockTimelinePointFeed();
        livenessGuard = new AVALivenessGuard(kernel, address(innerGuard), address(0), address(pointFeed), address(0));
        leasePolicy = new AVALeasePolicy(authorityMatrix, address(0), address(0));
        keeperGateway = new AVAKeeperGateway(kernel, livenessGuard);
        executor = new LivenessExecutor();

        // Bind both liveness interfaces so this package exercises the guard and the actor-specific rule.
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(livenessGuard));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "liveness:v2"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(challenges));
        kernel.bindTransitionGuard(requestPackageId, address(livenessGuard));

        // Grant the gateway only the transition permission.
        identityRegistry.assignSubject(
            address(keeperGateway), APP, ROLE_TIMEOUT_GATEWAY, SUBJECT_TIMEOUT_GATEWAY, "liveness:keeper-gateway"
        );
        authorityMatrix.setPermission(APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        keeperGateway.configureAppGateway(APP, ROLE_TIMEOUT_GATEWAY, SUBJECT_TIMEOUT_GATEWAY, false);
        livenessGuard.setKeeperGateway(APP, address(keeperGateway), true);
        livenessGuard.setWorkflowConfigurator(APP, WORKFLOW_CONFIGURATOR, true);

        identityRegistry.assignSubject(CHALLENGER_ACTOR, APP, ROLE_SOURCE, SUBJECT_CHALLENGER, "liveness:challenger");
        identityRegistry.assignSubject(REVIEWER_ACTOR, APP, ROLE_REVIEWER, SUBJECT_REVIEWER, "liveness:reviewer");
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);
        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
    }

    function _createChallengeableState(uint256 packageId, bytes32 commitment)
        private
        returns (uint256 objectId, uint256 stateId)
    {
        uint256 s = ++salt;
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: packageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(commitment, s, "ev")),
                evidenceTypeHash: keccak256("liveness.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:ev"
            })
        );
        objectId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:obj"
            })
        );
        requestVm.stopPrank();

        requestVm.prank(VERIFIER_ACTOR);
        stateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode("liveness.form", s)),
                reasonURI: "liveness:form"
            }),
            keccak256(abi.encode("liveness.chal", s)),
            "liveness:chal"
        );
    }


    function testBeforeDeadlineNormalPathSucceedsAndKeeperBlocked() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        uint64 reqExpiry = uint64(block.timestamp + 2 hours);
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry
        );
        (, uint256 stateId) = _createChallengeableState(requestPackageId, commitment);

        bytes32 guardIdBefore = livenessGuard.moduleIdentityHash();
        requestVm.prank(WORKFLOW_CONFIGURATOR);
        livenessGuard.setDeadline(stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0));
        require(livenessGuard.moduleIdentityHash() == guardIdBefore, "moduleIdentityHash must stay constant");

        (AVAEventTime.Relation rel, bool canProgress, bool canTriggerTimeout, AVALivenessGuard.TimeoutOutcome outcome) =
            livenessGuard.evaluateDeadline(stateId);
        require(rel == AVAEventTime.Relation.Before, "must be Before");
        require(canProgress, "canProgress must be true");
        require(!canTriggerTimeout, "canTriggerTimeout must be false");
        require(outcome == AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, "outcome mismatch");

        // Exercise the gateway's early timeout check separately from a direct transition.
        bytes32 txCommit = keeperGateway.computeTransitionCommitment(stateId);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                stateId,
                AVAEventTime.Relation.Before,
                AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
            )
        );
        keeperGateway.triggerTimeoutTransition(stateId, txCommit, keccak256("premature.timeout"));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.TimeoutNotAfterDeadline.selector, stateId, AVAEventTime.Relation.Before
            )
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry)
        );
        _approveRequest(requestId);
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
        require(requestAllocation.getRequest(requestId).completed, "pre-deadline allocation must complete");
    }

    function testExactCutoffUnknownFailsClosedForBothPaths() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableState(requestPackageId, keccak256("liveness.exact-cutoff"));
        livenessGuard.setDeadline(stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0));

        requestVm.warp(deadline);
        (AVAEventTime.Relation rel, bool canProgress, bool canTriggerTimeout,) = livenessGuard.evaluateDeadline(stateId);
        require(rel == AVAEventTime.Relation.Unknown, "exact cutoff second must be Unknown");
        require(!canProgress, "canProgress must be false on Unknown");
        require(!canTriggerTimeout, "canTriggerTimeout must be false on Unknown");

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, stateId, AVAEventTime.Relation.Unknown
            )
        );
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        bytes32 txCommit = keeperGateway.computeTransitionCommitment(stateId);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                stateId,
                AVAEventTime.Relation.Unknown,
                AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
            )
        );
        keeperGateway.triggerTimeoutTransition(stateId, txCommit, keccak256("ambiguous.timeout"));
    }

    function testVerifiedSharedTimelineResolvesSameSecondTieAndMismatchedTimelineFailsClosed() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateBefore) = _createChallengeableState(requestPackageId, keccak256("liveness.pt.before"));
        (, uint256 stateAfter) = _createChallengeableState(requestPackageId, keccak256("liveness.pt.after"));
        (, uint256 stateMismatch) = _createChallengeableState(requestPackageId, keccak256("liveness.pt.mismatch"));

        AVAEventTime.Point memory cutoffPt = AVAEventTime.Point(deadline, 10, VERIFIED_TIMELINE);
        livenessGuard.setPointDeadline(
            stateBefore, cutoffPt, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        livenessGuard.setPointDeadline(
            stateAfter, cutoffPt, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        livenessGuard.setPointDeadline(
            stateMismatch, cutoffPt, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        // Keep the same block second for each feed comparison.
        requestVm.warp(deadline);

        // An earlier point on the same timeline permits vesting and blocks timeout.
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline, 5, VERIFIED_TIMELINE);
        (AVAEventTime.Relation relBefore, bool canProgBefore, bool canTrigBefore,) =
            livenessGuard.evaluateDeadline(stateBefore);
        require(relBefore == AVAEventTime.Relation.Before && canProgBefore && !canTrigBefore, "same-sec Before");

        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(stateBefore, AVACoreTypes.RecognisedStateStatus.Vested));
        require(
            kernel.getRecognisedStateReference(stateBefore).status == AVACoreTypes.RecognisedStateStatus.Vested,
            "same-second verified Before must vest"
        );

        // An equal point blocks both paths.
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline, 10, VERIFIED_TIMELINE);
        (AVAEventTime.Relation relSame, bool canProgSame, bool canTrigSame,) =
            livenessGuard.evaluateDeadline(stateAfter);
        require(relSame == AVAEventTime.Relation.SamePoint && !canProgSame && !canTrigSame, "SamePoint fail-closed");

        // A later point on the same timeline permits timeout and blocks vesting.
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline, 15, VERIFIED_TIMELINE);
        (AVAEventTime.Relation relAfter, bool canProgAfter, bool canTrigAfter,) =
            livenessGuard.evaluateDeadline(stateAfter);
        require(relAfter == AVAEventTime.Relation.After && !canProgAfter && canTrigAfter, "same-sec After");

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, stateAfter, AVAEventTime.Relation.After
            )
        );
        kernel.vestRecognisedState(_transitionInput(stateAfter, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(EXTERNAL_KEEPER);
        uint256 timeoutTxId = keeperGateway.triggerTimeoutTransition(
            stateAfter, keeperGateway.computeTransitionCommitment(stateAfter), keccak256("same-sec.after")
        );
        require(timeoutTxId != 0, "same-second verified After timeout must succeed");
        require(
            kernel.getRecognisedStateReference(stateAfter).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "stateAfter must be Frozen"
        );

        // The same second on a different timeline leaves the order unknown.
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline, 5, OTHER_TIMELINE);
        (AVAEventTime.Relation relMismatch, bool canProgMis, bool canTrigMis,) =
            livenessGuard.evaluateDeadline(stateMismatch);
        require(relMismatch == AVAEventTime.Relation.Unknown && !canProgMis && !canTrigMis, "mismatched timeline Unknown");

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, stateMismatch, AVAEventTime.Relation.Unknown
            )
        );
        kernel.vestRecognisedState(_transitionInput(stateMismatch, AVACoreTypes.RecognisedStateStatus.Vested));

        bytes32 mismatchCommit = keeperGateway.computeTransitionCommitment(stateMismatch);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                stateMismatch,
                AVAEventTime.Relation.Unknown,
                AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
            )
        );
        keeperGateway.triggerTimeoutTransition(stateMismatch, mismatchCommit, keccak256("mismatch.timeout"));

        // The explicit point evaluator must also treat a different timeline as unknown.
        (AVAEventTime.Relation explicitRel,,,) = livenessGuard.evaluateDeadlineWithPoint(
            stateMismatch, AVAEventTime.Point(deadline, 1, OTHER_TIMELINE)
        );
        require(explicitRel == AVAEventTime.Relation.Unknown, "explicit mismatched timeline must be Unknown");

        // The feed must agree with the current block second.
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline - 1, 1, VERIFIED_TIMELINE);
        (AVAEventTime.Relation relStale, bool canProgStale, bool canTrigStale,) =
            livenessGuard.evaluateDeadline(stateMismatch);
        require(relStale == AVAEventTime.Relation.Unknown && !canProgStale && !canTrigStale, "stale feed must be Unknown");

        // A reverting feed leaves the order unknown.
        pointFeed.setShouldRevert(true);
        (AVAEventTime.Relation relRev, bool canProgRev, bool canTrigRev,) = livenessGuard.evaluateDeadline(stateMismatch);
        require(relRev == AVAEventTime.Relation.Unknown && !canProgRev && !canTrigRev, "reverting feed must be Unknown");

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, stateMismatch, AVAEventTime.Relation.Unknown
            )
        );
        kernel.vestRecognisedState(_transitionInput(stateMismatch, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                stateMismatch,
                AVAEventTime.Relation.Unknown,
                AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
            )
        );
        keeperGateway.triggerTimeoutTransition(stateMismatch, mismatchCommit, keccak256("reverting.feed.timeout"));
        pointFeed.setShouldRevert(false);
    }

    function testAllThreeTimeoutOutcomesAndBatchSweepAfterDeadline() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 rejectStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.reject"));
        (, uint256 freezeStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.freeze"));
        (, uint256 escalateStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.escalate"));

        livenessGuard.setDeadline(
            rejectStateId, deadline, AVALivenessGuard.TimeoutOutcome.RejectOnExpiry, bytes32(0), bytes32(0)
        );
        livenessGuard.setDeadline(
            freezeStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        livenessGuard.setDeadline(
            escalateStateId,
            deadline,
            AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry,
            ESCALATION_WORKFLOW,
            ESCALATION_POLICY
        );

        // Check that the caller lacks the four roles used by this fixture.
        require(!identityRegistry.hasRole(EXTERNAL_KEEPER, APP, ROLE_VERIFIER), "keeper has no verifier role");
        require(!identityRegistry.hasRole(EXTERNAL_KEEPER, APP, ROLE_SOURCE), "keeper has no source role");
        require(!identityRegistry.hasRole(EXTERNAL_KEEPER, APP, ROLE_ALLOCATOR), "keeper has no allocator role");
        require(!identityRegistry.hasRole(EXTERNAL_KEEPER, APP, ROLE_TIMEOUT_GATEWAY), "keeper has no gateway role");

        requestVm.warp(deadline + 1);

        (, bool canProgRej, bool canTrigRej, AVALivenessGuard.TimeoutOutcome rejOut) =
            livenessGuard.evaluateDeadline(rejectStateId);
        require(!canProgRej && !canTrigRej && rejOut == AVALivenessGuard.TimeoutOutcome.RejectOnExpiry, "reject eval");

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, rejectStateId, AVAEventTime.Relation.After
            )
        );
        kernel.vestRecognisedState(_transitionInput(rejectStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                rejectStateId,
                AVAEventTime.Relation.After,
                AVALivenessGuard.TimeoutOutcome.RejectOnExpiry
            )
        );
        keeperGateway.triggerTimeoutTransition(
            rejectStateId, keccak256("reject.commit"), keccak256("reject.timeout")
        );

        // The same permissionless keeper freezes one state with each enabled timeout outcome.
        uint256[] memory ids = new uint256[](2);
        ids[0] = freezeStateId;
        ids[1] = escalateStateId;
        bytes32[] memory commits = new bytes32[](2);
        commits[0] = keeperGateway.computeTransitionCommitment(freezeStateId);
        commits[1] = keeperGateway.computeTransitionCommitment(escalateStateId);

        requestVm.prank(EXTERNAL_KEEPER);
        uint256[] memory txIds = keeperGateway.triggerTimeoutTransitionsBatch(ids, commits, keccak256("sla.batch.sweep"));
        require(txIds.length == 2 && txIds[0] != 0 && txIds[1] != 0, "batch transitions must record");

        require(
            kernel.getRecognisedStateReference(freezeStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "freezeState must be Frozen"
        );
        require(
            kernel.getRecognisedStateReference(escalateStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "escalateState must be Frozen"
        );

        AVAKeeperGateway.TimeoutExecutionRecord memory escRec = keeperGateway.getTimeoutExecution(escalateStateId);
        require(escRec.keeper == EXTERNAL_KEEPER, "keeper provenance");
        require(escRec.outcome == AVALivenessGuard.TimeoutOutcome.EscalateOnExpiry, "escalation outcome");
        require(escRec.escalationWorkflowKey == ESCALATION_WORKFLOW, "escalation workflow metadata");
        require(escRec.escalationPolicyHash == ESCALATION_POLICY, "escalation policy metadata");
        require(escRec.transitionCommitment == commits[1], "commitment recorded");

        // An expired deadline also blocks unfreezing back to Challengeable.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, freezeStateId, AVAEventTime.Relation.After
            )
        );
        kernel.transitionRecognisedState(_transitionInput(freezeStateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
    }


    function testAdversarialKeeperSecurityBoundaries() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (uint256 objectId, uint256 configuredStateId) =
            _createChallengeableState(requestPackageId, keccak256("liveness.adversarial.configured"));
        (, uint256 unconfiguredStateId) =
            _createChallengeableState(requestPackageId, keccak256("liveness.adversarial.unconfigured"));

        livenessGuard.setDeadline(
            configuredStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.prank(UNAUTHORIZED_CALLER);
        lvm.expectRevert(
            abi.encodeWithSelector(AVALivenessGuard.NotDeadlineConfigurator.selector, APP, UNAUTHORIZED_CALLER)
        );
        livenessGuard.setDeadline(
            unconfiguredStateId, deadline, AVALivenessGuard.TimeoutOutcome.RejectOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.warp(deadline + 1);

        requestVm.prank(EXTERNAL_KEEPER);
        requestVm.expectRevert();
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("forged"),
                reasonURI: "liveness:forged"
            })
        );

        // A state without a deadline cannot be frozen through the gateway.
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                unconfiguredStateId,
                AVAEventTime.Relation.Unknown,
                AVALivenessGuard.TimeoutOutcome.None
            )
        );
        keeperGateway.triggerTimeoutTransition(
            unconfiguredStateId, keccak256("unconf.commit"), keccak256("unconf.reason")
        );

        keeperGateway.configureAppGateway(APP, ROLE_TIMEOUT_GATEWAY, SUBJECT_TIMEOUT_GATEWAY, true);
        bytes32 confCommit = keeperGateway.computeTransitionCommitment(configuredStateId);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(abi.encodeWithSelector(AVAKeeperGateway.KeeperNotAllowed.selector, APP, EXTERNAL_KEEPER));
        keeperGateway.triggerTimeoutTransition(configuredStateId, confCommit, keccak256("blocked.keeper"));

        keeperGateway.setKeeperAllowed(APP, SECOND_KEEPER, true);

        // Recheck permissions at execution after an extra grant is added.
        authorityMatrix.setPermission(APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, true);
        requestVm.prank(SECOND_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.GatewayRoleOverPrivileged.selector,
                APP,
                ROLE_TIMEOUT_GATEWAY,
                AVACoreTypes.ACTION_VEST_RECOGNISED_STATE
            )
        );
        keeperGateway.triggerTimeoutTransition(configuredStateId, confCommit, keccak256("overpriv"));
        authorityMatrix.setPermission(APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, false);

        // Register a gateway that holds vesting authority and invoke the workflow rule directly.
        // The workflow rule must still limit it to timeout freezes.
        RogueGatewayAttempt rogue = new RogueGatewayAttempt();
        bytes32 rogueRole = keccak256("ava.test.liveness.role.rogue-gw.v1");
        bytes32 rogueSubject = keccak256("ava.test.liveness.subject.rogue-gw.v1");
        identityRegistry.assignSubject(address(rogue), APP, rogueRole, rogueSubject, "liveness:rogue");
        authorityMatrix.setPermission(APP, rogueRole, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, rogueRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        livenessGuard.setKeeperGateway(APP, address(rogue), true);

        // A pre-deadline state isolates the caller restriction from the deadline check.
        uint64 futureDeadline = deadline + 2 hours;
        (, uint256 freshStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.rogue.fresh"));
        livenessGuard.setDeadline(
            freshStateId, futureDeadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.KeeperTransitionForbidden.selector,
                freshStateId,
                AVACoreTypes.RecognisedStateStatus.Challengeable,
                AVACoreTypes.RecognisedStateStatus.Vested
            )
        );
        rogue.attemptVest(kernel, freshStateId, rogueRole, rogueSubject);

        // Check both an arbitrary commitment and one made stale by an intervening transition.
        bytes32 wrongCommit = keccak256("arbitrary.wrong.commitment");
        requestVm.prank(SECOND_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.InvalidTransitionCommitment.selector, configuredStateId, confCommit, wrongCommit
            )
        );
        keeperGateway.triggerTimeoutTransition(configuredStateId, wrongCommit, keccak256("bad.commit"));

        // Compute the commitment in Provisional, before the state advances to Challengeable.
        uint256 staleObj = _registerObjectOnly(requestPackageId, keccak256("liveness.stale.commit"));
        requestVm.prank(VERIFIER_ACTOR);
        uint256 staleStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: staleObj,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("stale.form"),
                reasonURI: "liveness:stale-form"
            })
        );
        uint64 staleDeadline = deadline + 30 minutes;
        livenessGuard.setDeadline(
            staleStateId, staleDeadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        bytes32 staleCommit = keeperGateway.computeTransitionCommitment(staleStateId);
        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(staleStateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        bytes32 freshCommit = keeperGateway.computeTransitionCommitment(staleStateId);
        require(freshCommit != staleCommit, "commitment must change after intervening transition");

        requestVm.warp(staleDeadline + 1);
        requestVm.prank(SECOND_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.InvalidTransitionCommitment.selector, staleStateId, freshCommit, staleCommit
            )
        );
        keeperGateway.triggerTimeoutTransition(staleStateId, staleCommit, keccak256("stale.commit"));

        requestVm.prank(SECOND_KEEPER);
        uint256 tid = keeperGateway.triggerTimeoutTransition(configuredStateId, confCommit, keccak256("ok.keeper"));
        require(tid != 0, "allowlisted keeper succeeds");
    }


    function testIndependentCorrectionSucceedsRegardlessOfDeadlineAndInnerGuardComposition() public {
        // Use the package where the liveness guard wraps a separate transition guard.
        uint64 holdDeadline = uint64(block.timestamp + 1 hours);
        (, uint256 heldStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.inner.held"));
        livenessGuard.setDeadline(
            heldStateId, holdDeadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        innerGuard.setHeld(heldStateId, true);
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(HoldInnerTransitionGuard.HeldByInnerGuard.selector, heldStateId));
        kernel.vestRecognisedState(_transitionInput(heldStateId, AVACoreTypes.RecognisedStateStatus.Vested));
        innerGuard.setHeld(heldStateId, false);
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(heldStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        // Bind the challenge extension as guard and source-bound requester, with liveness as the transition rule.
        // This leaves independent review available after the liveness deadline.
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(livenessGuard));
        uint256 corrPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:challenge-v3"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(corrPkgId, address(challenges));
        kernel.bindTransitionGuard(corrPkgId, address(challenges));

        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableState(corrPkgId, keccak256("liveness.correction.target"));
        livenessGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.startPrank(CHALLENGER_ACTOR);
        uint256 filingEvId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: corrPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: SUBJECT_CHALLENGER,
                commitment: keccak256("liveness.corr.filing-ev"),
                evidenceTypeHash: keccak256("liveness.corr.ev-type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: SUBJECT_CHALLENGER,
                uri: "liveness:corr-ev"
            })
        );
        uint256 chalObjId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: corrPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: keccak256("liveness.corr.chal-obj-type"),
                objectCommitment: keccak256("liveness.corr.chal-obj"),
                parentObjectId: kernel.getRecognisedStateReference(stateId).governedObjectId,
                subjectId: SUBJECT_CHALLENGER,
                evidenceReceiptId: filingEvId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256("liveness.corr.chal-meta"),
                authorityId: SUBJECT_CHALLENGER,
                uri: "liveness:chal-obj"
            })
        );
        uint256 chalStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chalObjId,
                roleKey: ROLE_SOURCE,
                authorityId: SUBJECT_CHALLENGER,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256("liveness.corr.chal-form"),
                reasonURI: "liveness:chal-form"
            })
        );
        uint256 challengeId = challenges.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: corrPkgId,
                challengeRecognisedStateId: chalStateId,
                challengedRecognisedStateId: stateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256("liveness.corr.reason"),
                reasonURI: "liveness:corr-reason"
            })
        );
        requestVm.stopPrank();

        // Before the deadline, an open challenge is sufficient to block vesting.
        requestVm.prank(VERIFIER_ACTOR);
        requestVm.expectRevert();
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(VERIFIER_ACTOR);
        challenges.screenChallenge(challengeId, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        uint256 caseId = challenges.correctionReviewCaseIdByChallenge(challengeId);
        require(caseId != 0, "correction review case must be registered");

        requestVm.warp(deadline + 10);
        requestVm.prank(VERIFIER_ACTOR);
        requestVm.expectRevert();
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        // The open challenge must also block a permissionless freeze that would otherwise be eligible.
        require(livenessGuard.hasOpenChallenge(stateId), "open challenge must be detected");
        (AVAEventTime.Relation chalRel, bool canProgChal, bool canTrigChal,) = livenessGuard.evaluateDeadline(stateId);
        require(
            chalRel == AVAEventTime.Relation.After && !canProgChal && !canTrigChal,
            "open challenge must disable canTriggerTimeout"
        );
        bytes32 chalCommit = keeperGateway.computeTransitionCommitment(stateId);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                stateId,
                AVAEventTime.Relation.After,
                AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
            )
        );
        keeperGateway.triggerTimeoutTransition(stateId, chalCommit, keccak256("frontrun.sabotage"));

        // Check the same protection through a direct verifier transition.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVALivenessGuard.TimeoutBlockedByOpenChallenge.selector, stateId));
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        // Independent review can still withdraw the state.
        requestVm.startPrank(REVIEWER_ACTOR);
        uint256 reviewEvId = evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: corrPkgId,
                roleKey: ROLE_REVIEWER,
                subjectId: SUBJECT_REVIEWER,
                commitment: keccak256("liveness.corr.review-ev"),
                evidenceTypeHash: keccak256("liveness.corr.review-type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: SUBJECT_REVIEWER,
                uri: "liveness:review-ev"
            }),
            corrections,
            caseId
        );
        uint256 expectedVersion = kernel.getRecognisedStateReference(stateId).lastTransitionId;
        uint256 reviewId = corrections.review(
            IAVACorrectionReview.ReviewInput({
                caseId: caseId,
                expectedTargetVersion: expectedVersion,
                evidenceId: reviewEvId,
                roleKey: ROLE_REVIEWER,
                authorityId: SUBJECT_REVIEWER,
                outcome: IAVACorrectionReview.Outcome.Withdrawn,
                reasonHash: keccak256("liveness.corr.withdrawn"),
                asset: address(0),
                recipient: address(0),
                amount: 0,
                finding: IAVACorrectionReview.FindingInput({
                    existingFindingId: 0,
                    supersedesFindingId: 0,
                    claimHash: keccak256("liveness.corr.claim"),
                    useScopeHash: keccak256("liveness.corr.scope"),
                    burdenHash: keccak256("liveness.corr.burden")
                })
            })
        );
        requestVm.stopPrank();

        require(reviewId != 0, "independent review must succeed");
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Voided,
            "independent correction must void expired state"
        );
    }


    function testLeasePolicyCoreAuthorityIntegrationBoundariesRenewalsAndRevocations() public {
        // Install a new package with a lease requirement for authority checks.
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[7] = _coreBinding(AVACapabilityKeys.AUTHORITY_POLICY, address(leasePolicy));
        uint256 leasedPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:leased-v3"
            ),
            requestPackageId,
            bindings
        );

        bytes32 verifierSubject = _authority(ROLE_VERIFIER);

        requestVm.prank(UNAUTHORIZED_CALLER);
        lvm.expectRevert(abi.encodeWithSelector(AVALeasePolicy.NotLeaseManager.selector, APP, UNAUTHORIZED_CALLER));
        leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: uint64(block.timestamp),
                leasedUntil: uint64(block.timestamp + 1 hours),
                maxRenewals: 2,
                maxRenewalExtension: 1 hours
            })
        );

        uint256 obj1 = _registerObjectOnly(leasedPkgId, keccak256("lease.obj.1"));
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.NoActiveLease.selector, APP, REQUEST_WORKFLOW, ROLE_VERIFIER, verifierSubject
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: obj1,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("lease.no-lease"),
                reasonURI: "lease:no-lease"
            })
        );

        // The exclusive endpoints leave a one-second lease with no usable integer second.
        uint64 doaStart = uint64(block.timestamp + 10);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.InvalidLeaseWindow.selector, doaStart, doaStart + 1, block.timestamp
            )
        );
        leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: doaStart,
                leasedUntil: doaStart + 1,
                maxRenewals: 1,
                maxRenewalExtension: 1 hours
            })
        );

        // Give the verifier a future start time and two renewals capped at one hour each.
        uint64 startTs = uint64(block.timestamp + 10);
        uint64 endTs = uint64(block.timestamp + 1 hours);
        bytes32 policyIdBefore = leasePolicy.moduleIdentityHash();
        uint256 leaseId = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: startTs,
                leasedUntil: endTs,
                maxRenewals: 2,
                maxRenewalExtension: 1 hours
            })
        );
        require(leasePolicy.moduleIdentityHash() == policyIdBefore, "lease policy identity must remain constant");

        requestVm.warp(startTs);
        require(!leasePolicy.isLeaseActive(leaseId), "exact leasedAfter boundary must fail closed");
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.LeaseTimeBoundaryBlocked.selector, leaseId, startTs, startTs, endTs
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: obj1,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("lease.exact-start"),
                reasonURI: "lease:exact-start"
            })
        );

        // Test the first usable second after the lease start.
        requestVm.warp(startTs + 1);
        require(leasePolicy.isLeaseActive(leaseId), "lease must be active inside window");
        require(
            leasePolicy.isAuthorisedWithLease(
                VERIFIER_ACTOR, APP, REQUEST_WORKFLOW, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, verifierSubject
            ),
            "isAuthorisedWithLease must be true"
        );
        requestVm.prank(VERIFIER_ACTOR);
        uint256 state1 = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: obj1,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("lease.active.form"),
                reasonURI: "lease:active"
            }),
            keccak256("lease.active.chal"),
            "lease:chal"
        );
        require(state1 != 0, "active lease + Core authority must succeed");

        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.LeaseRenewalExtensionTooLong.selector, leaseId, uint64(2 hours), uint64(1 hours)
            )
        );
        leasePolicy.renewLease(leaseId, endTs + 2 hours);

        uint64 extendedEnd1 = endTs + 1 hours;
        leasePolicy.renewLease(leaseId, extendedEnd1);
        require(leasePolicy.getLease(leaseId).renewalsUsed == 1, "renewalsUsed == 1");

        uint64 extendedEnd2 = endTs + 2 hours;
        leasePolicy.renewLease(leaseId, extendedEnd2);
        require(leasePolicy.getLease(leaseId).renewalsUsed == 2, "renewalsUsed == 2");
        lvm.expectRevert(
            abi.encodeWithSelector(AVALeasePolicy.LeaseRenewalLimitExceeded.selector, leaseId, uint32(2), uint32(2))
        );
        leasePolicy.renewLease(leaseId, extendedEnd2 + 1 hours);

        // Test vesting after the original expiry but within the renewed window.
        requestVm.warp(endTs + 10);
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(state1, AVACoreTypes.RecognisedStateStatus.Vested));

        // With time still available, removing the Core permission is enough to block vesting.
        uint256 obj2 = _registerObjectOnly(leasedPkgId, keccak256("lease.obj.2"));
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, false);
        require(leasePolicy.isLeaseActive(leaseId), "lease itself is still active");
        require(
            !leasePolicy.isAuthorisedWithLease(
                VERIFIER_ACTOR, APP, REQUEST_WORKFLOW, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, verifierSubject
            ),
            "revoked Core authority must immediately block"
        );
        requestVm.prank(VERIFIER_ACTOR);
        requestVm.expectRevert();
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: obj2,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("lease.core-revoked"),
                reasonURI: "lease:core-revoked"
            })
        );
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);

        requestVm.warp(extendedEnd2);
        require(!leasePolicy.isLeaseActive(leaseId), "exact leasedUntil boundary must fail closed");
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.LeaseTimeBoundaryBlocked.selector, leaseId, extendedEnd2, startTs, extendedEnd2
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: obj2,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("lease.exact-end"),
                reasonURI: "lease:exact-end"
            })
        );

        // Use a fresh lease to test renewal at expiry and after replacement.
        requestVm.warp(extendedEnd2 + 5);
        uint64 expLeaseEnd = extendedEnd2 + 1 hours;
        uint256 expLeaseId = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: expLeaseEnd,
                maxRenewals: 2,
                maxRenewalExtension: 1 hours
            })
        );

        requestVm.warp(expLeaseEnd);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.LeaseTimeBoundaryBlocked.selector, expLeaseId, expLeaseEnd, uint64(0), expLeaseEnd
            )
        );
        leasePolicy.renewLease(expLeaseId, expLeaseEnd + 30 minutes);

        requestVm.warp(expLeaseEnd + 5);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.LeaseTimeBoundaryBlocked.selector, expLeaseId, expLeaseEnd + 5, uint64(0), expLeaseEnd
            )
        );
        leasePolicy.renewLease(expLeaseId, expLeaseEnd + 30 minutes);

        // A replacement changes the current lease ID. The old lease remains ineligible for renewal.
        uint64 lease2End = expLeaseEnd + 2 hours;
        uint256 leaseId2 = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: lease2End,
                maxRenewals: 1,
                maxRenewalExtension: 1 hours
            })
        );
        lvm.expectRevert(abi.encodeWithSelector(AVALeasePolicy.LeaseInactive.selector, expLeaseId));
        leasePolicy.renewLease(expLeaseId, lease2End + 30 minutes);

        leasePolicy.revokeLease(leaseId2, keccak256("lease.revoked.incident"));
        require(!leasePolicy.isLeaseActive(leaseId2), "revoked lease must be inactive");
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.NoActiveLease.selector, APP, REQUEST_WORKFLOW, ROLE_VERIFIER, verifierSubject
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: obj2,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("lease.revoked"),
                reasonURI: "lease:revoked"
            })
        );

        // Test subject-wide revocation separately from revoking a single lease.
        uint256 leaseId3 = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: lease2End + 1 hours,
                maxRenewals: 1,
                maxRenewalExtension: 1 hours
            })
        );
        require(leasePolicy.isLeaseActive(leaseId3), "fresh lease active");
        uint64 newEpoch = leasePolicy.revokeSubjectLeases(APP, verifierSubject, keccak256("subject.emergency-revoke"));
        require(newEpoch == 1, "subject epoch incremented");
        require(!leasePolicy.isLeaseActive(leaseId3), "subject-wide revocation invalidates lease");

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVALeasePolicy.LeaseInactive.selector, leaseId3));
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: obj2,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("lease.subject-revoked"),
                reasonURI: "lease:subject-revoked"
            })
        );
    }


    function testLeasePolicyAsDelegationPolicyOverlay() public {
        AVADelegationRegistry delegation = new AVADelegationRegistry(kernel);
        address principalOwner = lvm.addr(PRINCIPAL_OWNER_PK);
        address delegate = lvm.addr(DELEGATE_PK);
        AVADelegatedAccount principalAccount = new AVADelegatedAccount(principalOwner, delegation);
        bytes32 principalSubject = keccak256("liveness.delegation.principal.subject");

        identityRegistry.assignSubject(
            address(principalAccount), APP, ROLE_SOURCE, principalSubject, "liveness:principal-account"
        );
        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: delegation.SELECTOR_REGISTER_EVIDENCE(),
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                enabled: true
            })
        );

        uint64 nowTs = uint64(block.timestamp);
        bytes4 registerEvidenceSelector = delegation.SELECTOR_REGISTER_EVIDENCE();
        requestVm.prank(principalOwner);
        uint256 mandateId = principalAccount.grantMandate(
            AVADelegationRegistry.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: principalSubject,
                delegate: delegate,
                target: address(evidenceRegistry),
                selector: registerEvidenceSelector,
                scopeHash: EVIDENCE_TYPE_DELEGATED,
                exactCallHash: bytes32(0),
                policyModule: address(leasePolicy),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 5,
                allowOffchainReceipts: false
            })
        );

        // The principal's lease expires before the delegation mandate.
        uint64 leaseEnd = nowTs + 30 minutes;
        uint256 leaseId = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                subjectId: principalSubject,
                leasedAfter: 0,
                leasedUntil: leaseEnd,
                maxRenewals: 1,
                maxRenewalExtension: 30 minutes
            })
        );

        bytes memory call1 = _encodeEvidenceCall(principalSubject, keccak256("delegated.ev.1"));
        _execDelegated(delegation, principalAccount, mandateId, call1, nowTs + 10 minutes, keccak256("nonce.1"));

        // At the lease cutoff, the mandate is still open.
        requestVm.warp(leaseEnd);
        bytes memory call2 = _encodeEvidenceCall(principalSubject, keccak256("delegated.ev.2"));
        bytes32 call2Hash = keccak256(call2);
        bytes32 digest2 = delegation.delegatedExecutionDigest(
            address(principalAccount), mandateId, address(evidenceRegistry), call2Hash, leaseEnd + 10 minutes, keccak256("nonce.2")
        );
        (uint8 v2, bytes32 r2, bytes32 s2) = lvm.sign(DELEGATE_PK, digest2);
        requestVm.prank(RELAYER);
        lvm.expectRevert(
            abi.encodeWithSelector(AVALeasePolicy.LeaseTimeBoundaryBlocked.selector, leaseId, leaseEnd, uint64(0), leaseEnd)
        );
        principalAccount.executeDelegatedWithSignature(
            mandateId,
            address(evidenceRegistry),
            call2,
            leaseEnd + 10 minutes,
            keccak256("nonce.2"),
            abi.encodePacked(r2, s2, v2)
        );
    }

    function testBatchBoundsAndRoleExemptionWithLeaseManager() public {
        uint256[] memory emptyIds = new uint256[](0);
        bytes32[] memory emptyCommits = new bytes32[](0);
        lvm.expectRevert(abi.encodeWithSelector(AVAKeeperGateway.InvalidBatchSize.selector, 0, 32));
        keeperGateway.triggerTimeoutTransitionsBatch(emptyIds, emptyCommits, keccak256("empty"));

        uint256[] memory overIds = new uint256[](33);
        bytes32[] memory overCommits = new bytes32[](33);
        lvm.expectRevert(abi.encodeWithSelector(AVAKeeperGateway.InvalidBatchSize.selector, 33, 32));
        keeperGateway.triggerTimeoutTransitionsBatch(overIds, overCommits, keccak256("over"));

        uint256[] memory oneId = new uint256[](1);
        lvm.expectRevert(abi.encodeWithSelector(AVAKeeperGateway.BatchLengthMismatch.selector, 1, 0));
        keeperGateway.triggerTimeoutTransitionsBatch(oneId, emptyCommits, keccak256("mismatch"));

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(livenessGuard));
        bindings[7] = _coreBinding(AVACapabilityKeys.AUTHORITY_POLICY, address(leasePolicy));
        uint256 combinedPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:combined-v3"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindTransitionGuard(combinedPkgId, address(livenessGuard));

        // The appointed manager can grant leases within the application.
        leasePolicy.setLeaseManager(APP, WORKFLOW_CONFIGURATOR, true);
        bytes32 verifierSubject = _authority(ROLE_VERIFIER);
        requestVm.prank(WORKFLOW_CONFIGURATOR);
        leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: uint64(block.timestamp + 2 hours),
                maxRenewals: 1,
                maxRenewalExtension: 1 hours
            })
        );

        leasePolicy.setRoleLeaseExempt(APP, REQUEST_WORKFLOW, ROLE_TIMEOUT_GATEWAY, true);

        uint64 deadline = uint64(block.timestamp + 30 minutes);
        (, uint256 stateId) = _createChallengeableState(combinedPkgId, keccak256("liveness.combined.exempt"));
        livenessGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.warp(deadline + 1);
        bytes32 commit = keeperGateway.computeTransitionCommitment(stateId);
        requestVm.prank(EXTERNAL_KEEPER);
        uint256 tid = keeperGateway.triggerTimeoutTransition(stateId, commit, keccak256("combined.timeout"));
        require(tid != 0, "exempt gateway must succeed alongside leased verifier package");
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "combined state must be Frozen"
        );
    }


    function testInnerPolicyAndRuleChainingAndIdentityTamperDetection() public {
        // Pin an inner guard and rule so each module identity check can be tested independently.
        HoldInnerTransitionGuard localInnerGuard = new HoldInnerTransitionGuard();
        TamperableInnerTransitionRule localInnerRule = new TamperableInnerTransitionRule();
        AVALivenessGuard chainedGuard =
            new AVALivenessGuard(kernel, address(localInnerGuard), address(localInnerRule), address(0), address(0));

        // Pin both inner lease policies to exercise authority and delegation.
        TamperableInnerPolicies innerPolicies = new TamperableInnerPolicies();
        AVALeasePolicy chainedLease =
            new AVALeasePolicy(authorityMatrix, address(innerPolicies), address(innerPolicies));

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(chainedGuard));
        bindings[7] = _coreBinding(AVACapabilityKeys.AUTHORITY_POLICY, address(chainedLease));
        uint256 pkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:chained-v3"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindTransitionGuard(pkgId, address(chainedGuard));

        bytes32 verifierSubject = _authority(ROLE_VERIFIER);
        chainedLease.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: uint64(block.timestamp + 2 hours),
                maxRenewals: 1,
                maxRenewalExtension: 1 hours
            })
        );

        uint256 objId = _registerObjectOnly(pkgId, keccak256("chained.obj.1"));
        innerPolicies.setBlockAuthority(true);
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(TamperableInnerPolicies.BlockedByInnerAuthorityPolicy.selector));
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("chained.form"),
                reasonURI: "liveness:chained"
            })
        );
        innerPolicies.setBlockAuthority(false);

        requestVm.prank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("chained.form.ok"),
                reasonURI: "liveness:chained-ok"
            }),
            keccak256("chained.chal"),
            "liveness:chained-chal"
        );

        localInnerRule.setBlockAll(true);
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(TamperableInnerTransitionRule.BlockedByInnerRule.selector, stateId));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        localInnerRule.setBlockAll(false);

        localInnerGuard.tamperConfigTag(keccak256("tampered.guard"));
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, pkgId));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        localInnerGuard.tamperConfigTag(bytes32(0));

        localInnerRule.tamperConfigTag(keccak256("tampered.rule"));
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, pkgId));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        localInnerRule.tamperConfigTag(bytes32(0));

        innerPolicies.tamperConfigTag(keccak256("tampered.auth"));
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, pkgId));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        innerPolicies.tamperConfigTag(bytes32(0));

        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        // Exercise the inner delegation policy through the delegation registry.
        AVADelegationRegistry delegation = new AVADelegationRegistry(kernel);
        address principalOwner = lvm.addr(PRINCIPAL_OWNER_PK);
        address delegate = lvm.addr(DELEGATE_PK);
        AVADelegatedAccount principalAccount = new AVADelegatedAccount(principalOwner, delegation);
        bytes32 principalSubject = keccak256("chained.delegation.subject");
        identityRegistry.assignSubject(
            address(principalAccount), APP, ROLE_SOURCE, principalSubject, "liveness:chained-principal"
        );
        bytes4 evSel = delegation.SELECTOR_REGISTER_EVIDENCE();
        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: evSel,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                enabled: true
            })
        );
        chainedLease.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                subjectId: principalSubject,
                leasedAfter: 0,
                leasedUntil: uint64(block.timestamp + 2 hours),
                maxRenewals: 1,
                maxRenewalExtension: 1 hours
            })
        );
        uint64 nowTs = uint64(block.timestamp);
        requestVm.prank(principalOwner);
        uint256 mandateId = principalAccount.grantMandate(
            AVADelegationRegistry.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: principalSubject,
                delegate: delegate,
                target: address(evidenceRegistry),
                selector: evSel,
                scopeHash: EVIDENCE_TYPE_DELEGATED,
                exactCallHash: bytes32(0),
                policyModule: address(chainedLease),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 5,
                allowOffchainReceipts: false
            })
        );

        bytes memory evCall = _encodeEvidenceCallForPackage(pkgId, principalSubject, keccak256("chained.del.ev.1"));
        innerPolicies.setBlockDelegation(true);
        requestVm.prank(delegate);
        lvm.expectRevert(abi.encodeWithSelector(TamperableInnerPolicies.BlockedByInnerDelegationPolicy.selector));
        principalAccount.executeDelegated(mandateId, address(evidenceRegistry), evCall);
        innerPolicies.setBlockDelegation(false);

        innerPolicies.tamperConfigTag(keccak256("tampered.del"));
        requestVm.prank(delegate);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mandateId));
        principalAccount.executeDelegated(mandateId, address(evidenceRegistry), evCall);
        innerPolicies.tamperConfigTag(bytes32(0));

        requestVm.prank(delegate);
        principalAccount.executeDelegated(mandateId, address(evidenceRegistry), evCall);
    }

    function testKeeperGatewayReentrancyLockViaMaliciousPostTransitionHook() public {
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(livenessGuard));
        uint256 hookPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:hook-v3"
            ),
            requestPackageId,
            bindings
        );
        ReentrantPostTransitionHook hook = new ReentrantPostTransitionHook(keeperGateway);
        kernel.bindTransitionGuard(hookPkgId, address(livenessGuard));
        kernel.bindPostTransitionHook(hookPkgId, address(hook));

        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateA) = _createChallengeableState(hookPkgId, keccak256("liveness.reenter.a"));
        (, uint256 stateB) = _createChallengeableState(hookPkgId, keccak256("liveness.reenter.b"));
        livenessGuard.setDeadline(
            stateA, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        livenessGuard.setDeadline(
            stateB, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.warp(deadline + 1);
        bytes32 commitA = keeperGateway.computeTransitionCommitment(stateA);
        bytes32 commitB = keeperGateway.computeTransitionCommitment(stateB);
        hook.arm(stateB, commitB);

        requestVm.prank(EXTERNAL_KEEPER);
        uint256 tidA = keeperGateway.triggerTimeoutTransition(stateA, commitA, keccak256("outer.timeout"));
        require(tidA != 0, "outer timeout succeeds");
        require(hook.reentryAttempted(), "hook must have attempted reentry");
        require(hook.reentryBlocked(), "AVAKeeperGateway EIP-1153 lock must block reentry");
        require(
            kernel.getRecognisedStateReference(stateB).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "stateB must remain untouched during blocked reentry"
        );
    }

    function testLeasePolicyOverHierarchicalDelegationComposition() public {
        AVAHierarchicalDelegation hDelegation = new AVAHierarchicalDelegation(kernel, address(0), address(0));
        address principalOwner = lvm.addr(PRINCIPAL_OWNER_PK);
        address delegate1 = lvm.addr(DELEGATE_PK);
        address delegate2 = address(0x7303);
        AVAHierarchicalDelegatedAccount rootAccount = new AVAHierarchicalDelegatedAccount(principalOwner, hDelegation);
        bytes32 principalSubject = keccak256("liveness.hierarchical.principal.subject");

        identityRegistry.assignSubject(
            address(rootAccount), APP, ROLE_SOURCE, principalSubject, "liveness:h-principal"
        );
        bytes4 evSel = hDelegation.SELECTOR_REGISTER_EVIDENCE();
        hDelegation.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: evSel,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                maxDepthCap: 2,
                enabled: true
            })
        );

        uint64 nowTs = uint64(block.timestamp);
        requestVm.prank(principalOwner);
        uint256 rootMandateId = rootAccount.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: principalSubject,
                delegate: delegate1,
                target: address(evidenceRegistry),
                selector: evSel,
                scopeHash: EVIDENCE_TYPE_DELEGATED,
                exactCallHash: bytes32(0),
                policyModule: address(leasePolicy),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 4,
                allowOffchainReceipts: false,
                allowSubDelegation: true,
                maxSubDelegationDepth: 2
            })
        );

        requestVm.prank(delegate1);
        uint256 childMandateId = hDelegation.grantSubMandate(
            rootMandateId,
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: principalSubject,
                delegate: delegate2,
                target: address(evidenceRegistry),
                selector: evSel,
                scopeHash: EVIDENCE_TYPE_DELEGATED,
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 2,
                allowOffchainReceipts: false,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );

        // The root principal's lease expires before the sub-delegation.
        uint64 leaseEnd = nowTs + 30 minutes;
        uint256 leaseId = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                subjectId: principalSubject,
                leasedAfter: 0,
                leasedUntil: leaseEnd,
                maxRenewals: 1,
                maxRenewalExtension: 30 minutes
            })
        );

        bytes memory call1 = _encodeEvidenceCall(principalSubject, keccak256("h.delegated.ev.1"));
        requestVm.prank(delegate2);
        rootAccount.executeDelegated(childMandateId, address(evidenceRegistry), call1);

        requestVm.warp(leaseEnd);
        bytes memory call2 = _encodeEvidenceCall(principalSubject, keccak256("h.delegated.ev.2"));
        requestVm.prank(delegate2);
        lvm.expectRevert(
            abi.encodeWithSelector(AVALeasePolicy.LeaseTimeBoundaryBlocked.selector, leaseId, leaseEnd, uint64(0), leaseEnd)
        );
        rootAccount.executeDelegated(childMandateId, address(evidenceRegistry), call2);
    }

    function testInvalidatingTransitionsAllowedAfterDeadlineWhileProgressionAndRejectOnExpiryRemainBlocked() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 rejectStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.s1.reject"));
        (, uint256 freezeStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.s1.freeze"));

        livenessGuard.setDeadline(
            rejectStateId, deadline, AVALivenessGuard.TimeoutOutcome.RejectOnExpiry, bytes32(0), bytes32(0)
        );
        livenessGuard.setDeadline(
            freezeStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.warp(deadline + 1);

        // Ordinary downgrade and void transitions can proceed after expiry.
        livenessGuard.validateTransition(
            requestPackageId,
            rejectStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.Generic
        );
        livenessGuard.validateTransition(
            requestPackageId,
            rejectStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.Generic
        );
        livenessGuard.validateTransition(
            requestPackageId,
            freezeStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.Generic
        );
        livenessGuard.validateTransition(
            requestPackageId,
            freezeStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.Generic
        );

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVALivenessGuard.TimeoutOutcomeDisabled.selector, rejectStateId));
        kernel.transitionRecognisedState(_transitionInput(rejectStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, rejectStateId, AVAEventTime.Relation.After
            )
        );
        kernel.vestRecognisedState(_transitionInput(rejectStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, freezeStateId, AVAEventTime.Relation.After
            )
        );
        kernel.vestRecognisedState(_transitionInput(freezeStateId, AVACoreTypes.RecognisedStateStatus.Vested));
    }

    function testFrozenClassificationCoreGraphAndTimeoutOutcome() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);

        // Attach the deadline in Provisional and test the freeze edge on both sides of the deadline.
        uint256 provObjId = _registerObjectOnly(requestPackageId, keccak256("liveness.frozen.provisional"));
        requestVm.prank(VERIFIER_ACTOR);
        uint256 provisionalStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: provObjId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("liveness.frozen.prov.form"),
                reasonURI: "liveness:frozen-prov"
            })
        );
        livenessGuard.setDeadline(
            provisionalStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        // Set the deadline before vesting so the Vested case still has a configured cutoff.
        (, uint256 vestedStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.frozen.vested"));
        livenessGuard.setDeadline(
            vestedStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(vestedStateId, AVACoreTypes.RecognisedStateStatus.Vested));
        require(
            kernel.getRecognisedStateReference(vestedStateId).status == AVACoreTypes.RecognisedStateStatus.Vested,
            "vestedStateId must be Vested"
        );

        // Use a Challengeable state for each timeout outcome under test.
        (, uint256 freezeStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.frozen.default"));
        (, uint256 rejectStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.frozen.reject"));
        livenessGuard.setDeadline(
            freezeStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        livenessGuard.setDeadline(
            rejectStateId, deadline, AVALivenessGuard.TimeoutOutcome.RejectOnExpiry, bytes32(0), bytes32(0)
        );

        // Core rejects the status pairs before the deadline policy runs.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, provisionalStateId));
        kernel.transitionRecognisedState(_transitionInput(provisionalStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, vestedStateId));
        kernel.transitionRecognisedState(_transitionInput(vestedStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        // Before expiry, the freeze outcome is too early and rejection mode stays disabled.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.TimeoutNotAfterDeadline.selector, freezeStateId, AVAEventTime.Relation.Before
            )
        );
        kernel.transitionRecognisedState(_transitionInput(freezeStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVALivenessGuard.TimeoutOutcomeDisabled.selector, rejectStateId));
        kernel.transitionRecognisedState(_transitionInput(rejectStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        requestVm.warp(deadline + 1);

        // After expiry, Core still rejects the same status pairs.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, provisionalStateId));
        kernel.transitionRecognisedState(_transitionInput(provisionalStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, vestedStateId));
        kernel.transitionRecognisedState(_transitionInput(vestedStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVALivenessGuard.TimeoutOutcomeDisabled.selector, rejectStateId));
        kernel.transitionRecognisedState(_transitionInput(rejectStateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        // Default freeze is available after expiry. The deadline still blocks unfreezing.
        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(freezeStateId, AVACoreTypes.RecognisedStateStatus.Frozen));
        require(
            kernel.getRecognisedStateReference(freezeStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "Challengeable -> Frozen must succeed after deadline under DefaultFreezeOnExpiry"
        );
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVALivenessGuard.ProgressionBlockedByDeadline.selector, freezeStateId, AVAEventTime.Relation.After
            )
        );
        kernel.transitionRecognisedState(
            _transitionInput(freezeStateId, AVACoreTypes.RecognisedStateStatus.Challengeable)
        );

        // Check that correction and authorised repair can still invalidate these states.
        livenessGuard.validateTransition(
            requestPackageId,
            vestedStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.ChallengeCorrection
        );
        livenessGuard.validateTransition(
            requestPackageId,
            vestedStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.AuthorisedRepair
        );
        livenessGuard.validateTransition(
            requestPackageId,
            rejectStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.ChallengeCorrection
        );
        livenessGuard.validateTransition(
            requestPackageId,
            rejectStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.AuthorisedRepair
        );
    }

    function testOpenChallengeDetectionFailsClosedOnRevertMalformedAndInnerRule() public {
        MockFailClosedChallengeExtension mockChal = new MockFailClosedChallengeExtension();

        // Exercise dynamic probing through the inner transition rule with no pinned challenge extension.
        AVALivenessGuard dynamicGuard =
            new AVALivenessGuard(kernel, address(0), address(mockChal), address(0), address(0));
        AVAKeeperGateway dynGateway = new AVAKeeperGateway(kernel, dynamicGuard);
        bytes32 dynGwRole = keccak256("ava.test.liveness.role.dyngw.v1");
        bytes32 dynGwSubj = keccak256("ava.test.liveness.subject.dyngw.v1");
        identityRegistry.assignSubject(address(dynGateway), APP, dynGwRole, dynGwSubj, "liveness:dyn-gw");
        authorityMatrix.setPermission(APP, dynGwRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        dynGateway.configureAppGateway(APP, dynGwRole, dynGwSubj, false);
        dynamicGuard.setKeeperGateway(APP, address(dynGateway), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(dynamicGuard));
        uint256 dynPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:s2-dyn-v3"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindTransitionGuard(dynPkgId, address(dynamicGuard));

        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateDyn) = _createChallengeableState(dynPkgId, keccak256("liveness.s2.dyn"));
        dynamicGuard.setDeadline(
            stateDyn, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(deadline + 1);
        bytes32 dynCommit = dynGateway.computeTransitionCommitment(stateDyn);

        mockChal.setMode(0, 1);
        require(dynamicGuard.hasOpenChallenge(stateDyn), "INNER_TRANSITION_RULE open challenge must be detected");
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                stateDyn,
                AVAEventTime.Relation.After,
                AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
            )
        );
        dynGateway.triggerTimeoutTransition(stateDyn, dynCommit, keccak256("s2.inner.open"));

        // Constructor-known inner challenge rule now uses a direct fail-closed call (propagating reverts and
        // rejecting malformed return lengths, including empty reverts).
        mockChal.setMode(1, 0);
        lvm.expectRevert(
            abi.encodeWithSelector(MockFailClosedChallengeExtension.ChallengeQueryFailed.selector, stateDyn)
        );
        dynamicGuard.hasOpenChallenge(stateDyn);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(MockFailClosedChallengeExtension.ChallengeQueryFailed.selector, stateDyn)
        );
        dynGateway.triggerTimeoutTransition(stateDyn, dynCommit, keccak256("s2.revert.failclosed"));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(
            abi.encodeWithSelector(MockFailClosedChallengeExtension.ChallengeQueryFailed.selector, stateDyn)
        );
        kernel.transitionRecognisedState(_transitionInput(stateDyn, AVACoreTypes.RecognisedStateStatus.Frozen));

        // An empty revert on a constructor-known inner challenge rule also propagates fail-closed.
        mockChal.setMode(2, 0);
        requestVm.expectRevert();
        dynamicGuard.hasOpenChallenge(stateDyn);
        requestVm.prank(EXTERNAL_KEEPER);
        requestVm.expectRevert();
        dynGateway.triggerTimeoutTransition(stateDyn, dynCommit, keccak256("s2.empty.failclosed"));

        // A successful call with the wrong return length also fails closed.
        mockChal.setMode(3, 0);
        requestVm.expectRevert();
        dynamicGuard.hasOpenChallenge(stateDyn);
        requestVm.prank(EXTERNAL_KEEPER);
        requestVm.expectRevert();
        dynGateway.triggerTimeoutTransition(stateDyn, dynCommit, keccak256("s2.malformed.failclosed"));

        // Reset mode so dynamic probing via package-bound sourceBoundTransitionRequester can also be verified.
        mockChal.setMode(0, 0);
        AVALivenessGuard requesterProbeGuard =
            new AVALivenessGuard(kernel, address(0), address(0), address(0), address(0));
        AVACoreRulePackageRegistry.ModuleBinding[] memory rpBindings = _coreBindings(appMod);
        rpBindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(requesterProbeGuard));
        uint256 rpPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                4,
                keccak256("request.compatibility"),
                "liveness:s2-reqprobe-v4"
            ),
            dynPkgId,
            rpBindings
        );
        kernel.bindSourceBoundTransitionRequester(rpPkgId, address(mockChal));
        kernel.bindTransitionGuard(rpPkgId, address(requesterProbeGuard));
        (, uint256 stateRp) = _createChallengeableState(rpPkgId, keccak256("liveness.s2.reqprobe"));
        mockChal.setMode(1, 0);
        require(requesterProbeGuard.hasOpenChallenge(stateRp), "dynamic requester probe reverts with data -> fail closed");
        mockChal.setMode(3, 0);
        require(requesterProbeGuard.hasOpenChallenge(stateRp), "dynamic requester probe malformed return -> fail closed");
        mockChal.setMode(0, 0);

        // Pin the challenge extension to see errors directly without relying on inner module wiring.
        AVALivenessGuard pinnedGuard =
            new AVALivenessGuard(kernel, address(0), address(0), address(0), address(mockChal));
        AVAKeeperGateway pinnedGateway = new AVAKeeperGateway(kernel, pinnedGuard);
        bytes32 pinGwRole = keccak256("ava.test.liveness.role.pingw.v1");
        bytes32 pinGwSubj = keccak256("ava.test.liveness.subject.pingw.v1");
        identityRegistry.assignSubject(address(pinnedGateway), APP, pinGwRole, pinGwSubj, "liveness:pin-gw");
        authorityMatrix.setPermission(APP, pinGwRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        pinnedGateway.configureAppGateway(APP, pinGwRole, pinGwSubj, false);
        pinnedGuard.setKeeperGateway(APP, address(pinnedGateway), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory pinBindings = _coreBindings(appMod);
        pinBindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(pinnedGuard));
        uint256 pinPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                5,
                keccak256("request.compatibility"),
                "liveness:s2-pin-v5"
            ),
            rpPkgId,
            pinBindings
        );
        kernel.bindTransitionGuard(pinPkgId, address(pinnedGuard));

        uint64 pinDeadline = deadline + 1 hours;
        (, uint256 statePin) = _createChallengeableState(pinPkgId, keccak256("liveness.s2.pin"));
        pinnedGuard.setDeadline(
            statePin, pinDeadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(pinDeadline + 1);
        bytes32 pinCommit = pinnedGateway.computeTransitionCommitment(statePin);

        mockChal.setMode(1, 0);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(MockFailClosedChallengeExtension.ChallengeQueryFailed.selector, statePin)
        );
        pinnedGateway.triggerTimeoutTransition(statePin, pinCommit, keccak256("s2.pin.revert"));

        // The direct lookup also propagates an empty revert.
        mockChal.setMode(2, 0);
        requestVm.prank(EXTERNAL_KEEPER);
        requestVm.expectRevert();
        pinnedGateway.triggerTimeoutTransition(statePin, pinCommit, keccak256("s2.pin.empty-revert"));

        mockChal.setMode(0, 0);
        requestVm.prank(EXTERNAL_KEEPER);
        uint256 tid = pinnedGateway.triggerTimeoutTransition(statePin, pinCommit, keccak256("s2.pin.clean"));
        require(tid != 0, "pinned clean timeout must succeed");
        require(
            kernel.getRecognisedStateReference(statePin).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "statePin must be Frozen"
        );
    }

    function testEoaSourceBoundTransitionRequesterDoesNotDeadlockTimeoutFreeze() public {
        address eoaRequester = lvm.addr(uint256(keccak256("eoa-requester")));
        bytes memory tempStubCode = address(new HoldInnerTransitionGuard()).code;

        // Temporarily give the source-bound requester code so it can be bound, then clear the code.
        // This leaves the package pointing at an EOA when the guard runs.
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(livenessGuard));
        uint256 eoaPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:eoa-requester-v3"
            ),
            requestPackageId,
            bindings
        );
        requestVm.etch(eoaRequester, tempStubCode);
        kernel.bindSourceBoundTransitionRequester(eoaPkgId, eoaRequester);
        requestVm.etch(eoaRequester, "");
        require(eoaRequester.code.length == 0, "requester must be EOA");
        kernel.bindTransitionGuard(eoaPkgId, address(livenessGuard));
        require(
            kernel.sourceBoundTransitionRequesterByPackage(eoaPkgId) == eoaRequester,
            "EOA requester binding mismatch"
        );

        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableState(eoaPkgId, keccak256("liveness.eoa.requester"));
        livenessGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(deadline + 1);

        // The EOA contributes no open challenges.
        require(!livenessGuard.hasOpenChallenge(stateId), "EOA requester must not report open challenge");
        (AVAEventTime.Relation rel, bool canProgress, bool canTriggerTimeout, AVALivenessGuard.TimeoutOutcome outcome) =
            livenessGuard.evaluateDeadline(stateId);
        require(rel == AVAEventTime.Relation.After, "must be After deadline");
        require(!canProgress, "progression must be blocked after deadline");
        require(canTriggerTimeout, "timeout must be triggerable with EOA requester");
        require(outcome == AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, "outcome mismatch");

        bytes32 txCommit = keeperGateway.computeTransitionCommitment(stateId);
        requestVm.prank(EXTERNAL_KEEPER);
        uint256 tid = keeperGateway.triggerTimeoutTransition(stateId, txCommit, keccak256("eoa.requester.timeout"));
        require(tid != 0, "EOA requester timeout-freeze must succeed");
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "state must be Frozen"
        );

        // Skipping the EOA still allows the inner rule's error or malformed response to block timeout.
        MockFailClosedChallengeExtension mockChal = new MockFailClosedChallengeExtension();
        AVALivenessGuard innerFailGuard =
            new AVALivenessGuard(kernel, address(0), address(mockChal), address(0), address(0));
        AVAKeeperGateway innerFailGateway = new AVAKeeperGateway(kernel, innerFailGuard);
        bytes32 ifRole = keccak256("ava.test.liveness.role.eoa-if.v1");
        bytes32 ifSubj = keccak256("ava.test.liveness.subject.eoa-if.v1");
        identityRegistry.assignSubject(address(innerFailGateway), APP, ifRole, ifSubj, "liveness:eoa-if-gw");
        authorityMatrix.setPermission(APP, ifRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        innerFailGateway.configureAppGateway(APP, ifRole, ifSubj, false);
        innerFailGuard.setKeeperGateway(APP, address(innerFailGateway), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory ifBindings = _coreBindings(appMod);
        ifBindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(innerFailGuard));
        uint256 ifPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                4,
                keccak256("request.compatibility"),
                "liveness:eoa-inner-failclosed-v4"
            ),
            eoaPkgId,
            ifBindings
        );
        requestVm.etch(eoaRequester, tempStubCode);
        kernel.bindSourceBoundTransitionRequester(ifPkgId, eoaRequester);
        requestVm.etch(eoaRequester, "");
        require(eoaRequester.code.length == 0, "requester must remain EOA");
        kernel.bindTransitionGuard(ifPkgId, address(innerFailGuard));

        uint64 ifDeadline = deadline + 1 hours;
        (, uint256 ifStateId) = _createChallengeableState(ifPkgId, keccak256("liveness.eoa.inner-failclosed"));
        innerFailGuard.setDeadline(
            ifStateId, ifDeadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(ifDeadline + 1);
        bytes32 ifCommit = innerFailGateway.computeTransitionCommitment(ifStateId);

        mockChal.setMode(1, 0);
        lvm.expectRevert(
            abi.encodeWithSelector(MockFailClosedChallengeExtension.ChallengeQueryFailed.selector, ifStateId)
        );
        innerFailGuard.hasOpenChallenge(ifStateId);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(MockFailClosedChallengeExtension.ChallengeQueryFailed.selector, ifStateId)
        );
        innerFailGateway.triggerTimeoutTransition(ifStateId, ifCommit, keccak256("eoa.inner.revert"));

        mockChal.setMode(3, 0);
        requestVm.expectRevert();
        innerFailGuard.hasOpenChallenge(ifStateId);
        requestVm.prank(EXTERNAL_KEEPER);
        requestVm.expectRevert();
        innerFailGateway.triggerTimeoutTransition(ifStateId, ifCommit, keccak256("eoa.inner.malformed"));

        // The pinned challenge lookup still applies when the package requester is an EOA.
        AVALivenessGuard pinnedGuard =
            new AVALivenessGuard(kernel, address(0), address(0), address(0), address(mockChal));
        AVAKeeperGateway pinnedGateway = new AVAKeeperGateway(kernel, pinnedGuard);
        bytes32 pinRole = keccak256("ava.test.liveness.role.eoa-pin.v1");
        bytes32 pinSubj = keccak256("ava.test.liveness.subject.eoa-pin.v1");
        identityRegistry.assignSubject(address(pinnedGateway), APP, pinRole, pinSubj, "liveness:eoa-pin-gw");
        authorityMatrix.setPermission(APP, pinRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        pinnedGateway.configureAppGateway(APP, pinRole, pinSubj, false);
        pinnedGuard.setKeeperGateway(APP, address(pinnedGateway), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory pinBindings = _coreBindings(appMod);
        pinBindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(pinnedGuard));
        uint256 pinPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                5,
                keccak256("request.compatibility"),
                "liveness:eoa-pinned-v5"
            ),
            ifPkgId,
            pinBindings
        );
        requestVm.etch(eoaRequester, tempStubCode);
        kernel.bindSourceBoundTransitionRequester(pinPkgId, eoaRequester);
        requestVm.etch(eoaRequester, "");
        require(eoaRequester.code.length == 0, "requester must remain EOA");
        kernel.bindTransitionGuard(pinPkgId, address(pinnedGuard));

        uint64 pinDeadline = ifDeadline + 1 hours;
        (, uint256 pinStateId) = _createChallengeableState(pinPkgId, keccak256("liveness.eoa.pinned"));
        pinnedGuard.setDeadline(
            pinStateId, pinDeadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(pinDeadline + 1);
        bytes32 pinCommit = pinnedGateway.computeTransitionCommitment(pinStateId);

        mockChal.setMode(1, 0);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(MockFailClosedChallengeExtension.ChallengeQueryFailed.selector, pinStateId)
        );
        pinnedGateway.triggerTimeoutTransition(pinStateId, pinCommit, keccak256("eoa.pinned.revert"));

        mockChal.setMode(0, 0);
        require(!pinnedGuard.hasOpenChallenge(pinStateId), "pinned 0 + EOA requester must allow freeze");
        requestVm.prank(EXTERNAL_KEEPER);
        uint256 pinTid = pinnedGateway.triggerTimeoutTransition(pinStateId, pinCommit, keccak256("eoa.pinned.clean"));
        require(pinTid != 0, "pinned 0 + EOA requester timeout-freeze must succeed");
        require(
            kernel.getRecognisedStateReference(pinStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "pinStateId must be Frozen"
        );
    }

    function testUnboundedLeaseRenewalRejectedWhileNonRenewableLeaseAllowed() public {
        bytes32 verifierSubject = _authority(ROLE_VERIFIER);

        // A positive renewal count requires an extension limit.
        lvm.expectRevert(abi.encodeWithSelector(AVALeasePolicy.InvalidRenewalBound.selector, uint32(1), uint64(0)));
        leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: uint64(block.timestamp + 1 hours),
                maxRenewals: 1,
                maxRenewalExtension: 0
            })
        );

        // A positive extension limit with zero maxRenewals is also rejected (biconditional bound).
        lvm.expectRevert(
            abi.encodeWithSelector(AVALeasePolicy.InvalidRenewalBound.selector, uint32(0), uint64(1 hours))
        );
        leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: uint64(block.timestamp + 1 hours),
                maxRenewals: 0,
                maxRenewalExtension: 1 hours
            })
        );

        // A zero limit is valid for a non-renewable lease.
        uint64 endTs = uint64(block.timestamp + 1 hours);
        uint256 leaseId = leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_VERIFIER,
                subjectId: verifierSubject,
                leasedAfter: 0,
                leasedUntil: endTs,
                maxRenewals: 0,
                maxRenewalExtension: 0
            })
        );
        require(leasePolicy.isLeaseActive(leaseId), "non-renewable lease must be active");
        lvm.expectRevert(
            abi.encodeWithSelector(AVALeasePolicy.LeaseRenewalLimitExceeded.selector, leaseId, uint32(0), uint32(0))
        );
        leasePolicy.renewLease(leaseId, endTs + 30 minutes);
    }

    function testEip7702DelegatedEoaRequesterDoesNotDeadlockTimeoutFreezeAndContractSlotsReject7702() public {
        MockFailClosedChallengeExtension mockChal = new MockFailClosedChallengeExtension();
        mockChal.setMode(1, 1);

        address eip7702Requester = lvm.addr(uint256(keccak256("eip7702-requester")));
        bytes memory designator = abi.encodePacked(bytes3(0xef0100), address(mockChal));
        bytes memory tempStubCode = address(new HoldInnerTransitionGuard()).code;

        // Replace a bound requester's code with an EIP-7702 delegation designator.
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(livenessGuard));
        uint256 pkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:eip7702-requester-v3"
            ),
            requestPackageId,
            bindings
        );
        requestVm.etch(eip7702Requester, tempStubCode);
        kernel.bindSourceBoundTransitionRequester(pkgId, eip7702Requester);
        requestVm.etch(eip7702Requester, designator);
        require(eip7702Requester.code.length == 23, "designator must be 23 bytes");
        require(!AVACoreTypes.hasContractCode(eip7702Requester), "7702 designator must not be contract code");
        kernel.bindTransitionGuard(pkgId, address(livenessGuard));

        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableState(pkgId, keccak256("liveness.7702.requester"));
        livenessGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(deadline + 1);

        // This account is skipped when the guard probes for open challenges.
        require(!livenessGuard.hasOpenChallenge(stateId), "7702 requester must not report open challenge");
        (AVAEventTime.Relation rel, bool canProgress, bool canTriggerTimeout, AVALivenessGuard.TimeoutOutcome outcome) =
            livenessGuard.evaluateDeadline(stateId);
        require(
            rel == AVAEventTime.Relation.After && !canProgress && canTriggerTimeout
                && outcome == AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry,
            "7702 requester must allow post-deadline timeout"
        );

        bytes32 txCommit = keeperGateway.computeTransitionCommitment(stateId);
        requestVm.prank(EXTERNAL_KEEPER);
        uint256 tid = keeperGateway.triggerTimeoutTransition(stateId, txCommit, keccak256("7702.requester.timeout"));
        require(tid != 0, "7702 requester timeout-freeze must succeed");
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "state must be Frozen"
        );

        // Replace the designator with contract code to exercise the revert path.
        (, uint256 controlStateId) = _createChallengeableState(pkgId, keccak256("liveness.7702.control"));
        uint64 controlDeadline = deadline + 1 hours;
        livenessGuard.setDeadline(
            controlStateId,
            controlDeadline,
            AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry,
            bytes32(0),
            bytes32(0)
        );
        requestVm.etch(eip7702Requester, abi.encodePacked(hex"60046000fd")); // PUSH1 4, PUSH1 0, REVERT (4-byte payload)
        require(AVACoreTypes.hasContractCode(eip7702Requester), "control contract must have contract code");
        requestVm.warp(controlDeadline + 1);
        require(livenessGuard.hasOpenChallenge(controlStateId), "reverting contract requester must still fail closed");

        // Constructor slots requiring contract code reject EIP-7702 delegation designators.
        address eip7702Addr = lvm.addr(uint256(keccak256("eip7702-slot-probe")));
        requestVm.etch(eip7702Addr, abi.encodePacked(bytes3(0xef0100), address(innerGuard)));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALivenessGuard(AVAGovernanceKernel(eip7702Addr), address(0), address(0), address(0), address(0));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALivenessGuard(kernel, eip7702Addr, address(0), address(0), address(0));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALivenessGuard(kernel, address(0), eip7702Addr, address(0), address(0));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALivenessGuard(kernel, address(0), address(0), eip7702Addr, address(0));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALivenessGuard(kernel, address(0), address(0), address(0), eip7702Addr);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        livenessGuard.setKeeperGateway(APP, eip7702Addr, true);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALeasePolicy(authorityMatrix, eip7702Addr, address(0));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALeasePolicy(authorityMatrix, address(0), eip7702Addr);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAKeeperGateway(AVAGovernanceKernel(eip7702Addr), livenessGuard);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAKeeperGateway(kernel, AVALivenessGuard(eip7702Addr));
    }


    function testSetDeadlineAndSetPointDeadlineRejectFrozenAndRestoredStates() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        AVAEventTime.Point memory cutoffPt = AVAEventTime.Point(deadline, 5, VERIFIED_TIMELINE);

        // Freeze the state before configuring a deadline. Both setters reject its status.
        (, uint256 frozenStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.status.frozen"));
        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(frozenStateId, AVACoreTypes.RecognisedStateStatus.Frozen));
        require(
            kernel.getRecognisedStateReference(frozenStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "frozenStateId must be Frozen"
        );

        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, frozenStateId));
        livenessGuard.setDeadline(
            frozenStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, frozenStateId));
        livenessGuard.setPointDeadline(
            frozenStateId, cutoffPt, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        // Reach Restored through an upheld challenge and a recorded restoration before calling either setter.
        AVACoreRulePackageRegistry.ModuleBinding[] memory restoreBindings = _coreBindings(appMod);
        uint256 restorePkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:status-restore-v3"
            ),
            requestPackageId,
            restoreBindings
        );
        kernel.bindSourceBoundTransitionRequester(restorePkgId, address(challenges));
        kernel.bindTransitionGuard(restorePkgId, address(challenges));

        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        (, uint256 restoredStateId) = _createChallengeableState(restorePkgId, keccak256("liveness.status.restored"));
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(restoredStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.startPrank(CHALLENGER_ACTOR);
        uint256 filingEvId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: restorePkgId,
                roleKey: ROLE_SOURCE,
                subjectId: SUBJECT_CHALLENGER,
                commitment: keccak256("liveness.status.chal.ev"),
                evidenceTypeHash: keccak256("liveness.status.chal.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: SUBJECT_CHALLENGER,
                uri: "liveness:status-chal-ev"
            })
        );
        uint256 chalObjId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: restorePkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: keccak256("liveness.status.chal.obj"),
                parentObjectId: kernel.getRecognisedStateReference(restoredStateId).governedObjectId,
                subjectId: SUBJECT_CHALLENGER,
                evidenceReceiptId: filingEvId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256("liveness.status.chal.obj"),
                authorityId: SUBJECT_CHALLENGER,
                uri: "liveness:status-chal-obj"
            })
        );
        uint256 chalStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chalObjId,
                roleKey: ROLE_SOURCE,
                authorityId: SUBJECT_CHALLENGER,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256("liveness.status.chal.form"),
                reasonURI: "liveness:status-chal-form"
            })
        );
        uint256 challengeId = challenges.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: restorePkgId,
                challengeRecognisedStateId: chalStateId,
                challengedRecognisedStateId: restoredStateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256("liveness.status.chal.reason"),
                reasonURI: "liveness:status-chal-reason"
            })
        );
        requestVm.stopPrank();

        requestVm.startPrank(VERIFIER_ACTOR);
        challenges.screenChallenge(challengeId, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        uint256 decisionEvId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: restorePkgId,
                roleKey: ROLE_VERIFIER,
                subjectId: _authority(ROLE_VERIFIER),
                commitment: keccak256("liveness.status.decision.ev"),
                evidenceTypeHash: keccak256("liveness.status.decision.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_VERIFIER),
                uri: "liveness:status-decision-ev"
            })
        );
        challenges.resolveChallengeWithEvidence(
            AVAChallengeExtension.ChallengeResolutionInput({
                challengeId: challengeId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                outcome: AVAChallengeExtension.ChallengeOutcome.Upheld,
                correctionStatus: AVACoreTypes.RecognisedStateStatus.Voided,
                reasonHash: keccak256("liveness.status.upheld"),
                reasonURI: "liveness:status-upheld",
                finding: IAVACorrectionReview.FindingInput({
                    existingFindingId: 0,
                    supersedesFindingId: 0,
                    claimHash: keccak256("liveness.status.claim"),
                    useScopeHash: keccak256("liveness.status.scope"),
                    burdenHash: keccak256("liveness.status.burden")
                })
            }),
            decisionEvId
        );
        challenges.recordRestorationAvailability(
            challengeId, ROLE_VERIFIER, _authority(ROLE_VERIFIER), keccak256("liveness.status.restore.avail"), "liveness:avail"
        );
        challenges.applyRestoration(
            challengeId, ROLE_VERIFIER, _authority(ROLE_VERIFIER), keccak256("liveness.status.restore"), "liveness:restore"
        );
        requestVm.stopPrank();

        require(
            kernel.getRecognisedStateReference(restoredStateId).status == AVACoreTypes.RecognisedStateStatus.Restored,
            "restoredStateId must be Restored"
        );

        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, restoredStateId));
        livenessGuard.setDeadline(
            restoredStateId, deadline, AVALivenessGuard.TimeoutOutcome.RejectOnExpiry, bytes32(0), bytes32(0)
        );

        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, restoredStateId));
        livenessGuard.setPointDeadline(
            restoredStateId, cutoffPt, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
    }

    function testMalformedAndRevertingPointFeedFailClosedAtExactCutoff() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableState(requestPackageId, keccak256("liveness.pointfeed.state"));
        AVAEventTime.Point memory cutoffPt = AVAEventTime.Point(deadline, 10, VERIFIED_TIMELINE);
        livenessGuard.setPointDeadline(
            stateId, cutoffPt, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        bytes32 txCommit = keeperGateway.computeTransitionCommitment(stateId);
        // Use the cutoff second so the guard queries the point feed.
        requestVm.warp(deadline);

        // A feed revert with or without data yields Unknown and blocks both transition paths.
        for (uint8 mode = 1; mode <= 2; ++mode) {
            pointFeed.setFaultMode(mode);
            (AVAEventTime.Relation rel, bool canProg, bool canTrig,) = livenessGuard.evaluateDeadline(stateId);
            require(
                rel == AVAEventTime.Relation.Unknown && !canProg && !canTrig,
                "reverting POINT_FEED must return fail-closed Unknown"
            );

            requestVm.prank(VERIFIER_ACTOR);
            lvm.expectRevert(
                abi.encodeWithSelector(
                    AVALivenessGuard.ProgressionBlockedByDeadline.selector, stateId, AVAEventTime.Relation.Unknown
                )
            );
            kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

            requestVm.prank(EXTERNAL_KEEPER);
            lvm.expectRevert(
                abi.encodeWithSelector(
                    AVAKeeperGateway.TimeoutNotTriggerable.selector,
                    stateId,
                    AVAEventTime.Relation.Unknown,
                    AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
                )
            );
            keeperGateway.triggerTimeoutTransition(stateId, txCommit, keccak256(abi.encode("pointfeed.rev", mode)));
        }

        // Empty or truncated ABI return data causes the evaluation and both transition calls to revert.
        for (uint8 mode = 3; mode <= 4; ++mode) {
            pointFeed.setFaultMode(mode);
            requestVm.expectRevert();
            livenessGuard.evaluateDeadline(stateId);

            requestVm.prank(VERIFIER_ACTOR);
            requestVm.expectRevert();
            kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

            requestVm.prank(EXTERNAL_KEEPER);
            requestVm.expectRevert();
            keeperGateway.triggerTimeoutTransition(
                stateId, txCommit, keccak256(abi.encode("pointfeed.malformed", mode))
            );
        }

        // A decoded point with the wrong second or a zero timeline yields Unknown.
        pointFeed.setFaultMode(0);
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline + 1, 1, VERIFIED_TIMELINE);
        (AVAEventTime.Relation relWrongSec, bool canProgWrongSec, bool canTrigWrongSec,) =
            livenessGuard.evaluateDeadline(stateId);
        require(
            relWrongSec == AVAEventTime.Relation.Unknown && !canProgWrongSec && !canTrigWrongSec,
            "future-skewed POINT_FEED must return Unknown"
        );
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline, 1, bytes32(0));
        (AVAEventTime.Relation relZeroTl, bool canProgZeroTl, bool canTrigZeroTl,) =
            livenessGuard.evaluateDeadline(stateId);
        require(
            relZeroTl == AVAEventTime.Relation.Unknown && !canProgZeroTl && !canTrigZeroTl,
            "zero-timeline POINT_FEED must return Unknown"
        );

        // A valid earlier point in the same second restores eligibility to vest.
        pointFeed.setPoint(VERIFIED_TIMELINE, deadline, 9, VERIFIED_TIMELINE);
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Vested,
            "control valid POINT_FEED must allow vesting"
        );
    }


    function testExtensionContractBytecodeSizesWithinBudget() public view {
        uint256 guardSize = address(livenessGuard).code.length;
        uint256 leaseSize = address(leasePolicy).code.length;
        uint256 gatewaySize = address(keeperGateway).code.length;

        require(guardSize > 0 && guardSize <= 23_552, "AVALivenessGuard exceeds EIP-170 safety budget");
        require(leaseSize > 0 && leaseSize <= 23_552, "AVALeasePolicy exceeds EIP-170 safety budget");
        require(gatewaySize > 0 && gatewaySize <= 23_552, "AVAKeeperGateway exceeds EIP-170 safety budget");
    }


    function _registerObjectOnly(uint256 packageId, bytes32 commitment) private returns (uint256 objectId) {
        uint256 s = ++salt;
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: packageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(commitment, s, "ev")),
                evidenceTypeHash: keccak256("liveness.lease.ev"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:lease-ev"
            })
        );
        objectId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:lease-obj"
            })
        );
        requestVm.stopPrank();
    }

    function _encodeEvidenceCall(bytes32 principalSubject, bytes32 commitment) private view returns (bytes memory) {
        return _encodeEvidenceCallForPackage(requestPackageId, principalSubject, commitment);
    }

    function _encodeEvidenceCallForPackage(uint256 packageId, bytes32 principalSubject, bytes32 commitment)
        private
        view
        returns (bytes memory)
    {
        return abi.encodeWithSelector(
            AVAEvidenceRegistry.registerEvidence.selector,
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: packageId,
                roleKey: ROLE_SOURCE,
                subjectId: principalSubject,
                commitment: commitment,
                evidenceTypeHash: EVIDENCE_TYPE_DELEGATED,
                disclosurePolicyId: requestPolicyId,
                authorityId: principalSubject,
                uri: "liveness:delegated-ev"
            })
        );
    }

    function _execDelegated(
        AVADelegationRegistry delegation,
        AVADelegatedAccount principalAccount,
        uint256 mandateId,
        bytes memory callData,
        uint64 deadline,
        bytes32 nonce
    ) private {
        bytes32 digest = delegation.delegatedExecutionDigest(
            address(principalAccount), mandateId, address(evidenceRegistry), keccak256(callData), deadline, nonce
        );
        (uint8 v, bytes32 r, bytes32 s) = lvm.sign(DELEGATE_PK, digest);
        requestVm.prank(RELAYER);
        principalAccount.executeDelegatedWithSignature(
            mandateId, address(evidenceRegistry), callData, deadline, nonce, abi.encodePacked(r, s, v)
        );
    }

    function testLivenessGuardWrappingChallengeExtensionWithRuleGovernance() public {
        // Deploy AVALivenessGuard wrapping AVAChallengeExtension as INNER_TRANSITION_GUARD.
        AVALivenessGuard wrappedGuard =
            new AVALivenessGuard(kernel, address(challenges), address(0), address(0), address(0));
        AVAKeeperGateway wrappedGateway = new AVAKeeperGateway(kernel, wrappedGuard);
        bytes32 wrappedGwRole = keccak256("ava.test.liveness.role.wrapped-gw.v1");
        bytes32 wrappedGwSubject = keccak256("ava.test.liveness.subject.wrapped-gw.v1");
        identityRegistry.assignSubject(
            address(wrappedGateway), APP, wrappedGwRole, wrappedGwSubject, "liveness:wrapped-gw"
        );
        authorityMatrix.setPermission(APP, wrappedGwRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        wrappedGateway.configureAppGateway(APP, wrappedGwRole, wrappedGwSubject, false);

        // Supersede REQUEST_WORKFLOW with default transition rule (liveness is bound ONLY via transitionGuardByPackage).
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        uint256 wrappedPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:wrapped-chal-v3"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(wrappedPkgId, address(challenges));
        kernel.bindTransitionGuard(wrappedPkgId, address(wrappedGuard));

        // 1) Filing a challenge succeeds when transitionGuardByPackage wraps AVAChallengeExtension.
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableState(wrappedPkgId, keccak256("liveness.wrapped.target"));
        wrappedGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.startPrank(CHALLENGER_ACTOR);
        uint256 filingEvId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: wrappedPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: SUBJECT_CHALLENGER,
                commitment: keccak256("liveness.wrapped.filing-ev"),
                evidenceTypeHash: keccak256("liveness.wrapped.ev-type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: SUBJECT_CHALLENGER,
                uri: "liveness:wrapped-ev"
            })
        );
        uint256 chalObjId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: wrappedPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: keccak256("liveness.wrapped.chal-obj-type"),
                objectCommitment: keccak256("liveness.wrapped.chal-obj"),
                parentObjectId: kernel.getRecognisedStateReference(stateId).governedObjectId,
                subjectId: SUBJECT_CHALLENGER,
                evidenceReceiptId: filingEvId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256("liveness.wrapped.chal-meta"),
                authorityId: SUBJECT_CHALLENGER,
                uri: "liveness:wrapped-chal-obj"
            })
        );
        uint256 chalStateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chalObjId,
                roleKey: ROLE_SOURCE,
                authorityId: SUBJECT_CHALLENGER,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256("liveness.wrapped.chal-form"),
                reasonURI: "liveness:wrapped-chal-form"
            })
        );
        uint256 challengeId = challenges.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: wrappedPkgId,
                challengeRecognisedStateId: chalStateId,
                challengedRecognisedStateId: stateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256("liveness.wrapped.reason"),
                reasonURI: "liveness:wrapped-reason"
            })
        );
        requestVm.stopPrank();
        require(challengeId != 0, "challenge filing under wrapped guard must succeed");

        // 2) Before deadline, open challenge blocks vesting through wrappedGuard -> AVAChallengeExtension.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, stateId));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        // 3) After deadline, open challenge still blocks timeout freeze through wrappedGateway.
        requestVm.warp(deadline + 10);
        bytes32 commit = wrappedGateway.computeTransitionCommitment(stateId);
        requestVm.prank(EXTERNAL_KEEPER);
        lvm.expectRevert(
            abi.encodeWithSelector(
                AVAKeeperGateway.TimeoutNotTriggerable.selector,
                stateId,
                AVAEventTime.Relation.After,
                AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry
            )
        );
        wrappedGateway.triggerTimeoutTransition(stateId, commit, keccak256("wrapped.blocked.freeze"));

        // 4) Resolving the challenge as RejectedGoodFaith clears the open challenge, allowing timeout freeze.
        requestVm.prank(VERIFIER_ACTOR);
        challenges.screenChallenge(challengeId, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        requestVm.prank(VERIFIER_ACTOR);
        challenges.resolveChallenge(
            AVAChallengeExtension.ChallengeResolutionInput({
                challengeId: challengeId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                outcome: AVAChallengeExtension.ChallengeOutcome.RejectedGoodFaith,
                correctionStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("liveness.wrapped.rejected"),
                reasonURI: "liveness:wrapped-rejected",
                finding: IAVACorrectionReview.FindingInput({
                    existingFindingId: 0,
                    supersedesFindingId: 0,
                    claimHash: keccak256("liveness.wrapped.claim"),
                    useScopeHash: keccak256("liveness.wrapped.scope"),
                    burdenHash: keccak256("liveness.wrapped.burden")
                })
            })
        );

        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_CLOSE_CHALLENGE, true);
        requestVm.prank(VERIFIER_ACTOR);
        challenges.closeChallenge(
            challengeId,
            ROLE_VERIFIER,
            _authority(ROLE_VERIFIER),
            keccak256("liveness.wrapped.closed"),
            "liveness:wrapped-closed"
        );

        requestVm.prank(EXTERNAL_KEEPER);
        uint256 freezeTxId = wrappedGateway.triggerTimeoutTransition(stateId, commit, keccak256("wrapped.post.freeze"));
        require(freezeTxId != 0, "timeout freeze must succeed after challenge resolves");
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "state must be Frozen"
        );

        // 5) AVARecognisedRuleGovernance accepts packages whose transitionGuard wraps the bound requester,
        //    and rejects packages whose transitionGuard wraps a different guard.
        bytes32 govWorkflow = keccak256("ava.test.liveness.gov-workflow.v1");
        bytes32 badWorkflow = keccak256("ava.test.liveness.bad-workflow.v1");
        bytes32[] memory electorate = new bytes32[](1);
        electorate[0] = _authority(ROLE_ALLOCATOR);
        AVALocalRuleRevisionPolicy revPolicy =
            new AVALocalRuleRevisionPolicy(identityRegistry, APP, govWorkflow, 1, true, true, electorate);

        AVACoreRulePackageRegistry.ModuleBinding[] memory baseBindings = _coreBindings(appMod);
        AVACoreRulePackageRegistry.ModuleBinding[] memory govBindings =
            new AVACoreRulePackageRegistry.ModuleBinding[](baseBindings.length + 1);
        for (uint256 i; i < baseBindings.length; ++i) {
            govBindings[i] = baseBindings[i];
        }
        govBindings[baseBindings.length] = _coreBinding(AVACapabilityKeys.RULE_REVISION, address(revPolicy));

        uint256 govPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP, govWorkflow, ROLE_PACKAGE, _authority(ROLE_PACKAGE), 1, keccak256("liveness.gov.compat"), "l:gov"
            ),
            govBindings
        );
        kernel.bindSourceBoundTransitionRequester(govPkgId, address(challenges));
        kernel.bindTransitionGuard(govPkgId, address(wrappedGuard));

        AVARecognisedRuleGovernance governor = new AVARecognisedRuleGovernance(kernel, govWorkflow);
        packageRegistry.sealGovernance(APP, govWorkflow, govPkgId, governor);
        require(
            packageRegistry.governanceController(APP, govWorkflow) == address(governor),
            "governance must seal with wrapped transition guard"
        );

        // A package whose transitionGuard wraps an unrelated guard (innerGuard != challenges) must be rejected.
        uint256 badPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP, badWorkflow, ROLE_PACKAGE, _authority(ROLE_PACKAGE), 1, keccak256("liveness.bad.compat"), "l:bad"
            ),
            baseBindings
        );
        kernel.bindSourceBoundTransitionRequester(badPkgId, address(challenges));
        kernel.bindTransitionGuard(badPkgId, address(livenessGuard));
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, badPkgId));
        packageRegistry.sealGovernance(APP, badWorkflow, badPkgId, governor);
    }

    function testDirectValidateTransitionRejectsSpoofedPackageAndAppId() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableState(requestPackageId, keccak256("liveness.spoof.state"));
        livenessGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(deadline + 10);

        // IAVATransitionGuard overload rejects spoofed packageId from non-kernel callers.
        uint256 spoofedPkgId = requestPackageId + 999;
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, stateId));
        livenessGuard.validateTransition(
            spoofedPkgId,
            stateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.TransitionKind.Generic
        );

        // IAVATransitionRuleModule overload rejects spoofed packageId or appId from non-router callers.
        IAVAApplicationModule.RecognisedStateTransitionContext memory ctx =
            IAVAApplicationModule.RecognisedStateTransitionContext({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: spoofedPkgId,
                roleKey: ROLE_VERIFIER,
                recognisedStateId: stateId,
                governedObjectId: kernel.getRecognisedStateReference(stateId).governedObjectId,
                objectTypeKey: keccak256("liveness.object"),
                subjectId: _authority(ROLE_SOURCE),
                stage: AVACoreTypes.Stage.Verification,
                fromStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                toStatus: AVACoreTypes.RecognisedStateStatus.Frozen,
                transitionKind: AVACoreTypes.TransitionKind.Generic,
                actionKey: AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE,
                sourceRecordId: 0,
                authorityId: _authority(ROLE_VERIFIER),
                actor: address(keeperGateway)
            });
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, stateId));
        livenessGuard.validateTransition(ctx);

        ctx.packageId = requestPackageId;
        ctx.appId = keccak256("liveness.spoofed.app");
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, stateId));
        livenessGuard.validateTransition(ctx);

        // Even a confused-deputy call with msg.sender == POLICY_ROUTER rejects spoofed context fields.
        address routerAddr = address(kernel.POLICY_ROUTER());
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, stateId));
        requestVm.prank(routerAddr);
        livenessGuard.validateTransition(ctx);

        // Spoofed workflowKey and governedObjectId are also rejected.
        ctx.appId = APP;
        ctx.workflowKey = keccak256("liveness.spoofed.workflow");
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, stateId));
        livenessGuard.validateTransition(ctx);

        ctx.workflowKey = REQUEST_WORKFLOW;
        ctx.governedObjectId = ctx.governedObjectId + 1;
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, stateId));
        livenessGuard.validateTransition(ctx);

        // Canonical appId + workflowKey + packageId + governedObjectId succeeds for a valid timeout freeze.
        ctx.governedObjectId = kernel.getRecognisedStateReference(stateId).governedObjectId;
        livenessGuard.validateTransition(ctx);
    }

    function testWrappedInnerGuardWithEmptyZeroProbeStillBlocksTimeout() public {
        EmptyZeroProbeChallengeGuard probeGuard = new EmptyZeroProbeChallengeGuard();
        AVALivenessGuard wrappedGuard = new AVALivenessGuard(kernel, address(probeGuard), address(0), address(0), address(0));

        bytes32 probeWorkflow = keccak256("ava.test.liveness.workflow.empty-zero-probe.v1");
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        uint256 probePkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                probeWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("liveness.empty-zero-probe.compat"),
                "liveness:empty-zero-probe"
            ),
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(probePkgId, address(probeGuard));
        kernel.bindTransitionGuard(probePkgId, address(wrappedGuard));

        bytes32 tag = keccak256("liveness.empty-zero-probe.state");
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: probeWorkflow,
                packageId: probePkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(tag, "ev")),
                evidenceTypeHash: keccak256("liveness.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:ezp-ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: probeWorkflow,
                packageId: probePkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: tag,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: tag,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:ezp-obj"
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
                reasonHash: keccak256(abi.encode(tag, "form")),
                reasonURI: "liveness:ezp-form"
            }),
            keccak256(abi.encode(tag, "chal")),
            "liveness:ezp-chal"
        );

        uint64 deadline = uint64(block.timestamp + 1 hours);
        wrappedGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        probeGuard.setOpenCount(stateId, 1);

        requestVm.warp(deadline + 1);
        require(wrappedGuard.hasOpenChallenge(stateId), "empty id=0 probe guard must still be queried");
        (,, bool canTriggerTimeout,) = wrappedGuard.evaluateDeadline(stateId);
        require(!canTriggerTimeout, "open challenge on wrapped guard must block timeout");

        lvm.expectRevert(abi.encodeWithSelector(AVALivenessGuard.TimeoutBlockedByOpenChallenge.selector, stateId));
        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Frozen));
    }

    function testDistinctUnclassifiedInnerGuardAndRuleWithEmptyZeroProbeBlockAndUnblockTimeout() public {
        EmptyZeroProbeChallengeGuard probeGuard = new EmptyZeroProbeChallengeGuard();
        EmptyZeroProbeChallengeRule probeRule = new EmptyZeroProbeChallengeRule();
        AVALivenessGuard wrappedGuard =
            new AVALivenessGuard(kernel, address(probeGuard), address(probeRule), address(0), address(challenges));

        bytes32 probeWorkflow = keccak256("ava.test.liveness.workflow.distinct-unclassified-providers.v1");
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        uint256 probePkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                probeWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("liveness.distinct-unclassified.compat"),
                "liveness:distinct-unclassified"
            ),
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(probePkgId, address(challenges));
        kernel.bindTransitionGuard(probePkgId, address(wrappedGuard));

        bytes32 tag = keccak256("liveness.distinct-unclassified.state");
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: probeWorkflow,
                packageId: probePkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(tag, "ev")),
                evidenceTypeHash: keccak256("liveness.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:distinct-ev"
            })
        );
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: probeWorkflow,
                packageId: probePkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: tag,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: tag,
                authorityId: _authority(ROLE_SOURCE),
                uri: "liveness:distinct-obj"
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
                reasonHash: keccak256(abi.encode(tag, "form")),
                reasonURI: "liveness:distinct-form"
            }),
            keccak256(abi.encode(tag, "chal")),
            "liveness:distinct-chal"
        );

        uint64 deadline = uint64(block.timestamp + 1 hours);
        wrappedGuard.setDeadline(
            stateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(deadline + 1);

        // 1. Open challenge solely on unclassified inner guard blocks timeout even when primary challengeExtension reports 0.
        probeGuard.setOpenCount(stateId, 1);
        require(wrappedGuard.hasOpenChallenge(stateId), "unclassified inner guard open challenge must block");
        (,, bool canTriggerGuardOpen,) = wrappedGuard.evaluateDeadline(stateId);
        require(!canTriggerGuardOpen, "timeout must stay blocked while inner guard reports open challenge");
        lvm.expectRevert(abi.encodeWithSelector(AVALivenessGuard.TimeoutBlockedByOpenChallenge.selector, stateId));
        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        // 2. Closing inner guard while unclassified inner rule reports open challenge still blocks timeout.
        probeGuard.setOpenCount(stateId, 0);
        probeRule.setOpenCount(stateId, 1);
        require(wrappedGuard.hasOpenChallenge(stateId), "unclassified inner rule open challenge must block");
        (,, bool canTriggerRuleOpen,) = wrappedGuard.evaluateDeadline(stateId);
        require(!canTriggerRuleOpen, "timeout must stay blocked while inner rule reports open challenge");
        lvm.expectRevert(abi.encodeWithSelector(AVALivenessGuard.TimeoutBlockedByOpenChallenge.selector, stateId));
        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Frozen));

        // 3. Once every provider reports zero open challenges, each distinct provider is queried once and timeout freeze succeeds.
        probeRule.setOpenCount(stateId, 0);
        require(!wrappedGuard.hasOpenChallenge(stateId), "zero open challenges across all providers must unblock");
        (,, bool canTriggerClear,) = wrappedGuard.evaluateDeadline(stateId);
        require(canTriggerClear, "timeout must be permitted once all open challenges close");

        bytes memory queryCall = abi.encodeWithSelector(
            EmptyZeroProbeChallengeGuard.openChallengeCountByRecognisedState.selector, stateId
        );
        lvm.expectCall(address(challenges), queryCall, 1);
        lvm.expectCall(address(probeGuard), queryCall, 1);
        lvm.expectCall(address(probeRule), queryCall, 1);
        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Frozen));
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "timeout transition must freeze once all providers report zero open challenges"
        );
    }

    function testDynamicProbeRevertsOnEip150OogWhileUnsupportedSelectorReturnsFalse() public {
        DynamicOogProbeRequester oogProbe = new DynamicOogProbeRequester();
        UnsupportedSelectorRequester unsupported = new UnsupportedSelectorRequester();

        AVALivenessGuard dynGuard = new AVALivenessGuard(kernel, address(0), address(0), address(0), address(0));
        AVAKeeperGateway dynGateway = new AVAKeeperGateway(kernel, dynGuard);
        bytes32 gwRole = keccak256("ava.test.liveness.role.dynooggw.v1");
        bytes32 gwSubj = keccak256("ava.test.liveness.subject.dynooggw.v1");
        identityRegistry.assignSubject(address(dynGateway), APP, gwRole, gwSubj, "liveness:dyn-oog-gw");
        authorityMatrix.setPermission(APP, gwRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        dynGateway.configureAppGateway(APP, gwRole, gwSubj, false);
        dynGuard.setKeeperGateway(APP, address(dynGateway), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(dynGuard));
        uint256 oogPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "liveness:dyn-oog-v3"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(oogPkgId, address(oogProbe));
        kernel.bindTransitionGuard(oogPkgId, address(dynGuard));

        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 oogStateId) = _createChallengeableState(oogPkgId, keccak256("liveness.dyn.oog"));
        dynGuard.setDeadline(
            oogStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        requestVm.warp(deadline + 1);

        // EIP-150 63/64 OOG (invalid() consumes all forwarded gas) inside a dynamic probe MUST fail closed.
        (bool oogOk, bytes memory oogRet) = address(dynGuard).staticcall{gas: 200_000}(
            abi.encodeCall(AVALivenessGuard.hasOpenChallenge, (oogStateId))
        );
        require(!oogOk && oogRet.length == 0, "dynamic probe MUST revert on EIP-150 OOG instead of returning false");

        bytes32 oogCommit = dynGateway.computeTransitionCommitment(oogStateId);
        requestVm.prank(EXTERNAL_KEEPER);
        (bool gwOk, bytes memory gwRet) = address(dynGateway).call{gas: 300_000}(
            abi.encodeCall(
                AVAKeeperGateway.triggerTimeoutTransition, (oogStateId, oogCommit, keccak256("dyn.oog.timeout"))
            )
        );
        require(!gwOk && gwRet.length == 0, "keeper gateway MUST revert on dynamic probe EIP-150 OOG");
        require(
            kernel.getRecognisedStateReference(oogStateId).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "state must remain Challengeable under dynamic probe OOG"
        );

        // A genuinely unsupported selector (cheap empty revert with normal remaining gas) MUST still return false.
        uint256 unsupportedPkgId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                4,
                keccak256("request.compatibility"),
                "liveness:dyn-unsupported-v4"
            ),
            oogPkgId,
            bindings
        );
        kernel.bindSourceBoundTransitionRequester(unsupportedPkgId, address(unsupported));
        kernel.bindTransitionGuard(unsupportedPkgId, address(dynGuard));

        (, uint256 unsupportedStateId) =
            _createChallengeableState(unsupportedPkgId, keccak256("liveness.dyn.unsupported"));
        require(!dynGuard.hasOpenChallenge(unsupportedStateId), "unsupported selector must still return false");
    }

    function testTimeoutFreezeSucceedsAfterOrdinaryEvidenceRevocationWhileUnfreezeAndVestRemainBlocked() public {
        // 1. State with DefaultFreezeOnExpiry deadline: revoking ordinary evidence must not block keeper timeout freeze.
        (, uint256 timeoutStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.revoked.timeout"));
        uint256 timeoutEvId = kernel.getRecognisedStateReference(timeoutStateId).evidenceReceiptId;
        uint64 deadline = uint64(block.timestamp + 1 hours);
        requestVm.prank(WORKFLOW_CONFIGURATOR);
        livenessGuard.setDeadline(
            timeoutStateId, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            timeoutEvId,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("liveness.ev.revoked.timeout"),
            "liveness:ev-revoked-timeout"
        );

        // Vesting before deadline must still revert on revoked evidence.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, timeoutEvId));
        kernel.vestRecognisedState(_transitionInput(timeoutStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        // After deadline, keeper gateway freeze must succeed even though backing evidence is revoked.
        requestVm.warp(deadline + 1);
        bytes32 txCommit = keeperGateway.computeTransitionCommitment(timeoutStateId);
        requestVm.prank(EXTERNAL_KEEPER);
        keeperGateway.triggerTimeoutTransition(timeoutStateId, txCommit, keccak256("liveness.freeze.revoked"));
        require(
            kernel.getRecognisedStateReference(timeoutStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "keeper timeout freeze must succeed after evidence revocation"
        );

        // 2. State without deadline (guard neutral): verify kernel/router allows Challengeable -> Frozen on revoked
        //    evidence while strictly blocking both Challengeable -> Vested and Frozen -> Challengeable.
        (, uint256 directStateId) = _createChallengeableState(requestPackageId, keccak256("liveness.revoked.direct"));
        uint256 directEvId = kernel.getRecognisedStateReference(directStateId).evidenceReceiptId;

        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            directEvId,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("liveness.ev.revoked.direct"),
            "liveness:ev-revoked-direct"
        );

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, directEvId));
        kernel.vestRecognisedState(_transitionInput(directStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(directStateId, AVACoreTypes.RecognisedStateStatus.Frozen));
        require(
            kernel.getRecognisedStateReference(directStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "direct freeze must succeed after evidence revocation"
        );

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, directEvId));
        kernel.transitionRecognisedState(
            _transitionInput(directStateId, AVACoreTypes.RecognisedStateStatus.Challengeable)
        );
    }

    function _createOwnedOrDependentChallengeableState(
        uint256 packageId,
        address owner,
        bytes32 ownerSubject,
        AVACoreTypes.SourceOccurrence[] memory deps,
        bytes32 commitment
    ) private returns (uint256 objectId, uint256 stateId) {
        uint256 s = ++salt;
        requestVm.startPrank(owner);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: packageId,
                roleKey: ROLE_SOURCE,
                subjectId: ownerSubject,
                commitment: keccak256(abi.encode(commitment, s, "ev")),
                evidenceTypeHash: keccak256("liveness.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: ownerSubject,
                uri: "liveness:dep-or-subj-ev"
            })
        );
        AVAGovernanceKernel.GovernedObjectInput memory objInput = AVAGovernanceKernel.GovernedObjectInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: packageId,
            roleKey: ROLE_SOURCE,
            objectTypeKey: OBJECT_TYPE,
            objectCommitment: commitment,
            parentObjectId: 0,
            subjectId: ownerSubject,
            evidenceReceiptId: evId,
            disclosurePolicyId: requestPolicyId,
            metadataHash: commitment,
            authorityId: ownerSubject,
            uri: "liveness:dep-or-subj-obj"
        });
        objectId = deps.length == 0
            ? kernel.registerGovernedObject(objInput)
            : kernel.registerGovernedObjectWithDependencies(objInput, deps);
        requestVm.stopPrank();

        requestVm.prank(VERIFIER_ACTOR);
        stateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode("liveness.dep-or-subj.form", s)),
                reasonURI: "liveness:dep-or-subj-form"
            }),
            keccak256(abi.encode("liveness.dep-or-subj.chal", s)),
            "liveness:dep-or-subj-chal"
        );
    }

    function testTimeoutAndDirectFreezeSucceedUnderDependencyLossAndInactiveObjectSubject() public {
        // (a) Ancestor dependency loss (obj.hasDependencies == true + broken ancestor).
        (, uint256 ancestorStateId) =
            _createChallengeableState(requestPackageId, keccak256("liveness.dep.ancestor"));
        uint256 ancestorEvId = kernel.getRecognisedStateReference(ancestorStateId).evidenceReceiptId;
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(ancestorStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        AVACoreTypes.SourceOccurrence[] memory deps = new AVACoreTypes.SourceOccurrence[](1);
        deps[0] = AVACoreTypes.SourceOccurrence(
            ancestorStateId, kernel.getRecognisedStateReference(ancestorStateId).lastTransitionId
        );

        (uint256 timeoutDepObjId, uint256 timeoutDepStateId) = _createOwnedOrDependentChallengeableState(
            requestPackageId, SOURCE_ACTOR, _authority(ROLE_SOURCE), deps, keccak256("liveness.dep.timeout")
        );
        (uint256 directDepObjId, uint256 directDepStateId) = _createOwnedOrDependentChallengeableState(
            requestPackageId, SOURCE_ACTOR, _authority(ROLE_SOURCE), deps, keccak256("liveness.dep.direct")
        );

        uint64 depDeadline = uint64(block.timestamp + 1 hours);
        requestVm.prank(WORKFLOW_CONFIGURATOR);
        livenessGuard.setDeadline(
            timeoutDepStateId, depDeadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        require(kernel.DEPENDENCIES().dependenciesCurrent(timeoutDepObjId), "timeout dep initially current");
        require(kernel.DEPENDENCIES().dependenciesCurrent(directDepObjId), "direct dep initially current");

        // Break the ancestor by revoking its backing evidence.
        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            ancestorEvId,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("liveness.dep.ancestor.revoked"),
            "liveness:dep-ancestor-revoked"
        );
        require(!kernel.DEPENDENCIES().dependenciesCurrent(timeoutDepObjId), "timeout dep must be broken");
        require(!kernel.DEPENDENCIES().dependenciesCurrent(directDepObjId), "direct dep must be broken");

        // Vesting remains blocked on both states; direct freeze succeeds while unfreeze stays blocked.
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, timeoutDepObjId));
        kernel.vestRecognisedState(_transitionInput(timeoutDepStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, directDepObjId));
        kernel.vestRecognisedState(_transitionInput(directDepStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(directDepStateId, AVACoreTypes.RecognisedStateStatus.Frozen));
        require(
            kernel.getRecognisedStateReference(directDepStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "direct freeze must succeed under dependency loss"
        );

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, directDepObjId));
        kernel.transitionRecognisedState(
            _transitionInput(directDepStateId, AVACoreTypes.RecognisedStateStatus.Challengeable)
        );

        // After deadline, keeper timeout freeze also succeeds under dependency loss.
        requestVm.warp(depDeadline + 1);
        bytes32 depCommit = keeperGateway.computeTransitionCommitment(timeoutDepStateId);
        requestVm.prank(EXTERNAL_KEEPER);
        keeperGateway.triggerTimeoutTransition(timeoutDepStateId, depCommit, keccak256("liveness.dep.freeze"));
        require(
            kernel.getRecognisedStateReference(timeoutDepStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "keeper timeout freeze must succeed under dependency loss"
        );

        // (b) Deactivated object subject (distinct from verifier and keeper gateway subjects).
        address deadObjOwner = address(0xD3AD01);
        bytes32 deadObjSubject = keccak256("ava.test.liveness.subject.dead-obj.v1");
        identityRegistry.assignSubject(deadObjOwner, APP, ROLE_SOURCE, deadObjSubject, "liveness:dead-obj-owner");

        AVACoreTypes.SourceOccurrence[] memory noDeps = new AVACoreTypes.SourceOccurrence[](0);
        (, uint256 timeoutSubjStateId) = _createOwnedOrDependentChallengeableState(
            requestPackageId, deadObjOwner, deadObjSubject, noDeps, keccak256("liveness.subj.timeout")
        );
        (, uint256 directSubjStateId) = _createOwnedOrDependentChallengeableState(
            requestPackageId, deadObjOwner, deadObjSubject, noDeps, keccak256("liveness.subj.direct")
        );

        uint64 subjDeadline = depDeadline + 1 hours + 1;
        requestVm.prank(WORKFLOW_CONFIGURATOR);
        livenessGuard.setDeadline(
            timeoutSubjStateId,
            subjDeadline,
            AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry,
            bytes32(0),
            bytes32(0)
        );

        identityRegistry.deactivateSubject(deadObjSubject);

        bytes memory expectedDeadSubj =
            abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(deadObjSubject));
        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(expectedDeadSubj);
        kernel.vestRecognisedState(_transitionInput(timeoutSubjStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(expectedDeadSubj);
        kernel.vestRecognisedState(_transitionInput(directSubjStateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(VERIFIER_ACTOR);
        kernel.transitionRecognisedState(_transitionInput(directSubjStateId, AVACoreTypes.RecognisedStateStatus.Frozen));
        require(
            kernel.getRecognisedStateReference(directSubjStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "direct freeze must succeed under deactivated object subject"
        );

        requestVm.prank(VERIFIER_ACTOR);
        lvm.expectRevert(expectedDeadSubj);
        kernel.transitionRecognisedState(
            _transitionInput(directSubjStateId, AVACoreTypes.RecognisedStateStatus.Challengeable)
        );

        requestVm.warp(subjDeadline + 1);
        bytes32 subjCommit = keeperGateway.computeTransitionCommitment(timeoutSubjStateId);
        requestVm.prank(EXTERNAL_KEEPER);
        keeperGateway.triggerTimeoutTransition(timeoutSubjStateId, subjCommit, keccak256("liveness.subj.freeze"));
        require(
            kernel.getRecognisedStateReference(timeoutSubjStateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "keeper timeout freeze must succeed under deactivated object subject"
        );
    }
}

/// @notice Dynamic requester that hits OOG (invalid()) when probed for open challenges.
contract DynamicOogProbeRequester is RuleModuleIdentity {
    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("mock.dynamic-oog-probe-requester.v1");
    }

    function openChallengeCountByRecognisedState(uint256) external pure returns (uint256) {
        assembly {
            invalid()
        }
    }
}

/// @notice Dynamic requester that does not implement openChallengeCountByRecognisedState.
contract UnsupportedSelectorRequester is RuleModuleIdentity {
    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("mock.unsupported-selector-requester.v1");
    }
}

/// @notice Inner guard whose id == 0 probe reverts empty while returning real counts for nonzero state IDs.
contract EmptyZeroProbeChallengeGuard is IAVATransitionGuard, RuleModuleIdentity {
    mapping(uint256 => uint256) public openCounts;

    function setOpenCount(uint256 recognisedStateId, uint256 count) external {
        openCounts[recognisedStateId] = count;
    }

    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("mock.empty-zero-probe.challenge-guard.v1");
    }

    function validateTransition(
        uint256,
        uint256,
        AVACoreTypes.RecognisedStateStatus,
        AVACoreTypes.RecognisedStateStatus,
        AVACoreTypes.TransitionKind
    ) external pure override {}

    function openChallengeCountByRecognisedState(uint256 recognisedStateId) external view returns (uint256) {
        if (recognisedStateId == 0) {
            assembly {
                revert(0, 0)
            }
        }
        return openCounts[recognisedStateId];
    }
}

/// @notice Inner transition rule whose id == 0 probe reverts empty while returning real counts for nonzero state IDs.
contract EmptyZeroProbeChallengeRule is IAVATransitionRuleModule, RuleModuleIdentity {
    mapping(uint256 => uint256) public openCounts;

    function setOpenCount(uint256 recognisedStateId, uint256 count) external {
        openCounts[recognisedStateId] = count;
    }

    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("mock.empty-zero-probe.challenge-rule.v1");
    }

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata)
        external
        pure
        override
    {}

    function openChallengeCountByRecognisedState(uint256 recognisedStateId) external view returns (uint256) {
        if (recognisedStateId == 0) {
            assembly {
                revert(0, 0)
            }
        }
        return openCounts[recognisedStateId];
    }
}
