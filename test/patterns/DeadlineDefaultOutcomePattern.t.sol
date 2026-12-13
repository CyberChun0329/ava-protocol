// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEventTime} from "../../src/core/AVAEventTime.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {IAVATransitionRuleModule} from "../../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVATransitionGuard} from "../../src/core/interfaces/IAVATransitionGuard.sol";
import {IAVAApplicationModule} from "../../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../src/interfaces/IRuleModuleIdentity.sol";
import {AVARequestAllocation} from "../../src/extensions/requests/AVARequestAllocation.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";

/// @notice Vesting requires a time before the deadline. A timeout requires a time after it.
///         Seconds alone cannot resolve either ordering at the cutoff.
contract DeadlineTransitionGuard is IAVATransitionGuard, IAVATransitionRuleModule, RuleModuleIdentity {
    error DeadlineAlreadySet(uint256 stateId);
    error DeadlineNotBeforeCutoff(uint256 stateId, uint256 nowTs, uint64 deadline);
    error TimeoutNotAfterCutoff(uint256 stateId, uint256 nowTs, uint64 deadline);
    error KeeperTransitionForbidden(AVACoreTypes.RecognisedStateStatus fromStatus, AVACoreTypes.RecognisedStateStatus toStatus);
    error NotDeadlineAdmin();

    address public immutable DEADLINE_ADMIN;
    address public immutable TIMEOUT_GATEWAY;
    mapping(uint256 => uint64) public deadlineByState;

    constructor(address deadlineAdmin_, address timeoutGateway_) {
        DEADLINE_ADMIN = deadlineAdmin_;
        TIMEOUT_GATEWAY = timeoutGateway_;
    }

    function setDeadline(uint256 stateId, uint64 deadline) external {
        if (msg.sender != DEADLINE_ADMIN) revert NotDeadlineAdmin();
        if (deadlineByState[stateId] != 0) revert DeadlineAlreadySet(stateId);
        if (deadline <= block.timestamp) revert AVACoreTypes.InvalidState(stateId);
        deadlineByState[stateId] = deadline;
    }

    function validateTransition(
        uint256,
        uint256 recognisedStateId,
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind kind
    ) external view override {
        uint64 deadline = deadlineByState[recognisedStateId];
        if (deadline == 0) return;

        // Equal seconds give Relation.Unknown, so neither outcome is available.
        AVAEventTime.Relation rel = AVAEventTime.compareSeconds(block.timestamp, deadline);

        if (kind == AVACoreTypes.TransitionKind.Vesting) {
            if (rel != AVAEventTime.Relation.Before) {
                revert DeadlineNotBeforeCutoff(recognisedStateId, block.timestamp, deadline);
            }
        } else if (
            fromStatus == AVACoreTypes.RecognisedStateStatus.Challengeable
                && toStatus == AVACoreTypes.RecognisedStateStatus.Frozen
        ) {
            if (rel != AVAEventTime.Relation.After) {
                revert TimeoutNotAfterCutoff(recognisedStateId, block.timestamp, deadline);
            }
        }
    }

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata context)
        external
        view
        override
    {
        if (context.actor == TIMEOUT_GATEWAY) {
            // The gateway may freeze a challengeable state after the deadline. It cannot vest or unfreeze it.
            if (
                context.fromStatus != AVACoreTypes.RecognisedStateStatus.Challengeable
                    || context.toStatus != AVACoreTypes.RecognisedStateStatus.Frozen
                    || context.transitionKind != AVACoreTypes.TransitionKind.Generic
            ) {
                revert KeeperTransitionForbidden(context.fromStatus, context.toStatus);
            }
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(DEADLINE_ADMIN, TIMEOUT_GATEWAY));
    }
}

/// @notice Anyone may call the gateway. Its transition permission and the guard together
///         limit it to the timeout from Challengeable to Frozen.
contract TimeoutKeeperGateway {
    enum DefaultOutcome {
        None,
        TimedOutFrozen
    }

    AVAGovernanceKernel public immutable KERNEL;
    bytes32 public immutable GATEWAY_ROLE;
    bytes32 public immutable GATEWAY_SUBJECT;

    mapping(uint256 => DefaultOutcome) public defaultOutcomeByState;
    mapping(uint256 => address) public keeperByState;

    event TimeoutDefaultTriggered(uint256 indexed recognisedStateId, address indexed keeper, uint256 transitionId);

    constructor(AVAGovernanceKernel kernel_, bytes32 gatewayRole_, bytes32 gatewaySubject_) {
        KERNEL = kernel_;
        GATEWAY_ROLE = gatewayRole_;
        GATEWAY_SUBJECT = gatewaySubject_;
    }

    /// @notice The external caller needs no Core identity or permissions.
    function triggerTimeout(uint256 recognisedStateId, bytes32 reasonHash) external returns (uint256 transitionId) {
        transitionId = KERNEL.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: recognisedStateId,
                roleKey: GATEWAY_ROLE,
                authorityId: GATEWAY_SUBJECT,
                toStatus: AVACoreTypes.RecognisedStateStatus.Frozen,
                reasonHash: reasonHash,
                reasonURI: "pattern5:timeout-default-frozen"
            })
        );
        defaultOutcomeByState[recognisedStateId] = DefaultOutcome.TimedOutFrozen;
        keeperByState[recognisedStateId] = msg.sender;
        emit TimeoutDefaultTriggered(recognisedStateId, msg.sender, transitionId);
    }

    /// @notice Test whether the transition permission alone lets the gateway vest a state.
    function attemptForgeVesting(uint256 recognisedStateId) external {
        KERNEL.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: recognisedStateId,
                roleKey: GATEWAY_ROLE,
                authorityId: GATEWAY_SUBJECT,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("forged.vest"),
                reasonURI: "pattern5:forged-vest"
            })
        );
    }
}

contract DeadlineExecutor {
    uint256 public executions;

    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 response, bytes32 params) external {
        allocation.consume(requestId, response, params, msg.sender);
        ++executions;
        allocation.complete(requestId, keccak256(abi.encode("pattern5.effect", requestId, executions)));
    }
}

interface DeadlineVm {
    function expectRevert(bytes calldata revertData) external;
}

/// @notice Vesting, timeouts and request expiry at the deadline.
contract DeadlineDefaultOutcomePatternTest is RequestAllocationFixture {
    DeadlineVm private constant dvm = DeadlineVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.pattern.deadline-default.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.pattern.deadline.object.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.pattern.deadline.response.v1");
    bytes32 private constant PARAMETERS = keccak256("ava.pattern.deadline.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.pattern.deadline.burden.v1");
    bytes32 private constant ROLE_TIMEOUT_GATEWAY = keccak256("ava.pattern.deadline.role.timeout-gateway.v1");
    bytes32 private constant SUBJECT_TIMEOUT_GATEWAY = keccak256("ava.pattern.deadline.subject.timeout-gateway.v1");

    // The external keeper has no registered identity or Core permissions.
    address private constant EXTERNAL_KEEPER = address(0x5555);

    TimeoutKeeperGateway private keeperGateway;
    DeadlineTransitionGuard private guard;
    DeadlineExecutor private executor;
    uint256 private salt;

    function setUp() public {
        PermissiveApplicationModule appMod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appMod, OBJECT_TYPE);

        keeperGateway = new TimeoutKeeperGateway(kernel, ROLE_TIMEOUT_GATEWAY, SUBJECT_TIMEOUT_GATEWAY);
        guard = new DeadlineTransitionGuard(address(this), address(keeperGateway));
        executor = new DeadlineExecutor();

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(guard));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "pattern:deadline-v2"
            ),
            requestPackageId,
            bindings
        );
        kernel.bindTransitionGuard(requestPackageId, address(guard));

        // Grant only the transition action. The guard restricts which transition the gateway may request.
        identityRegistry.assignSubject(
            address(keeperGateway), APP, ROLE_TIMEOUT_GATEWAY, SUBJECT_TIMEOUT_GATEWAY, "pattern5:timeout-gateway"
        );
        authorityMatrix.setPermission(APP, ROLE_TIMEOUT_GATEWAY, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
    }

    function _createChallengeableWithDeadline(bytes32 commitment, uint64 deadline)
        private
        returns (uint256 objectId, uint256 stateId)
    {
        uint256 s = ++salt;
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(commitment, s, "ev")),
                evidenceTypeHash: keccak256("pattern5.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern5:ev"
            })
        );
        objectId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern5:obj"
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
                reasonHash: keccak256(abi.encode("pattern5.form", s)),
                reasonURI: "pattern5:form"
            }),
            keccak256(abi.encode("pattern5.chal", s)),
            "pattern5:chal"
        );
        guard.setDeadline(stateId, deadline);
    }

    function testBeforeDeadlineNormalPathSucceedsAndKeeperBlocked() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        uint64 reqExpiry = uint64(block.timestamp + 2 hours);
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry
        );
        (, uint256 stateId) = _createChallengeableWithDeadline(commitment, deadline);

        // Before the deadline the gateway cannot freeze the state.
        requestVm.prank(EXTERNAL_KEEPER);
        dvm.expectRevert(
            abi.encodeWithSelector(
                DeadlineTransitionGuard.TimeoutNotAfterCutoff.selector, stateId, block.timestamp, deadline
            )
        );
        keeperGateway.triggerTimeout(stateId, keccak256("premature.timeout"));

        // The ordinary path can still vest, approve and execute.
        requestVm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry)
        );
        _approveRequest(requestId);
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
        require(requestAllocation.getRequest(requestId).completed, "pre-deadline flow must complete");
    }

    function testSameSecondUnknownOrderingFailsClosedForBothPaths() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (, uint256 stateId) = _createChallengeableWithDeadline(keccak256("pattern5.exact-second"), deadline);

        // Move to the deadline second. The two timestamps alone do not establish an order.
        requestVm.warp(deadline);
        require(
            AVAEventTime.compareSeconds(block.timestamp, deadline) == AVAEventTime.Relation.Unknown,
            "same-second comparison must be Unknown"
        );

        // Both paths require a definite order.
        requestVm.prank(VERIFIER_ACTOR);
        dvm.expectRevert(
            abi.encodeWithSelector(DeadlineTransitionGuard.DeadlineNotBeforeCutoff.selector, stateId, deadline, deadline)
        );
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        requestVm.prank(EXTERNAL_KEEPER);
        dvm.expectRevert(
            abi.encodeWithSelector(DeadlineTransitionGuard.TimeoutNotAfterCutoff.selector, stateId, deadline, deadline)
        );
        keeperGateway.triggerTimeout(stateId, keccak256("ambiguous.second.timeout"));

        // A verified shared timeline can order two points in the same second.
        bytes32 verifiedTimeline = keccak256("pattern5.verified-timeline.v1");
        AVAEventTime.Point memory actionPt = AVAEventTime.Point(deadline, 1, verifiedTimeline);
        AVAEventTime.Point memory cutoffPt = AVAEventTime.Point(deadline, 2, verifiedTimeline);
        require(
            AVAEventTime.comparePoints(actionPt, cutoffPt) == AVAEventTime.Relation.Before,
            "shared verified timeline resolves same-second ordering"
        );
        AVAEventTime.Point memory unverifiedPt = AVAEventTime.Point(deadline, 1, bytes32(0));
        require(
            AVAEventTime.comparePoints(unverifiedPt, cutoffPt) == AVAEventTime.Relation.Unknown,
            "unverified timeline stays Unknown fail-closed"
        );
    }

    function testAfterDeadlineNormalPathRejectedAndZeroAuthorityKeeperTriggersTimeoutWithoutForgingRecognition() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        (uint256 objectId, uint256 stateId) = _createChallengeableWithDeadline(keccak256("pattern5.expired"), deadline);

        // Check that the external keeper has no Core authority.
        require(!identityRegistry.hasRole(EXTERNAL_KEEPER, APP, ROLE_VERIFIER), "keeper has no verifier role");
        require(!identityRegistry.hasRole(EXTERNAL_KEEPER, APP, ROLE_SOURCE), "keeper has no source role");
        require(!identityRegistry.hasRole(EXTERNAL_KEEPER, APP, ROLE_ALLOCATOR), "keeper has no allocator role");

        // Advance beyond the cutoff.
        requestVm.warp(deadline + 1);
        require(
            AVAEventTime.compareSeconds(block.timestamp, deadline) == AVAEventTime.Relation.After,
            "must be strictly After"
        );

        // The guard now blocks vesting.
        requestVm.prank(VERIFIER_ACTOR);
        dvm.expectRevert(
            abi.encodeWithSelector(
                DeadlineTransitionGuard.DeadlineNotBeforeCutoff.selector, stateId, deadline + 1, deadline
            )
        );
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));

        // The keeper cannot create a recognised state and the gateway cannot vest one.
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
                reasonURI: "pattern5:forged"
            })
        );
        requestVm.prank(EXTERNAL_KEEPER);
        requestVm.expectRevert();
        keeperGateway.attemptForgeVesting(stateId);

        // The keeper can trigger the prescribed freeze through the gateway.
        requestVm.prank(EXTERNAL_KEEPER);
        uint256 timeoutTxId = keeperGateway.triggerTimeout(stateId, keccak256("pattern5.sla-expired"));
        require(timeoutTxId != 0, "timeout transition recorded");
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "state must be Frozen"
        );
        require(
            keeperGateway.defaultOutcomeByState(stateId) == TimeoutKeeperGateway.DefaultOutcome.TimedOutFrozen,
            "default outcome recorded"
        );
        require(keeperGateway.keeperByState(stateId) == EXTERNAL_KEEPER, "keeper provenance recorded");
    }

    function testExpiredRequestValidUntilFailsClosedAtApproveAndExecute() public {
        uint64 reqExpiry = uint64(block.timestamp + 30 minutes);
        uint256 stateId = _createRequestState(address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry);
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry)
        );

        // Request expiry is exclusive. At validUntil the request has already expired.
        requestVm.warp(reqExpiry);
        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        requestAllocation.approve(requestId, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR));

        // Prior approval does not extend the execution window.
        requestVm.warp(reqExpiry - 10);
        _approveRequest(requestId);
        requestVm.warp(reqExpiry);
        requestVm.expectRevert();
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
    }
}
