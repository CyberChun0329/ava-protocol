// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {IAVARequestPolicy} from "../src/core/interfaces/IAVARequestPolicy.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {AVAExecutionLifecycle, IAVAFencedSplitExecutor} from "../src/extensions/requests/AVAExecutionLifecycle.sol";
import {IAVAExecutionApprovalPolicy} from "../src/extensions/requests/IAVAExecutionApprovalPolicy.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

interface RetainedAllocationRevertVm {
    function expectRevert(bytes calldata data) external;
}

contract RetainedAllocationTestPolicy is IAVAExecutionApprovalPolicy, RuleModuleIdentity {
    error ExecutionApprovalRejected();

    AVARequestAllocation private immutable allocation;
    bool private immutable rejected;

    constructor(AVARequestAllocation allocation_, bool rejected_) {
        allocation = allocation_;
        rejected = rejected_;
    }

    function validateExecutionApproval(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.DecisionContext calldata decision
    ) external view {
        if (rejected) revert ExecutionApprovalRejected();
        require(request.requestAllocation == address(allocation), "execution approval host");
        AVARequestAllocation.RequestRecord memory record = allocation.getRequest(request.requestId);
        require(
            record.approvedAt != 0 && record.allocator == decision.actor && !record.consumed,
            "execution approval record"
        );
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(address(allocation), rejected));
    }
}

contract RetainedAllocationTestExecutor {
    function execute(AVARequestAllocation allocation, uint256 id, bytes32 response, bytes32 parameters) external {
        allocation.consume(id, response, parameters, msg.sender);
        allocation.complete(id, keccak256(abi.encode(id, response, parameters)));
    }
}

contract SplitRetainedAllocationPolicy is IAVAExecutionApprovalPolicy, RuleModuleIdentity {
    AVARequestAllocation private immutable allocation;

    constructor(AVARequestAllocation allocation_) {
        allocation = allocation_;
    }

    function validateExecutionApproval(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.DecisionContext calldata decision
    ) external view {
        require(request.requestAllocation == address(allocation), "execution approval host");
        AVARequestAllocation.RequestRecord memory record = allocation.getRequest(request.requestId);
        require(
            record.approvedAt != 0 && record.allocator == decision.actor && !record.completed && !record.cancelled,
            "split execution approval record"
        );
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode("split-retained", address(allocation)));
    }
}

contract SplitRetainedExecutor is IAVAFencedSplitExecutor {
    AVARequestAllocation public immutable ALLOCATION;
    uint256 public effects;

    constructor(AVARequestAllocation allocation) {
        ALLOCATION = allocation;
    }

    function fencedSplitInterfaceVersion() external pure returns (uint256) {
        return 1;
    }

    function fencedExecutionConfigurationHash() external pure returns (bytes32) {
        return keccak256("split-retained.executor.v1");
    }

    function start(uint256 id, bytes32 response, bytes32 parameters) external returns (uint256) {
        return ALLOCATION.consumeSplit(id, response, parameters, msg.sender);
    }

    function finish(uint256 id, uint256 attempt, bytes calldata data) external {
        ALLOCATION.completeAttempt(id, attempt, data);
    }

    function recover(uint256 id, uint256 recoveryId) external returns (uint256) {
        return ALLOCATION.consumeRecovery(id, recoveryId, msg.sender);
    }

    function report(uint256 id, uint256 attempt, AVAExecutionLifecycle.ReportKind kind, bytes32 receipt)
        external
        returns (uint256)
    {
        return ALLOCATION.reportAttempt(id, attempt, kind, receipt);
    }

    function executeFencedEffect(uint256 id, uint256 attempt, bytes calldata data) external returns (bytes32) {
        require(msg.sender == address(ALLOCATION.EXECUTION()), "fixed execution helper");
        effects += abi.decode(data, (uint256));
        return keccak256(abi.encode(id, attempt, effects));
    }
}

contract RetainedAllocationTest is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("retained-allocation.test.app");
    bytes32 private constant RESPONSE = keccak256("retained-allocation.test.response");
    bytes32 private constant PARAMETERS = keccak256("retained-allocation.test.parameters");
    bytes32 private constant BURDEN = keccak256("retained-allocation.test.burden");
    bytes32 private constant OBJECT = keccak256("retained-allocation.test.object");
    bytes32 private constant EXECUTION_APPROVAL = keccak256("ava.extension.request.execution-approval.v1");
    PermissiveApplicationModule private application;
    RetainedAllocationTestExecutor private executor;

    function setUp() public {
        application = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, application, OBJECT);
        executor = new RetainedAllocationTestExecutor();
    }

    function testOptedInApprovalSurvivesAllocationPermissionRevocation() public {
        _installExecutionApproval(false);
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, false);

        executor.execute(requestAllocation, id, RESPONSE, PARAMETERS);

        AVARequestAllocation.RequestRecord memory record = requestAllocation.getRequest(id);
        require(record.consumed && record.completed, "retained approval did not execute");
        require(record.allocator == ALLOCATOR_ACTOR, "original allocator changed");
    }

    function testRetainedApprovalSurvivesOriginalAllocatorSubjectDeactivation() public {
        _installExecutionApproval(false);
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);
        bytes32 originalAuthority = _authority(ROLE_ALLOCATOR);
        identityRegistry.deactivateSubject(originalAuthority);

        executor.execute(requestAllocation, id, RESPONSE, PARAMETERS);

        AVARequestAllocation.RequestRecord memory record = requestAllocation.getRequest(id);
        require(record.consumed && record.completed, "deactivated allocator lost retained approval");
        require(
            record.allocator == ALLOCATOR_ACTOR && record.allocatorAuthorityId == originalAuthority,
            "original allocator identity changed"
        );
    }

    function testRetainedApprovalDoesNotAuthoriseNewApproval() public {
        _installExecutionApproval(false);
        uint256 approvedId = _createRequest(_input(PARAMETERS));
        _approveRequest(approvedId);
        uint256 pendingId = _createRequest(_input(keccak256("retained-allocation.new-parameters")));
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, false);

        _expectRevokedAllocator();
        _approveRequest(pendingId);

        require(requestAllocation.getRequest(pendingId).allocator == address(0), "new approval escaped revocation");
    }

    function testAbsentCapabilityKeepsCurrentAllocatorAuthorityRequired() public {
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, false);

        _expectRevokedAllocator();
        executor.execute(requestAllocation, id, RESPONSE, PARAMETERS);

        require(!requestAllocation.getRequest(id).consumed, "request without capability executed");
    }

    function testExecutionApprovalFailureDoesNotFallBackToCurrentAuthority() public {
        _installExecutionApproval(true);
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);

        requestVm.expectRevert(RetainedAllocationTestPolicy.ExecutionApprovalRejected.selector);
        executor.execute(requestAllocation, id, RESPONSE, PARAMETERS);

        require(!requestAllocation.getRequest(id).consumed, "rejected execution approval consumed");
    }

    function testExecutionApprovalPolicyDoesNotGateCreationOrApproval() public {
        _installExecutionApproval(true);
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);

        AVARequestAllocation.RequestRecord memory record = requestAllocation.getRequest(id);
        require(record.creator == SOURCE_ACTOR && record.allocator == ALLOCATOR_ACTOR, "approval callback leaked");
        require(record.approvedAt != 0 && !record.consumed, "approval missing");
    }

    function testHistoricalCapabilitySurvivesReceivingPackageSupersession() public {
        _installExecutionApproval(false);
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);
        requestPackageId = _registerRequestPackage(application, 3);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, false);

        executor.execute(requestAllocation, id, RESPONSE, PARAMETERS);

        require(requestAllocation.getRequest(id).completed, "historical capability was replaced");
    }

    function testNewPackageCapabilityDoesNotReviveOldApproval() public {
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);
        _installExecutionApproval(false);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, false);

        _expectRevokedAllocator();
        executor.execute(requestAllocation, id, RESPONSE, PARAMETERS);

        require(!requestAllocation.getRequest(id).consumed, "new package retroactively changed old approval");
    }

    function testRetainedApprovalStillRequiresLiveSourceWitness() public {
        _installExecutionApproval(false);
        uint256 id = _createRequest(_input(PARAMETERS));
        _approveRequest(id);
        identityRegistry.deactivateSubject(_authority(ROLE_SOURCE));

        requestVm.expectRevert();
        executor.execute(requestAllocation, id, RESPONSE, PARAMETERS);

        require(!requestAllocation.getRequest(id).consumed, "inactive source witness executed");
    }

    function testSplitRetainedApprovalCompletesAndRecoversAfterAllocatorRevocation() public {
        AVACoreRulePackageRegistry.ModuleBinding[] memory core = _coreBindings(application);
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings =
            new AVACoreRulePackageRegistry.ModuleBinding[](core.length + 1);
        for (uint256 i; i < core.length; ++i) bindings[i] = core[i];
        bindings[core.length] =
            _coreBinding(EXECUTION_APPROVAL, address(new SplitRetainedAllocationPolicy(requestAllocation)));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "test:split-retained-allocation"
            ),
            requestPackageId,
            bindings
        );

        SplitRetainedExecutor splitExec = new SplitRetainedExecutor(requestAllocation);
        bytes32 splitConfigHash = splitExec.fencedExecutionConfigurationHash();
        bytes memory data1 = abi.encode(uint256(7));
        bytes32 p1 = keccak256(data1);
        AVARequestAllocation.RequestInput memory in1;
        in1.executor = address(splitExec);
        in1.responseClass = RESPONSE;
        in1.parametersHash = p1;
        in1.burdenHash = BURDEN;
        in1.validUntil = uint64(block.timestamp + 1 days);
        in1.recognisedStateId = _createRequestState(in1.executor, in1.responseClass, in1.parametersHash, in1.burdenHash, in1.validUntil);
        uint256 id1 = _createRequest(in1);
        requestVm.prank(SOURCE_ACTOR);
        requestAllocation.declareSplitMode(id1, splitConfigHash);
        _approveRequest(id1);

        bytes memory data2 = abi.encode(uint256(5));
        bytes32 p2 = keccak256(data2);
        AVARequestAllocation.RequestInput memory in2;
        in2.executor = address(splitExec);
        in2.responseClass = RESPONSE;
        in2.parametersHash = p2;
        in2.burdenHash = BURDEN;
        in2.validUntil = uint64(block.timestamp + 1 days);
        in2.recognisedStateId = _createRequestState(in2.executor, in2.responseClass, in2.parametersHash, in2.burdenHash, in2.validUntil);
        uint256 id2 = _createRequest(in2);
        requestVm.prank(SOURCE_ACTOR);
        requestAllocation.declareSplitMode(id2, splitConfigHash);
        _approveRequest(id2);

        // Revoke new approval rights before consumption. The existing approval still governs both steps of this execution.
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, false);

        uint256 attempt1 = splitExec.start(id1, RESPONSE, p1);
        splitExec.finish(id1, attempt1, data1);
        require(requestAllocation.getRequest(id1).completed && splitExec.effects() == 7, "split completeAttempt failed after revocation");

        // Deactivate the original allocator subject before exercising the recovery path.
        identityRegistry.deactivateSubject(_authority(ROLE_ALLOCATOR));
        uint256 attempt2 = splitExec.start(id2, RESPONSE, p2);
        uint256 reportId = splitExec.report(id2, attempt2, AVAExecutionLifecycle.ReportKind.FailedNoEffect, keccak256("failed.report"));
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, requestAllocation.ACTION_AUTHORISE_RECOVERY(), true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        requestVm.prank(VERIFIER_ACTOR);
        uint256 reviewEvidence = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_VERIFIER,
                subjectId: _authority(ROLE_VERIFIER),
                commitment: keccak256("split.recovery.ev"),
                evidenceTypeHash: keccak256("execution.recovery.review"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_VERIFIER),
                uri: "test:split-recovery"
            })
        );
        requestVm.prank(VERIFIER_ACTOR);
        uint256 recoveryId = requestAllocation.authoriseRecovery(
            AVAExecutionLifecycle.RecoveryInput(
                id2, reportId, reviewEvidence, ROLE_VERIFIER, _authority(ROLE_VERIFIER), keccak256("split.recovery.reason")
            )
        );
        uint256 attempt3 = splitExec.recover(id2, recoveryId);
        splitExec.finish(id2, attempt3, data2);
        require(requestAllocation.getRequest(id2).completed && splitExec.effects() == 12, "split recovery failed after deactivation");
    }

    function _expectRevokedAllocator() private {
        RetainedAllocationRevertVm(address(requestVm)).expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, ALLOCATOR_ACTOR, AVACoreTypes.ACTION_RECORD_ALLOCATION
            )
        );
    }

    function _installExecutionApproval(bool rejected) private {
        AVACoreRulePackageRegistry.ModuleBinding[] memory core = _coreBindings(application);
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings =
            new AVACoreRulePackageRegistry.ModuleBinding[](core.length + 1);
        for (uint256 i; i < core.length; ++i) bindings[i] = core[i];
        bindings[core.length] =
            _coreBinding(EXECUTION_APPROVAL, address(new RetainedAllocationTestPolicy(requestAllocation, rejected)));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "test:retained-allocation"
            ),
            requestPackageId,
            bindings
        );
    }

    function _input(bytes32 parameters) private returns (AVARequestAllocation.RequestInput memory input) {
        input.executor = address(executor);
        input.responseClass = RESPONSE;
        input.parametersHash = parameters;
        input.burdenHash = BURDEN;
        input.validUntil = uint64(block.timestamp + 1 days);
        input.recognisedStateId = _createRequestState(
            input.executor, input.responseClass, input.parametersHash, input.burdenHash, input.validUntil
        );
    }
}
