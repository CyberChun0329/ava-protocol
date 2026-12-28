// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVARequestAllocation} from "../../src/extensions/requests/AVARequestAllocation.sol";
import {AVAExecutionLifecycle} from "../../src/extensions/requests/AVAExecutionLifecycle.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {FencedLocalEffect} from "../ExecutionRecovery.t.sol";

/// @notice Stateful split-execution & recovery handler enforcing fencing, freeze permanence, and single-effect bounds.
contract ExecutionLifecycleHandler is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("exec.lifecycle.invariant.app");
    bytes32 private constant RESPONSE = keccak256("exec.lifecycle.invariant.response");
    bytes32 private constant BURDEN = keccak256("exec.lifecycle.invariant.burden");
    bytes32 private constant REVIEW_ROLE = keccak256("exec.lifecycle.invariant.reviewer");
    address private constant REVIEWER = address(0xE1);
    uint256 private constant MAX_REQUESTS = 4;

    FencedLocalEffect private executor;
    uint256[] private requestIds;
    mapping(uint256 => bytes) private rawParams;
    mapping(uint256 => bool) private everCompleted;
    mapping(uint256 => bool) private everFrozen;
    uint256 private completedCount;
    uint256 private nonce;
    bool public invalidSuccess;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("exec.lifecycle.object"));
        executor = new FencedLocalEffect(requestAllocation);
        identityRegistry.assignSubject(REVIEWER, APP, REVIEW_ROLE, _authority(REVIEW_ROLE), "test:reviewer");
        authorityMatrix.setPermission(APP, REVIEW_ROLE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, REVIEW_ROLE, requestAllocation.ACTION_AUTHORISE_RECOVERY(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        authorityMatrix.setPermission(APP, REVIEW_ROLE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        createSplitRequest();
        createSplitRequest();
    }

    function createSplitRequest() public {
        if (requestIds.length >= MAX_REQUESTS) return;
        // Store exact parameters matching parametersHash for fenced completion.
        bytes memory data = abi.encode(uint256(1), ++nonce);
        bytes32 pHash = keccak256(data);
        uint64 expiry = uint64(block.timestamp + 7 days);
        uint256 stateId = _createRequestState(address(executor), RESPONSE, pHash, BURDEN, expiry);
        uint256 id = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE, pHash, BURDEN, expiry)
        );
        bytes32 cfg = executor.fencedExecutionConfigurationHash();
        requestVm.prank(SOURCE_ACTOR);
        requestAllocation.declareSplitMode(id, cfg);
        _approveRequest(id);
        requestIds.push(id);
        rawParams[id] = data;
    }

    function startSplit(uint256 seed) public {
        uint256 id = requestIds[seed % requestIds.length];
        bytes32 pHash = keccak256(rawParams[id]);
        requestVm.prank(SOURCE_ACTOR);
        (bool ok,) = address(executor).call(abi.encodeCall(FencedLocalEffect.start, (id, RESPONSE, pHash)));
        if (ok && (everCompleted[id] || everFrozen[id])) invalidSuccess = true;
    }

    function reportAttempt(uint256 seed, uint8 kindRaw) public {
        uint256 id = requestIds[seed % requestIds.length];
        AVAExecutionLifecycle.Declaration memory decl = requestAllocation.EXECUTION().getDeclaration(id);
        if (decl.latestAttemptId == 0) return;
        AVAExecutionLifecycle.ReportKind kind = AVAExecutionLifecycle.ReportKind((kindRaw % 4) + 1);
        bytes32 receipt = keccak256(abi.encode("report", id, decl.latestAttemptId, ++nonce));
        (bool ok,) = address(executor)
            .call(abi.encodeCall(FencedLocalEffect.report, (id, decl.latestAttemptId, kind, receipt)));
        if (ok) {
            AVAExecutionLifecycle.Declaration memory afterDecl = requestAllocation.EXECUTION().getDeclaration(id);
            if (afterDecl.frozen) everFrozen[id] = true;
        }
    }

    function authoriseRecovery(uint256 seed) public {
        uint256 id = requestIds[seed % requestIds.length];
        AVAExecutionLifecycle.Declaration memory decl = requestAllocation.EXECUTION().getDeclaration(id);
        if (decl.latestReportId == 0) return;
        requestVm.prank(REVIEWER);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: REVIEW_ROLE,
                subjectId: _authority(REVIEW_ROLE),
                commitment: keccak256(abi.encode("recovery.ev", id, ++nonce)),
                evidenceTypeHash: keccak256("recovery.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(REVIEW_ROLE),
                uri: "test:recovery-ev"
            })
        );
        requestVm.prank(REVIEWER);
        (bool ok,) = address(requestAllocation)
            .call(
                abi.encodeCall(
                    AVARequestAllocation.authoriseRecovery,
                    (
                        AVAExecutionLifecycle.RecoveryInput({
                            requestId: id,
                            expectedReportId: decl.latestReportId,
                            decisionEvidenceId: evId,
                            roleKey: REVIEW_ROLE,
                            authorityId: _authority(REVIEW_ROLE),
                            reasonHash: keccak256(abi.encode("recovery.reason", id, nonce))
                        })
                    )
                )
            );
        if (ok && (everCompleted[id] || everFrozen[id])) invalidSuccess = true;
    }

    function consumeRecovery(uint256 seed) public {
        uint256 id = requestIds[seed % requestIds.length];
        AVAExecutionLifecycle.Declaration memory decl = requestAllocation.EXECUTION().getDeclaration(id);
        if (decl.latestRecoveryId == 0) return;
        requestVm.prank(SOURCE_ACTOR);
        (bool ok,) = address(executor).call(abi.encodeCall(FencedLocalEffect.recover, (id, decl.latestRecoveryId)));
        if (ok && (everCompleted[id] || everFrozen[id])) invalidSuccess = true;
    }

    function completeAttempt(uint256 seed) public {
        uint256 id = requestIds[seed % requestIds.length];
        AVAExecutionLifecycle.Declaration memory decl = requestAllocation.EXECUTION().getDeclaration(id);
        if (decl.liveAttemptId == 0) return;
        bool wasCompleted = everCompleted[id];
        bool wasFrozen = everFrozen[id];
        (bool ok,) = address(executor)
            .call(abi.encodeCall(FencedLocalEffect.finish, (id, decl.liveAttemptId, rawParams[id])));
        if (ok) {
            if (wasCompleted || wasFrozen) invalidSuccess = true;
            everCompleted[id] = true;
            ++completedCount;
        }
    }

    function toggleExecutorFailure(bool shouldFail) public {
        executor.configure(executor.fencedExecutionConfigurationHash(), shouldFail);
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "forbidden split-execution transition succeeded");
        require(executor.effects() == completedCount, "fenced effect count diverged from completed requests");
        AVAExecutionLifecycle exec = requestAllocation.EXECUTION();
        for (uint256 i; i < requestIds.length; ++i) {
            uint256 id = requestIds[i];
            AVAExecutionLifecycle.Declaration memory decl = exec.getDeclaration(id);
            AVARequestAllocation.RequestRecord memory req = requestAllocation.getRequest(id);
            require(req.completed == decl.completed, "request completion diverged from lifecycle");
            require(req.completed == everCompleted[id], "request completion regressed");
            require(req.consumed == (decl.latestAttemptId != 0), "request consumed diverged from attempts");
            require(req.input.executor == decl.executor, "request executor diverged from lifecycle");
            require(req.input.parametersHash == decl.parametersHash, "request parametersHash diverged");
            require(req.input.parametersHash == keccak256(rawParams[id]), "stored parametersHash mismatch");
            if (everCompleted[id]) {
                require(decl.completed, "completion flag regressed");
                require(decl.liveAttemptId == 0, "completed request still has live attempt");
                require(req.effectHash != bytes32(0), "completed request missing effectHash");
            }
            if (everFrozen[id]) {
                require(decl.frozen, "frozen flag regressed");
                require(decl.liveAttemptId == 0, "frozen request still has live attempt");
            }
            uint256 completedAttempts;
            bytes32 completedEffectHash;
            uint256 attemptId = decl.latestAttemptId;
            while (attemptId != 0) {
                AVAExecutionLifecycle.Attempt memory attempt = exec.getAttempt(attemptId);
                require(!(attempt.retired && attempt.completed), "attempt both retired and completed");
                if (attempt.completed) {
                    ++completedAttempts;
                    completedEffectHash = attempt.effectHash;
                }
                attemptId = attempt.previousAttemptId;
            }
            require(completedAttempts <= 1, "multiple completed attempts for request");
            require(completedAttempts == (decl.completed ? 1 : 0), "completed attempt count diverged");
            if (completedAttempts == 1) {
                require(req.effectHash == completedEffectHash, "request effectHash diverged from attempt");
            }
        }
    }
}

contract ExecutionLifecycleInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    ExecutionLifecycleHandler private handler;

    function setUp() public {
        handler = new ExecutionLifecycleHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](7);
        selectors[0] = ExecutionLifecycleHandler.createSplitRequest.selector;
        selectors[1] = ExecutionLifecycleHandler.startSplit.selector;
        selectors[2] = ExecutionLifecycleHandler.reportAttempt.selector;
        selectors[3] = ExecutionLifecycleHandler.authoriseRecovery.selector;
        selectors[4] = ExecutionLifecycleHandler.consumeRecovery.selector;
        selectors[5] = ExecutionLifecycleHandler.completeAttempt.selector;
        selectors[6] = ExecutionLifecycleHandler.toggleExecutorFailure.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantExecutionLifecycleAndFencing() public view {
        handler.assertInvariants();
    }
}
