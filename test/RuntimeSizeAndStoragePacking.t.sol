// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVAAuthorityMatrix} from "../src/core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACorrectionRegistry} from "../src/core/AVACorrectionRegistry.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {AVAWorkflowPolicyRouter} from "../src/core/AVAWorkflowPolicyRouter.sol";
import {IAVACorrectionReview} from "../src/core/interfaces/IAVACorrectionReview.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {AVARequestSupport} from "../src/extensions/requests/AVARequestSupport.sol";
import {AVADecisionRegistry} from "../src/extensions/decisions/AVADecisionRegistry.sol";
import {AVADecisionWitnessValidation} from "../src/extensions/decisions/AVADecisionWitnessValidation.sol";
import {AVARecognitionDependencies} from "../src/core/AVARecognitionDependencies.sol";
import {AVAHierarchicalDelegation} from "../src/extensions/delegation/AVAHierarchicalDelegation.sol";
import {AVAHierarchicalDelegatedAccount} from "../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol";
import {AVACrossKernelAnchor} from "../src/extensions/crosskernel/AVACrossKernelAnchor.sol";
import {AVACrossKernelEvidencePolicy} from "../src/extensions/crosskernel/AVACrossKernelEvidencePolicy.sol";
import {AVALivenessGuard} from "../src/extensions/liveness/AVALivenessGuard.sol";
import {AVALeasePolicy} from "../src/extensions/liveness/AVALeasePolicy.sol";
import {AVAKeeperGateway} from "../src/extensions/liveness/AVAKeeperGateway.sol";
import {AVANoticeObligationExtension} from "../src/extensions/commitment/AVANoticeObligationExtension.sol";
import {AVADispatchTrackGuard} from "../src/extensions/commitment/AVADispatchTrackGuard.sol";
import {AVABatchCommitmentExtension} from "../src/extensions/commitment/AVABatchCommitmentExtension.sol";
import {IAVADecisionPolicy} from "../src/core/interfaces/IAVADecisionPolicy.sol";
import {IAVARequestPolicy} from "../src/core/interfaces/IAVARequestPolicy.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";
import {RecognitionDependenciesFixture} from "./RecognitionDependencies.t.sol";

contract PackingExecutorFixture {
    function run(AVARequestAllocation requests, uint256 id, bytes32 response, bytes32 parameters, bytes32 effect)
        external
    {
        requests.consume(id, response, parameters, msg.sender);
        requests.complete(id, effect);
    }
}

contract RuntimeSizeAndStoragePackingTest is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("packing.runtime.packing.app");
    bytes32 private constant RESPONSE = keccak256("packing.response");
    bytes32 private constant PARAMETERS = keccak256("packing.parameters");
    bytes32 private constant BURDEN = keccak256("packing.burden");
    bytes32 private constant EFFECT = keccak256("packing.effect");
    bytes32 private constant FILE_REASON = keccak256("packing.file.reason");
    bytes32 private constant RESOLVE_REASON = keccak256("packing.resolve.reason");
    bytes32 private constant ROLE_CHALLENGER = keccak256("packing.role.challenger");
    bytes32 private constant ROLE_RESOLVER = keccak256("packing.role.resolver");
    address private constant CHALLENGER_ACTOR = address(0x301);
    address private constant RESOLVER_ACTOR = address(0x302);
    address private constant TRIGGER_ACTOR = address(0x303);

    AVADecisionRegistry private registry;
    PackingExecutorFixture private executor;

    function setUp() public {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("packing.object"));
        registry = new AVADecisionRegistry(kernel, requestAllocation);
        executor = new PackingExecutorFixture();
        identityRegistry.assignSubject(
            CHALLENGER_ACTOR, APP, ROLE_CHALLENGER, keccak256("packing.challenger.subject"), "test:challenger"
        );
        identityRegistry.assignSubject(
            RESOLVER_ACTOR, APP, ROLE_RESOLVER, keccak256("packing.resolver.subject"), "test:resolver"
        );
        authorityMatrix.setPermission(APP, ROLE_CHALLENGER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_CHALLENGER, requestAllocation.ACTION_FILE_REQUEST_CHALLENGE(), true);
        authorityMatrix.setPermission(APP, ROLE_RESOLVER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_RESOLVER, requestAllocation.ACTION_RESOLVE_REQUEST_CHALLENGE(), true);
    }

    /// @notice Reserve 1 KiB below the EIP-170 runtime limit and 4 KiB below the EIP-3860 initcode limit
    ///         across every tight or modified Core contract and primary allocation/decision extension.
    function testAllTightContractsPreserveOneKiBRuntimeHeadroom() public view {
        _assertHeadroom(address(requestAllocation), type(AVARequestAllocation).creationCode.length, 1, "AVARequestAllocation");
        _assertHeadroom(address(registry), type(AVADecisionRegistry).creationCode.length, 2, "AVADecisionRegistry");
        _assertHeadroom(address(kernel), type(AVAGovernanceKernel).creationCode.length, 6, "AVAGovernanceKernel");
        _assertHeadroom(
            address(evidenceRegistry), type(AVAEvidenceRegistry).creationCode.length, 4, "AVAEvidenceRegistry"
        );
        _assertHeadroom(
            address(packageRegistry),
            type(AVACoreRulePackageRegistry).creationCode.length,
            2,
            "AVACoreRulePackageRegistry"
        );
        _assertHeadroom(
            address(kernel.CORRECTIONS()), type(AVACorrectionRegistry).creationCode.length, 1, "AVACorrectionRegistry"
        );
        _assertHeadroom(
            address(kernel.DEPENDENCIES()),
            type(AVARecognitionDependencies).creationCode.length,
            3,
            "AVARecognitionDependencies"
        );
        _assertHeadroom(
            address(authorityMatrix), type(AVAAuthorityMatrix).creationCode.length, 2, "AVAAuthorityMatrix"
        );
        _assertHeadroom(
            address(kernel.POLICY_ROUTER()),
            type(AVAWorkflowPolicyRouter).creationCode.length,
            3,
            "AVAWorkflowPolicyRouter"
        );
    }

    /// @notice Apply the same limits to optional extensions (delegation, cross-kernel, liveness, and commitment).
    ///         Include constructor arguments in the 45,056-byte initcode budget and allow up to 23,552 bytes of runtime code.
    function testExtensionRuntimeAndInitcodeHeadroom() public {
        AVAHierarchicalDelegation hierarchical = new AVAHierarchicalDelegation(kernel, address(0), address(0));
        _assertHeadroom(
            address(hierarchical), type(AVAHierarchicalDelegation).creationCode.length, 3, "AVAHierarchicalDelegation"
        );

        AVAHierarchicalDelegatedAccount delegatedAccount =
            new AVAHierarchicalDelegatedAccount(address(this), hierarchical);
        _assertHeadroom(
            address(delegatedAccount),
            type(AVAHierarchicalDelegatedAccount).creationCode.length,
            2,
            "AVAHierarchicalDelegatedAccount"
        );

        AVACrossKernelAnchor crossKernelAnchor = new AVACrossKernelAnchor(kernel);
        _assertHeadroom(
            address(crossKernelAnchor), type(AVACrossKernelAnchor).creationCode.length, 1, "AVACrossKernelAnchor"
        );

        AVACrossKernelEvidencePolicy crossKernelPolicy = new AVACrossKernelEvidencePolicy(
            crossKernelAnchor, bytes32(0), false, address(0), address(0), address(0)
        );
        _assertHeadroom(
            address(crossKernelPolicy),
            type(AVACrossKernelEvidencePolicy).creationCode.length,
            6,
            "AVACrossKernelEvidencePolicy"
        );

        AVALivenessGuard livenessGuard = new AVALivenessGuard(kernel, address(0), address(0), address(0), address(0));
        _assertHeadroom(address(livenessGuard), type(AVALivenessGuard).creationCode.length, 5, "AVALivenessGuard");

        AVALeasePolicy leasePolicy = new AVALeasePolicy(authorityMatrix, address(0), address(0));
        _assertHeadroom(address(leasePolicy), type(AVALeasePolicy).creationCode.length, 3, "AVALeasePolicy");

        AVAKeeperGateway keeperGateway = new AVAKeeperGateway(kernel, livenessGuard);
        _assertHeadroom(address(keeperGateway), type(AVAKeeperGateway).creationCode.length, 2, "AVAKeeperGateway");

        AVANoticeObligationExtension noticeExtension = new AVANoticeObligationExtension(
            kernel, authorityMatrix, APP, ROLE_RESOLVER, keccak256("packing.stay")
        );
        _assertHeadroom(
            address(noticeExtension),
            type(AVANoticeObligationExtension).creationCode.length,
            5,
            "AVANoticeObligationExtension"
        );

        AVADispatchTrackGuard dispatchGuard =
            new AVADispatchTrackGuard(authorityMatrix, APP, ROLE_RESOLVER, keccak256("packing.stay"));
        _assertHeadroom(
            address(dispatchGuard), type(AVADispatchTrackGuard).creationCode.length, 4, "AVADispatchTrackGuard"
        );

        AVABatchCommitmentExtension batchCommitment = new AVABatchCommitmentExtension(
            kernel,
            dispatchGuard,
            noticeExtension,
            APP,
            REQUEST_WORKFLOW,
            keccak256("packing.bridge"),
            ROLE_RESOLVER,
            keccak256("packing.stay"),
            keccak256("packing.authorise")
        );
        _assertHeadroom(
            address(batchCommitment),
            type(AVABatchCommitmentExtension).creationCode.length,
            9,
            "AVABatchCommitmentExtension"
        );
    }

    function _assertHeadroom(address deployed, uint256 creationLen, uint256 argWords, string memory label)
        private
        view
    {
        uint256 runtimeSize = deployed.code.length;
        require(runtimeSize > 0 && runtimeSize <= 23_552, string.concat(label, " runtime exceeds 23,552 B"));
        require(creationLen + argWords * 32 <= 45_056, string.concat(label, " initcode exceeds 45,056 B"));
    }

    /// @notice Compare every public field after reading back a packed request and its challenge.
    function testPackedRequestAndChallengePreserveAllPublicFields() public {
        uint64 createdAt = 1_700_000_000;
        uint64 approvedAt = createdAt + 10;
        uint64 executedAt = approvedAt + 20;
        uint64 filedAt = executedAt + 30;
        uint64 resolvedAt = filedAt + 40;
        uint64 expiry = createdAt + 7 days;
        requestVm.warp(createdAt);
        bytes32 commitment = requestAllocation.commitmentFor(APP, address(executor), RESPONSE, PARAMETERS, BURDEN, expiry);
        uint256 stateId = _createStateForCommitment(commitment);
        uint256 sourceTransition = kernel.getRecognisedStateReference(stateId).lastTransitionId;

        requestVm.prank(SOURCE_ACTOR);
        uint256 requestId = requestAllocation.createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE, PARAMETERS, BURDEN, expiry),
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );

        requestVm.warp(approvedAt);
        requestVm.prank(ALLOCATOR_ACTOR);
        requestAllocation.approve(requestId, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR));

        requestVm.warp(executedAt);
        requestVm.prank(TRIGGER_ACTOR);
        executor.run(requestAllocation, requestId, RESPONSE, PARAMETERS, EFFECT);

        AVARequestAllocation.RequestRecord memory rec = requestAllocation.getRequest(requestId);
        require(rec.id == requestId, "request id mismatch");
        require(rec.input.recognisedStateId == stateId, "stateId mismatch");
        require(rec.input.executor == address(executor), "executor mismatch");
        require(rec.input.responseClass == RESPONSE, "responseClass mismatch");
        require(rec.input.parametersHash == PARAMETERS, "parametersHash mismatch");
        require(rec.input.burdenHash == BURDEN, "burdenHash mismatch");
        require(rec.input.validUntil == expiry, "validUntil mismatch");
        require(rec.recognisedStateTransitionId == sourceTransition, "sourceTransition mismatch");
        require(rec.supersedesRequestId == 0, "supersedes mismatch");
        require(rec.appId == APP && rec.workflowKey == REQUEST_WORKFLOW && rec.packageId == requestPackageId, "scope");
        require(rec.creator == SOURCE_ACTOR && rec.creatorRoleKey == ROLE_SOURCE, "creator mismatch");
        require(rec.creatorAuthorityId == _authority(ROLE_SOURCE), "creatorAuthority mismatch");
        require(rec.allocator == ALLOCATOR_ACTOR && rec.allocatorRoleKey == ROLE_ALLOCATOR, "allocator mismatch");
        require(rec.allocatorAuthorityId == _authority(ROLE_ALLOCATOR), "allocatorAuthority mismatch");
        require(rec.triggeredBy == TRIGGER_ACTOR, "triggeredBy mismatch");
        require(!rec.cancelled && rec.consumed && rec.completed, "lifecycle flags mismatch");
        require(rec.effectHash == EFFECT, "effectHash mismatch");
        require(rec.createdAt == createdAt && rec.approvedAt == approvedAt, "create/approve timestamps");
        require(rec.consumedAt == executedAt && rec.completedAt == executedAt, "consume/complete timestamps");

        // Check the stored filing and resolution fields for an effect challenge.
        uint256 filingEvidence = _registerEvidence(CHALLENGER_ACTOR, ROLE_CHALLENGER, keccak256("packing.filing.ev"));
        requestVm.warp(filedAt);
        requestVm.prank(CHALLENGER_ACTOR);
        uint256 challengeId = requestAllocation.fileRequestChallenge(
            requestId,
            AVARequestAllocation.ChallengeTarget.Effect,
            filingEvidence,
            ROLE_CHALLENGER,
            keccak256("packing.challenger.subject"),
            FILE_REASON
        );

        uint256 decisionEvidence = _registerEvidence(RESOLVER_ACTOR, ROLE_RESOLVER, keccak256("packing.decision.ev"));
        requestVm.warp(resolvedAt);
        requestVm.prank(RESOLVER_ACTOR);
        requestAllocation.resolveRequestChallenge(
            AVARequestAllocation.ResolutionInput({
                challengeId: challengeId,
                expectedPreviousResolutionId: 0,
                roleKey: ROLE_RESOLVER,
                authorityId: keccak256("packing.resolver.subject"),
                decisionEvidenceId: decisionEvidence,
                outcome: AVARequestAllocation.ResolutionOutcome.Residual,
                reasonHash: RESOLVE_REASON,
                remedy: AVARequestAllocation.RemedyTerms(address(0), address(0), 0),
                finding: IAVACorrectionReview.FindingInput(
                    0, 0, keccak256("packing.claim"), keccak256("packing.scope"), keccak256("packing.finding.burden")
                )
            })
        );

        AVARequestAllocation.RequestChallenge memory ch = requestAllocation.getRequestChallenge(challengeId);
        require(ch.id == challengeId && ch.requestId == requestId, "challenge ids mismatch");
        require(ch.target == AVARequestAllocation.ChallengeTarget.Effect, "target mismatch");
        require(ch.challengerSubjectId == keccak256("packing.challenger.subject"), "challengerSubject mismatch");
        require(ch.evidenceId == filingEvidence && ch.decisionEvidenceId == decisionEvidence, "evidence mismatch");
        require(ch.outcome == AVARequestAllocation.ResolutionOutcome.Residual, "outcome mismatch");
        require(ch.reasonHash == RESOLVE_REASON && ch.filingReasonHash == FILE_REASON, "reasons mismatch");
        require(ch.resolutionHash != bytes32(0) && ch.previousResolutionId == 0, "resolution link mismatch");
        require(ch.filedBy == CHALLENGER_ACTOR && ch.resolvedBy == RESOLVER_ACTOR, "actors mismatch");
        require(ch.resolverAuthorityId == keccak256("packing.resolver.subject"), "resolverAuthority mismatch");
        require(ch.filedAt == filedAt && ch.resolvedAt == resolvedAt, "challenge timestamps mismatch");
        require(ch.consumedAtFiling && ch.completedAtFiling && ch.effectHashAtFiling == EFFECT, "filing snapshot");
        require(
            ch.sourceTransitionIdAtFiling == sourceTransition
                && ch.sourceStatusAtFiling == AVACoreTypes.RecognisedStateStatus.Vested,
            "filing source snapshot"
        );
        require(
            ch.consumedAtResolution && ch.completedAtResolution && ch.effectHashAtResolution == EFFECT,
            "resolution snapshot"
        );
        require(
            ch.sourceTransitionIdAtResolution == sourceTransition
                && ch.sourceStatusAtResolution == AVACoreTypes.RecognisedStateStatus.Vested,
            "resolution source snapshot"
        );
    }

    function testRequestsInOnePackageKeepTheirOwnTermsAndWitnesses() public {
        bytes32 otherResponse = keccak256("other response");
        bytes32 otherBurden = keccak256("other burden");
        bytes32[5] memory responses = [RESPONSE, otherResponse, RESPONSE, otherResponse, RESPONSE];
        bytes32[5] memory burdens = [BURDEN, BURDEN, otherBurden, otherBurden, BURDEN];
        uint256[5] memory ids;
        uint256[5] memory states;
        bytes32[5] memory witnesses;
        uint64 expiry = uint64(block.timestamp + 7 days);
        for (uint256 i; i < states.length; ++i) {
            bytes32 params = keccak256(abi.encode(PARAMETERS, i));
            states[i] = _createRequestState(address(executor), responses[i], params, burdens[i], expiry);
        }

        // Bind in reverse so the state and request IDs differ.
        for (uint256 i = ids.length; i > 0;) {
            --i;
            bytes32 params = keccak256(abi.encode(PARAMETERS, i));
            require(requestAllocation.requestIdByRecognisedState(states[i]) == 0, "state already has a request");
            ids[i] = _createRequest(
                AVARequestAllocation.RequestInput(states[i], address(executor), responses[i], params, burdens[i], expiry)
            );
            witnesses[i] = requestAllocation.validateCurrentSupport(ids[i]);
            _approveRequest(ids[i]);
        }

        // Each state still selects its own request after neighbouring requests complete.
        for (uint256 i; i < ids.length; ++i) {
            bytes32 params = keccak256(abi.encode(PARAMETERS, i));
            require(requestAllocation.requestIdByRecognisedState(states[i]) == ids[i], "neighbour changed request");
            require(
                requestAllocation.requestIdByRecognisedState(states[i] + (1 << 64)) == 0, "state ID truncated"
            );
            bytes32 wrong = responses[i] == RESPONSE ? otherResponse : RESPONSE;
            _assertRevert(
                address(executor),
                abi.encodeCall(executor.run, (requestAllocation, ids[i], wrong, params, EFFECT)),
                abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, ids[i])
            );
            executor.run(requestAllocation, ids[i], responses[i], params, EFFECT);
            AVARequestAllocation.RequestRecord memory rec = requestAllocation.getRequest(ids[i]);
            require(rec.input.responseClass == responses[i] && rec.input.burdenHash == burdens[i], "terms changed");
            require(rec.completed && rec.effectHash == EFFECT, "effect missing");
            require(requestAllocation.supportWitnessHash(ids[i]) == witnesses[i], "witness changed");
        }
    }

    function testUnknownPackedIdsAndDirectSupportFilingReject() public {
        _assertRevert(
            address(requestAllocation),
            abi.encodeCall(requestAllocation.getRequest, (0)),
            abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, 0)
        );
        _assertRevert(
            address(requestAllocation),
            abi.encodeCall(requestAllocation.getRequest, (999)),
            abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, 999)
        );
        _assertRevert(
            address(requestAllocation),
            abi.encodeCall(requestAllocation.getRequestChallenge, (0)),
            abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, 0)
        );
        _assertRevert(
            address(requestAllocation),
            abi.encodeCall(requestAllocation.getRequestChallenge, (999)),
            abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, 999)
        );

        AVARequestSupport support = requestAllocation.SUPPORT();
        requestVm.prank(CHALLENGER_ACTOR);
        _assertRevert(
            address(support),
            abi.encodeCall(
                support.validateFiling,
                (
                    AVARequestSupport.FilingValidationInput({
                        requestId: 1,
                        challengeId: 1,
                        target: 0,
                        evidenceId: 1,
                        roleKey: ROLE_CHALLENGER,
                        authorityId: keccak256("packing.challenger.subject"),
                        reasonHash: FILE_REASON,
                        witnessHash: bytes32(uint256(1)),
                        pinnedTransitionId: 1,
                        actor: CHALLENGER_ACTOR
                    })
                )
            ),
            abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 1)
        );
    }

    function _assertRevert(address target, bytes memory callData, bytes memory expectedError) private {
        (bool ok, bytes memory reason) = target.call(callData);
        require(!ok && keccak256(reason) == keccak256(expectedError), "unexpected revert reason");
    }

    function _registerEvidence(address actor, bytes32 roleKey, bytes32 commitment) private returns (uint256) {
        bytes32 subject = roleKey == ROLE_CHALLENGER
            ? keccak256("packing.challenger.subject")
            : keccak256("packing.resolver.subject");
        requestVm.prank(actor);
        return evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: roleKey,
                subjectId: subject,
                commitment: commitment,
                evidenceTypeHash: keccak256("packing.evidence.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: subject,
                uri: "test:packed-evidence"
            })
        );
    }
}

contract BatchDependencyMemoTest is RecognitionDependenciesFixture {
    event log_named_uint(string key, uint256 value);

    function testBatchDependencyMemoisationSlashesSharedChainGasAndEnforcesSoundness() public {
        IAVADecisionPolicy.Request memory input = _input(keccak256("packing.batch.memo.claim"));
        // Build a 16-edge shared chain: c0 <- c1 <- ... <- c16.
        IAVARequestPolicy.WitnessInput[] memory chain = new IAVARequestPolicy.WitnessInput[](17);
        chain[0] = _recognise(
            _registerDependent(new AVACoreTypes.SourceOccurrence[](0), input, keccak256("packing.chain.0")), input
        );
        for (uint256 i = 1; i < 17; ++i) {
            chain[i] = _dependent(chain[i - 1], input, keccak256(abi.encode("packing.chain", i)));
        }

        // Attach 16 distinct witnesses all depending on the shared tip (chain[16]).
        uint256[] memory witnessObjects = new uint256[](16);
        for (uint256 i; i < 16; ++i) {
            IAVARequestPolicy.WitnessInput memory w =
                _dependent(chain[16], input, keccak256(abi.encode("packing.witness", i)));
            witnessObjects[i] = kernel.getRecognisedStateReference(w.recognisedStateId).governedObjectId;
        }

        AVARecognitionDependencies deps = kernel.DEPENDENCIES();
        // Compare sixteen reads with one batch against the same state.
        uint256 g0 = gasleft();
        for (uint256 i; i < 16; ++i) {
            require(deps.dependenciesCurrent(witnessObjects[i]), "individual check failed");
        }
        uint256 individualGas = g0 - gasleft();

        uint256 g1 = gasleft();
        bool[] memory batched = deps.dependenciesCurrentBatch(witnessObjects);
        uint256 batchGas = g1 - gasleft();
        for (uint256 i; i < 16; ++i) {
            require(batched[i], "batched check failed");
        }
        deps.requireAllCurrent(witnessObjects);

        emit log_named_uint("16-witness shared-16-chain individual gas", individualGas);
        emit log_named_uint("16-witness shared-16-chain batch gas", batchGas);
        require(batchGas * 4 < individualGas, "batch memoisation did not cut shared-chain gas by >4x");

        // When an object has several parents, the batch must still match individual reads.
        AVACoreTypes.SourceOccurrence[] memory branchDeps = new AVACoreTypes.SourceOccurrence[](2);
        branchDeps[0] = AVACoreTypes.SourceOccurrence(chain[2].recognisedStateId, chain[2].transitionId);
        branchDeps[1] = AVACoreTypes.SourceOccurrence(chain[4].recognisedStateId, chain[4].transitionId);
        uint256 branchObj = _registerDependent(branchDeps, input, keccak256("packing.branch"));

        // Revoking evidence at chain[8] invalidates witnesses above it. The same batch must still accept
        // the object on chain[4] and the branch that depends only on chain[2] and chain[4].
        IAVARequestPolicy.WitnessInput memory below = _dependent(chain[4], input, keccak256("packing.below.break"));
        uint256 belowObj = kernel.getRecognisedStateReference(below.recognisedStateId).governedObjectId;

        uint256 midEvidence = kernel.getRecognisedStateReference(chain[8].recognisedStateId).evidenceReceiptId;
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RECORD_EVIDENCE_LIFECYCLE, true);
        requestVm.prank(VERIFIER_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            midEvidence,
            ROLE_VERIFIER,
            _authority(ROLE_VERIFIER),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("packing.mid.revoke"),
            "test:revoke"
        );

        uint256[] memory mixed = new uint256[](4);
        mixed[0] = witnessObjects[0];
        mixed[1] = witnessObjects[1];
        mixed[2] = belowObj;
        mixed[3] = branchObj;
        bool[] memory mixedResults = deps.dependenciesCurrentBatch(mixed);
        require(!mixedResults[0] && !mixedResults[1] && mixedResults[2] && mixedResults[3], "mixed batch mismatch");
        require(
            mixedResults[0] == deps.dependenciesCurrent(mixed[0])
                && mixedResults[2] == deps.dependenciesCurrent(mixed[2])
                && mixedResults[3] == deps.dependenciesCurrent(mixed[3]),
            "batch vs unbatched parity mismatch"
        );

        (bool ok, bytes memory reason) = address(deps).call(abi.encodeCall(deps.requireAllCurrent, (mixed)));
        require(
            !ok
                && keccak256(reason)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, witnessObjects[0])),
            "requireAllCurrent revert mismatch"
        );
    }
}
