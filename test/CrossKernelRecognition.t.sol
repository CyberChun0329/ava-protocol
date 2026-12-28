// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../src/AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../src/core/AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVADisclosurePolicyRegistry} from "../src/core/AVADisclosurePolicyRegistry.sol";
import {AVAEventTime} from "../src/core/AVAEventTime.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../src/core/AVAIdentityRegistry.sol";
import {AVAWorkflowPolicyRouter} from "../src/core/AVAWorkflowPolicyRouter.sol";
import {IAVACorrectionReview} from "../src/core/interfaces/IAVACorrectionReview.sol";
import {
    IAVAAllocationPolicyModule,
    IAVAEvidencePolicyModule,
    IAVAVerificationModule
} from "../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVARequestPolicy} from "../src/core/interfaces/IAVARequestPolicy.sol";
import {
    DefaultAVACorePolicyBundle,
    DefaultCoreAllocationPolicyModule,
    DefaultCoreExactRequestPolicy
} from "../src/core/modules/DefaultAVACoreRuleModules.sol";
import {IAVAApplicationModule} from "../src/interfaces/IAVAApplicationModule.sol";
import {IRuleModuleIdentity, RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {AVAChallengeExtension} from "../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVACrossKernelAnchor} from "../src/extensions/crosskernel/AVACrossKernelAnchor.sol";
import {AVACrossKernelEvidencePolicy} from "../src/extensions/crosskernel/AVACrossKernelEvidencePolicy.sol";
import {AVABoundRequestPolicy} from "../src/extensions/requests/AVABoundRequestPolicy.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {DefaultAVAExtensionPolicyModule} from "../src/extensions/shared/DefaultAVAExtensionPolicyModule.sol";
import {CorePackageFixture} from "./helpers/CorePackageFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

interface CrossKernelVm {
    function prank(address sender) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function warp(uint256 timestamp) external;
    function chainId(uint256 chainId) external;
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert() external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function etch(address target, bytes calldata code) external;
}

struct Log {
    bytes32[] topics;
    bytes data;
    address emitter;
}

contract MockDecisionBackedPolicyStub is RuleModuleIdentity {
    address public immutable DECISION_REGISTRY;

    constructor(address registry_) {
        DECISION_REGISTRY = registry_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return bytes32(uint256(uint160(DECISION_REGISTRY)));
    }
}

contract UnboundRequestWrapperStub is RuleModuleIdentity {
    address public immutable INNER_REQUEST_POLICY;

    constructor(address inner_) {
        INNER_REQUEST_POLICY = inner_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return bytes32(uint256(uint160(INNER_REQUEST_POLICY)));
    }

    function forwardSupport(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.Witness[] calldata witness
    ) external view {
        IAVARequestPolicy(INNER_REQUEST_POLICY).validateResponseSupport(request, witness);
    }
}

contract CrossKernelAtomicExecutor {
    uint256 public executions;

    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 responseClass, bytes32 parametersHash)
        external
    {
        allocation.consume(requestId, responseClass, parametersHash, msg.sender);
        ++executions;
        allocation.complete(requestId, keccak256(abi.encode("crosskernel.effect", executions)));
    }
}

contract TamperableInnerCrossKernelPolicies is
    IAVAEvidencePolicyModule,
    IAVAVerificationModule,
    IAVARequestPolicy,
    IAVAAllocationPolicyModule,
    RuleModuleIdentity
{
    bytes32 public configTag;

    function tamperConfigTag(bytes32 tag) external {
        configTag = tag;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return configTag;
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external pure override {}

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure override {}

    function validateVerification(IAVAApplicationModule.RecognisedStateFormationContext calldata)
        external
        pure
        override
    {}

    function validateResponseSupport(RequestContext calldata, Witness[] calldata) external pure override {}

    function validateRequestAllocation(RequestContext calldata, Witness[] calldata, DecisionContext calldata)
        external
        pure
        override
    {}

    function validateAllocation(AllocationPolicyContext calldata) external pure override {}
}

contract CrossKernelRecognitionTest is CorePackageFixture {
    struct KernelStack {
        AVAApplicationRegistry appRegistry;
        AVAIdentityRegistry identityRegistry;
        AVAAuthorityMatrix authorityMatrix;
        AVACoreRulePackageRegistry packageRegistry;
        AVADisclosurePolicyRegistry disclosureRegistry;
        AVAEvidenceRegistry evidenceRegistry;
        AVAWorkflowPolicyRouter policyRouter;
        AVAGovernanceKernel kernel;
        AVAChallengeExtension challenges;
        AVARequestAllocation requestAllocation;
        uint256 packageId;
        uint256 disclosurePolicyId;
    }

    CrossKernelVm private constant vm = CrossKernelVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant CHAIN_A = 313371;
    uint256 private constant CHAIN_B = 313372;
    uint256 private constant MAX_EXTENSION_RUNTIME_BYTES = 23_552;

    bytes32 private constant APP_A = keccak256("ava.crosskernel.source.app.v1");
    bytes32 private constant APP_B = keccak256("ava.crosskernel.target.app.v1");
    bytes32 private constant WORKFLOW_A = keccak256("ava.crosskernel.source.workflow.v1");
    bytes32 private constant WORKFLOW_B = keccak256("ava.crosskernel.target.workflow.v1");
    bytes32 private constant OBJECT_TYPE_A = keccak256("ava.crosskernel.source.object.v1");
    bytes32 private constant OBJECT_TYPE_B = keccak256("ava.crosskernel.target.object.v1");
    bytes32 private constant FINALITY_RULE_QBFT = keccak256("ava.finality.qbft.2f+1.v1");
    bytes32 private constant FINALITY_RULE_L1 = keccak256("ava.finality.pos.finalized-epoch.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.crosskernel.response.settle.v1");
    bytes32 private constant BURDEN_HASH = keccak256("ava.crosskernel.burden.v1");

    bytes32 private constant ROLE_PACKAGE = keccak256("ava.ck.role.package");
    bytes32 private constant ROLE_SOURCE = keccak256("ava.ck.role.source");
    bytes32 private constant ROLE_VERIFIER = keccak256("ava.ck.role.verifier");
    bytes32 private constant ROLE_ALLOCATOR = keccak256("ava.ck.role.allocator");
    bytes32 private constant ROLE_REVIEWER = keccak256("ava.ck.role.reviewer");

    uint256 private constant SOURCE_SIGNER_B_PK = 0xB001;
    uint256 private constant ANCHORER_1_PK = 0xA111;
    uint256 private constant ANCHORER_2_PK = 0xA222;
    uint256 private constant ANCHORER_3_PK = 0xA333;
    uint256 private constant ROGUE_PK = 0xBAD1;

    address private constant SOURCE_ACTOR_A = address(0xA001);
    address private constant VERIFIER_ACTOR_A = address(0xA002);
    address private constant CHALLENGER_ACTOR_A = address(0xA003);
    address private constant REVIEWER_ACTOR_A = address(0xA004);

    address private sourceActorB;
    address private constant VERIFIER_ACTOR_B = address(0xB002);
    address private constant ALLOCATOR_ACTOR_B = address(0xB003);
    address private constant NON_ADMIN = address(0xD001);

    address private anchorer1;
    address private anchorer2;
    address private anchorer3;
    address private rogue;

    KernelStack private stackA;
    KernelStack private stackB;

    AVACrossKernelAnchor private anchorB;
    AVACrossKernelEvidencePolicy private policyB;
    CrossKernelAtomicExecutor private executorB;

    uint64 private constant BASE_TIME = 1_700_000_000;
    uint64 private constant MAX_FRESHNESS_WINDOW = 3_600;

    function setUp() public {
        vm.warp(BASE_TIME);
        sourceActorB = vm.addr(SOURCE_SIGNER_B_PK);
        anchorer1 = vm.addr(ANCHORER_1_PK);
        anchorer2 = vm.addr(ANCHORER_2_PK);
        anchorer3 = vm.addr(ANCHORER_3_PK);
        rogue = vm.addr(ROGUE_PK);

        // Set a distinct chain ID before deploying each kernel.
        vm.chainId(CHAIN_A);
        _deployStackA();

        vm.chainId(CHAIN_B);
        _deployStackB();
    }


    function testEndToEndDualKernelRecognitionAndAllocation() public {
        (uint256 sourceStateId, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.claim.1"));

        // The receiving chain records the four-leaf root with a two-of-three quorum.
        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(100, keccak256("block.100"), stateRoot, BASE_TIME, 1);

        // The EIP-712 domain must bind the receiving chain and anchor contract.
        (bytes1 fields, string memory name, string memory version, uint256 cid, address verifier,,) =
            anchorB.eip712Domain();
        require(fields == hex"0f", "eip712 fields");
        require(keccak256(bytes(name)) == keccak256("AVA Cross-Kernel Anchor"), "eip712 name");
        require(keccak256(bytes(version)) == keccak256("1"), "eip712 version");
        require(cid == CHAIN_B && verifier == address(anchorB), "eip712 chain/verifyingContract");

        uint64 freshnessWindow = 600;
        bytes32 evidenceCommitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, freshnessWindow);
        uint256 expectedCommitment = uint256(policyB.computeForeignEvidenceCommitment(APP_B, leaf, FINALITY_RULE_QBFT));
        require(uint256(evidenceCommitment) == expectedCommitment, "commitment mismatch");

        uint256 evidenceIdB = _registerForeignEvidenceOnB(evidenceCommitment);
        (bool live, AVACrossKernelAnchor.ProofFailureReason reason) = policyB.isForeignEvidenceLive(evidenceIdB);
        require(live && reason == AVACrossKernelAnchor.ProofFailureReason.None, "proof must be live");
        require(
            stackB.evidenceRegistry.isEvidenceAvailableForPackage(evidenceIdB, stackB.packageId),
            "evidence must be available"
        );

        bytes32 paramsHash = keccak256("settlement.params.1");
        uint64 validUntil = BASE_TIME + 500;
        bytes32 requestCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );
        uint256 targetStateId = _formAndVestTargetStateOnB(evidenceIdB, requestCommitment);

        AVARequestAllocation.RequestInput memory reqInput = AVARequestAllocation.RequestInput({
            recognisedStateId: targetStateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            validUntil: validUntil
        });
        vm.prank(sourceActorB);
        uint256 requestId = stackB.requestAllocation.createRequest(reqInput, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE));

        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(requestId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));

        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);
        require(executorB.executions() == 1, "execution count");
        require(stackB.requestAllocation.getRequest(requestId).completed, "request completed");
        require(sourceStateId == 1, "source state id");
    }

    function testAtomicSignedForeignEvidenceAdmission() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.signed.1"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(101, keccak256("block.101"), stateRoot, BASE_TIME, 1);

        uint64 freshnessWindow = 300;
        bytes32 expectedCommitment = policyB.computeForeignEvidenceCommitment(APP_B, leaf, FINALITY_RULE_QBFT);

        AVAEvidenceRegistry.EvidenceRegistrationInput memory evInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP_B,
            workflowKey: WORKFLOW_B,
            packageId: stackB.packageId,
            roleKey: ROLE_SOURCE,
            subjectId: _auth(APP_B, ROLE_SOURCE),
            commitment: expectedCommitment,
            evidenceTypeHash: policyB.FOREIGN_EVIDENCE_TYPE(),
            disclosurePolicyId: stackB.disclosurePolicyId,
            authorityId: _auth(APP_B, ROLE_SOURCE),
            uri: "ck:signed-evidence"
        });
        uint64 deadline = BASE_TIME + 200;
        bytes32 nonce = keccak256("signed.nonce.1");
        bytes memory sig = _signBytes(
            SOURCE_SIGNER_B_PK, stackB.evidenceRegistry.signedEvidenceDigest(evInput, sourceActorB, deadline, nonce)
        );

        // Submitting a different commitment must fail before the signed receipt is admitted.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory tamperedInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP_B,
            workflowKey: WORKFLOW_B,
            packageId: stackB.packageId,
            roleKey: ROLE_SOURCE,
            subjectId: _auth(APP_B, ROLE_SOURCE),
            commitment: keccak256("tampered.commitment"),
            evidenceTypeHash: policyB.FOREIGN_EVIDENCE_TYPE(),
            disclosurePolicyId: stackB.disclosurePolicyId,
            authorityId: _auth(APP_B, ROLE_SOURCE),
            uri: "ck:signed-evidence"
        });
        bytes memory tamperedSig = _signBytes(
            SOURCE_SIGNER_B_PK,
            stackB.evidenceRegistry.signedEvidenceDigest(tamperedInput, sourceActorB, deadline, nonce)
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceCommitmentMismatch.selector,
                expectedCommitment,
                tamperedInput.commitment
            )
        );
        policyB.registerSignedForeignEvidence(
            tamperedInput, sourceActorB, deadline, nonce, tamperedSig, anchorId, leaf, proof, freshnessWindow
        );

        (uint256 evidenceId, bytes32 derivedCommitment) = policyB.registerSignedForeignEvidence(
            evInput, sourceActorB, deadline, nonce, sig, anchorId, leaf, proof, freshnessWindow
        );
        require(derivedCommitment == expectedCommitment && evidenceId == 1, "signed admission failed");
        policyB.requireForeignEvidenceLive(evidenceId);
    }


    function testFreshnessWindowExactCutoffAndPostExpiryFailClosedAtIntake() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.intake.freshness"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(102, keccak256("block.102"), stateRoot, BASE_TIME, 1);

        uint64 freshnessWindow = 100;
        uint64 expiresAt = BASE_TIME + freshnessWindow;

        // Equal seconds yield Unknown at intake.
        vm.warp(expiresAt);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.ForeignProofNotLive.selector,
                anchorId,
                AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired,
                AVAEventTime.Relation.Unknown,
                AVAEventTime.Relation.Unknown
            )
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, freshnessWindow);

        // The first second past expiry yields After.
        vm.warp(expiresAt + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.ForeignProofNotLive.selector,
                anchorId,
                AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired,
                AVAEventTime.Relation.After,
                AVAEventTime.Relation.Unknown
            )
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, freshnessWindow);

        vm.warp(expiresAt - 1);
        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, freshnessWindow);
        require(commitment != bytes32(0), "intake before expiry failed");
    }

    function testFreshnessWindowExactCutoffAndPostExpiryFailClosedAtDownstreamReliance() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.downstream.freshness"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(103, keccak256("block.103"), stateRoot, BASE_TIME, 1);

        uint64 freshnessWindow = 200;
        uint64 expiresAt = BASE_TIME + freshnessWindow;
        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, freshnessWindow);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);

        bytes32 paramsHash = keccak256("downstream.params");
        uint64 validUntil = BASE_TIME + 1_000; // Keep the request valid past proof expiry.
        bytes32 reqCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );
        uint256 targetStateId = _formAndVestTargetStateOnB(evidenceIdB, reqCommitment);

        AVARequestAllocation.RequestInput memory reqInput = AVARequestAllocation.RequestInput({
            recognisedStateId: targetStateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            validUntil: validUntil
        });
        vm.prank(sourceActorB);
        uint256 requestId = stackB.requestAllocation.createRequest(reqInput, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE));
        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(requestId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));

        // Record hashes before expiry so subsequent calls can check history.
        bytes32 histEvidenceHash = keccak256(abi.encode(stackB.evidenceRegistry.getEvidence(evidenceIdB)));
        bytes32 histStateHash = keccak256(abi.encode(stackB.kernel.getRecognisedState(targetStateId)));

        vm.warp(expiresAt - 1);
        require(
            stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB)),
            "must validate before cutoff"
        );

        // At the cutoff, reject each path that depends on live evidence.
        vm.warp(expiresAt);
        (bool liveAtCutoff, AVACrossKernelAnchor.ProofFailureReason reasonAtCutoff) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            !liveAtCutoff && reasonAtCutoff == AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired,
            "cutoff must report expired"
        );
        require(
            !stackB.evidenceRegistry.isEvidenceAvailableForPackage(evidenceIdB, stackB.packageId),
            "availability must be false at cutoff"
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evidenceIdB,
                AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired
            )
        );
        policyB.requireForeignEvidenceLive(evidenceIdB);

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB));

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);

        vm.warp(expiresAt + 1);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);

        vm.prank(sourceActorB);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: WORKFLOW_B,
                packageId: stackB.packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: keccak256("post.expiry.object"),
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evidenceIdB,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: keccak256("post.expiry.object"),
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:post-expiry"
            })
        );

        require(
            keccak256(abi.encode(stackB.evidenceRegistry.getEvidence(evidenceIdB))) == histEvidenceHash,
            "evidence history mutated"
        );
        require(
            keccak256(abi.encode(stackB.kernel.getRecognisedState(targetStateId))) == histStateHash,
            "state history mutated"
        );
    }


    function testUpstreamCorrectionRevocationInvalidatesDownstreamWhilePreservingHistory() public {
        // Prepare an approved request on the receiving kernel before changing the source state.
        (uint256 sourceStateId, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.to.correct"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(200, keccak256("block.200"), stateRoot, BASE_TIME, 1);

        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, MAX_FRESHNESS_WINDOW);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);

        bytes32 paramsHash = keccak256("revocable.params");
        uint64 validUntil = BASE_TIME + MAX_FRESHNESS_WINDOW;
        bytes32 reqCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );
        uint256 targetStateId = _formAndVestTargetStateOnB(evidenceIdB, reqCommitment);

        AVARequestAllocation.RequestInput memory reqInput = AVARequestAllocation.RequestInput({
            recognisedStateId: targetStateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            validUntil: validUntil
        });
        vm.prank(sourceActorB);
        uint256 requestId = stackB.requestAllocation.createRequest(reqInput, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE));
        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(requestId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));

        uint256 targetLastTransitionId = stackB.kernel.getRecognisedStateReference(targetStateId).lastTransitionId;
        bytes32 histEvidenceHash = keccak256(abi.encode(stackB.evidenceRegistry.getEvidence(evidenceIdB)));
        bytes32 histStateHash = keccak256(abi.encode(stackB.kernel.getRecognisedState(targetStateId)));
        bytes32 histTransitionHash =
            keccak256(abi.encode(stackB.kernel.getRecognisedStateTransition(targetLastTransitionId)));

        vm.chainId(CHAIN_A);
        _withdrawStateOnAViaCoreCorrection(sourceStateId);
        require(
            stackA.kernel.getRecognisedStateReference(sourceStateId).status == AVACoreTypes.RecognisedStateStatus.Voided,
            "Kernel A state must be Voided"
        );

        // Relay the source correction before the original proof expires.
        vm.chainId(CHAIN_B);
        vm.warp(BASE_TIME + 30); // Relay while the original proof still has 3,570 seconds left.
        _submitRevocation(sourceStateId, leaf.sourceTransitionId, 205, keccak256("kernelA.authorised.repair"), 1);

        require(
            anchorB.isForeignRecognitionRevoked(
                APP_B, CHAIN_A, address(stackA.kernel), sourceStateId, leaf.sourceTransitionId
            ),
            "must be revoked"
        );

        (bool live, AVACrossKernelAnchor.ProofFailureReason reason) = policyB.isForeignEvidenceLive(evidenceIdB);
        require(!live && reason == AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked, "must fail with revoked");
        require(
            !stackB.evidenceRegistry.isEvidenceAvailableForPackage(evidenceIdB, stackB.packageId),
            "evidence must be unavailable"
        );

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB));

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);

        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.ForeignProofNotLive.selector,
                anchorId,
                AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked,
                AVAEventTime.Relation.Unknown,
                AVAEventTime.Relation.Unknown
            )
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 120);

        require(
            keccak256(abi.encode(stackB.evidenceRegistry.getEvidence(evidenceIdB))) == histEvidenceHash,
            "Kernel B evidence rewritten"
        );
        require(
            keccak256(abi.encode(stackB.kernel.getRecognisedState(targetStateId))) == histStateHash,
            "Kernel B state rewritten"
        );
        require(
            keccak256(abi.encode(stackB.kernel.getRecognisedStateTransition(targetLastTransitionId)))
                == histTransitionHash,
            "Kernel B transition rewritten"
        );
    }

    function testWholeStateVsTransitionScopedRevocation() public {
        // An exact revocation leaves the other transition of state 7 eligible.
        _submitRevocation(7, 11, 300, keccak256("transition.only.revocation"), 1);
        require(anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 7, 11), "11 revoked");
        require(!anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 7, 12), "12 still live");

        // A zero transition ID revokes every occurrence of state 7.
        _submitRevocation(7, 0, 301, keccak256("whole.state.revocation"), 2);
        require(anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 7, 12), "12 now revoked");
        require(anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 7, 99), "99 now revoked");
        require(anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 7, 0), "0 revoked");
    }


    function testHighRiskSyncConfirmationWindowAndRefreshAnchor() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.highrisk.sync"));

        vm.chainId(CHAIN_B);
        // Use a 120-second source confirmation window and a 3,600-second proof window.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: MAX_FRESHNESS_WINDOW,
                requireSyncConfirmation: true,
                syncConfirmationWindowSeconds: 120,
                anchorQuorum: 2
            })
        );

        (bytes32 stateRoot1, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId1 = _submitDefaultAnchor(400, keccak256("block.400"), stateRoot1, BASE_TIME, 1);

        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf, proof, MAX_FRESHNESS_WINDOW);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);

        bytes32 paramsHash = keccak256("highrisk.params");
        uint64 validUntil = BASE_TIME + MAX_FRESHNESS_WINDOW;
        bytes32 reqCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );
        uint256 targetStateId = _formAndVestTargetStateOnB(evidenceIdB, reqCommitment);

        AVARequestAllocation.RequestInput memory reqInput = AVARequestAllocation.RequestInput({
            recognisedStateId: targetStateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            validUntil: validUntil
        });
        vm.prank(sourceActorB);
        uint256 requestId = stackB.requestAllocation.createRequest(reqInput, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE));
        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(requestId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));

        vm.warp(BASE_TIME + 119);
        require(
            stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB)),
            "must validate before sync cutoff"
        );

        // The proof remains within its own freshness window when source confirmation first expires.
        vm.warp(BASE_TIME + 120);
        (bool live1, AVACrossKernelAnchor.ProofFailureReason r1,, AVAEventTime.Relation syncRel1) = anchorB
            .evaluateForeignProof(
                APP_B, anchorId1, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + MAX_FRESHNESS_WINDOW
            );
        require(
            !live1 && r1 == AVACrossKernelAnchor.ProofFailureReason.SyncConfirmationExpired
                && syncRel1 == AVAEventTime.Relation.Unknown,
            "sync cutoff must be Unknown"
        );
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);

        vm.warp(BASE_TIME + 125);
        (bool live2, AVACrossKernelAnchor.ProofFailureReason r2,, AVAEventTime.Relation syncRel2) = anchorB
            .evaluateForeignProof(
                APP_B, anchorId1, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + MAX_FRESHNESS_WINDOW
            );
        require(
            !live2 && r2 == AVACrossKernelAnchor.ProofFailureReason.SyncConfirmationExpired
                && syncRel2 == AVAEventTime.Relation.After,
            "post-sync cutoff must be After"
        );
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);

        // An unrelated root updates source confirmation. The individual proof still uses anchor 1.
        _submitDefaultAnchor(405, keccak256("block.405"), keccak256("root.405"), BASE_TIME + 125, 2);

        vm.warp(BASE_TIME + 130);
        require(
            stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB)),
            "must recover after fresh sync anchor"
        );
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);
        require(executorB.executions() == 1, "high-risk execution failed after sync refresh");
    }


    function testAdversarialConfigRejections() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.SelfLoopSourceForbidden.selector, CHAIN_B, address(stackB.kernel)
            )
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_B,
                sourceKernel: address(stackB.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: 300,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 1
            })
        );

        // Exercise each required source field independently.
        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(APP_B, 0, address(stackA.kernel), FINALITY_RULE_QBFT, 300, false, 0, 1)
        );
        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(APP_B, CHAIN_A, address(0), FINALITY_RULE_QBFT, 300, false, 0, 1)
        );
        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(APP_B, CHAIN_A, address(stackA.kernel), bytes32(0), 300, false, 0, 1)
        );

        // A freshness window must leave an integer second strictly inside its bounds.
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidFreshnessWindow.selector, uint64(0)));
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 0, false, 0, 1
            )
        );
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidFreshnessWindow.selector, uint64(1)));
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 1, false, 0, 1
            )
        );

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.InvalidSyncConfirmationWindow.selector, uint64(1), uint64(300))
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 300, true, 1, 1
            )
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.InvalidSyncConfirmationWindow.selector, uint64(301), uint64(300)
            )
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 300, true, 301, 1
            )
        );
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.InvalidSyncConfirmationWindow.selector, uint64(10), uint64(300))
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 300, false, 10, 1
            )
        );

        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorQuorum.selector, uint16(0)));
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 300, false, 0, 0
            )
        );

        vm.prank(NON_ADMIN);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAdmin.selector, NON_ADMIN));
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 300, false, 0, 2
            )
        );

        vm.prank(NON_ADMIN);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAdmin.selector, NON_ADMIN));
        anchorB.setAnchorer(APP_B, CHAIN_A, address(stackA.kernel), rogue, true);

        vm.prank(NON_ADMIN);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAdmin.selector, NON_ADMIN));
        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), false);
    }

    function testAdversarialQuorumAndReplayAttacks() public {
        AVACrossKernelAnchor.AnchorInput memory input1 = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 500,
            sourceBlockHash: keccak256("block.500"),
            stateRoot: keccak256("root.500"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME,
            anchorSequence: 1
        });
        bytes32 digest1 = anchorB.anchorDigest(input1);
        bytes memory sig1 = _signBytes(ANCHORER_1_PK, digest1);
        bytes memory sig2 = _signBytes(ANCHORER_2_PK, digest1);

        address[] memory oneSigner = new address[](1);
        bytes[] memory oneSig = new bytes[](1);
        oneSigner[0] = anchorer1;
        oneSig[0] = sig1;
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InsufficientAnchorQuorum.selector, 1, 2));
        anchorB.submitAnchor(input1, oneSigner, oneSig);

        // Counting the same signer twice cannot satisfy quorum.
        address[] memory dupSigners = new address[](2);
        bytes[] memory dupSigs = new bytes[](2);
        dupSigners[0] = anchorer1;
        dupSigners[1] = anchorer1;
        dupSigs[0] = sig1;
        dupSigs[1] = sig1;
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.DuplicateAnchorerSigner.selector, anchorer1));
        anchorB.submitAnchor(input1, dupSigners, dupSigs);

        address[] memory rogueSigners = new address[](2);
        bytes[] memory rogueSigs = new bytes[](2);
        rogueSigners[0] = anchorer1;
        rogueSigners[1] = rogue;
        rogueSigs[0] = sig1;
        rogueSigs[1] = _signBytes(ROGUE_PK, digest1);
        bytes32 sourceKey = anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel));
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.UnauthorizedAnchorer.selector, sourceKey, rogue));
        anchorB.submitAnchor(input1, rogueSigners, rogueSigs);

        // The same payload signed for chain A cannot be used on chain B.
        vm.chainId(CHAIN_A);
        bytes32 wrongChainDigest = anchorB.anchorDigest(input1);
        vm.chainId(CHAIN_B);
        address[] memory replaySigners = new address[](2);
        bytes[] memory replaySigs = new bytes[](2);
        replaySigners[0] = anchorer1;
        replaySigners[1] = anchorer2;
        replaySigs[0] = _signBytes(ANCHORER_1_PK, wrongChainDigest);
        replaySigs[1] = _signBytes(ANCHORER_2_PK, wrongChainDigest);
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorerSignature.selector, anchorer1));
        anchorB.submitAnchor(input1, replaySigners, replaySigs);

        AVACrossKernelAnchor.AnchorInput memory futureInput = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 500,
            sourceBlockHash: keccak256("block.500"),
            stateRoot: keccak256("root.500"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME + 1,
            anchorSequence: 1
        });
        bytes32 futureDigest = anchorB.anchorDigest(futureInput);
        address[] memory validSigners = new address[](2);
        bytes[] memory futureSigs = new bytes[](2);
        validSigners[0] = anchorer1;
        validSigners[1] = anchorer2;
        futureSigs[0] = _signBytes(ANCHORER_1_PK, futureDigest);
        futureSigs[1] = _signBytes(ANCHORER_2_PK, futureDigest);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FutureSourceTimestamp.selector, BASE_TIME + 1, BASE_TIME)
        );
        anchorB.submitAnchor(futureInput, validSigners, futureSigs);

        bytes[] memory validSigs = new bytes[](2);
        validSigs[0] = sig1;
        validSigs[1] = sig2;
        anchorB.submitAnchor(input1, validSigners, validSigs);

        AVACrossKernelAnchor.AnchorInput memory rollbackBlock = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 500,
            sourceBlockHash: keccak256("block.500"),
            stateRoot: keccak256("root.500"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME,
            anchorSequence: 2
        });
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.NonMonotonicSourceBlock.selector, uint64(500), uint64(500))
        );
        anchorB.submitAnchor(rollbackBlock, validSigners, validSigs);

        AVACrossKernelAnchor.AnchorInput memory rollbackSeq = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 501,
            sourceBlockHash: keccak256("block.501"),
            stateRoot: keccak256("root.501"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME,
            anchorSequence: 1
        });
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.NonMonotonicAnchorSequence.selector, uint64(1), uint64(1))
        );
        anchorB.submitAnchor(rollbackSeq, validSigners, validSigs);

        AVACrossKernelAnchor.AnchorInput memory rollbackTs = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 501,
            sourceBlockHash: keccak256("block.501"),
            stateRoot: keccak256("root.501"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME - 1,
            anchorSequence: 2
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.NonMonotonicSourceTimestamp.selector, BASE_TIME, BASE_TIME - 1
            )
        );
        anchorB.submitAnchor(rollbackTs, validSigners, validSigs);

        // Accept a lower unseen revocation sequence after a higher one. Sequence zero is invalid.
        _submitRevocation(1, 1, 500, keccak256("rev.5"), 5);
        _submitRevocation(2, 1, 501, keccak256("rev.4"), 4);
        require(anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 1, 1), "seq 5 revoked");
        require(anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 2, 1), "seq 4 revoked");
        require(
            anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel)).latestRevocationSequence == 5,
            "high-water mark stays 5"
        );
        AVACrossKernelAnchor.RevocationInput memory revZero = AVACrossKernelAnchor.RevocationInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceRecognisedStateId: 3,
            sourceTransitionId: 1,
            revokedAtSourceBlock: 502,
            revocationReasonHash: keccak256("rev.zero"),
            revocationSequence: 0
        });
        bytes32 revDigest = anchorB.revocationDigest(revZero);
        bytes[] memory revSigs = new bytes[](2);
        revSigs[0] = _signBytes(ANCHORER_1_PK, revDigest);
        revSigs[1] = _signBytes(ANCHORER_2_PK, revDigest);
        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        anchorB.recordUpstreamRevocation(revZero, validSigners, revSigs);
    }

    function testAdversarialProofAndCommitmentAttacks() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.adversarial.proof"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(600, keccak256("block.600"), stateRoot, BASE_TIME, 1);

        AVACrossKernelAnchor.ForeignRecognitionLeaf memory wrongChainLeaf = _cloneLeaf(leaf);
        wrongChainLeaf.sourceChainId = 999_999;
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.ForeignLeafSourceMismatch.selector,
                uint256(999_999),
                address(stackA.kernel),
                CHAIN_A,
                address(stackA.kernel)
            )
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, wrongChainLeaf, proof, 300);

        AVACrossKernelAnchor.ForeignRecognitionLeaf memory wrongKernelLeaf = _cloneLeaf(leaf);
        wrongKernelLeaf.sourceKernel = address(0xBEEF);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.ForeignLeafSourceMismatch.selector,
                CHAIN_A,
                address(0xBEEF),
                CHAIN_A,
                address(stackA.kernel)
            )
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, wrongKernelLeaf, proof, 300);

        AVACrossKernelAnchor.ForeignRecognitionLeaf memory provisionalLeaf = _cloneLeaf(leaf);
        provisionalLeaf.sourceStatus = AVACoreTypes.RecognisedStateStatus.Provisional;
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.IneligibleForeignStatus.selector, AVACoreTypes.RecognisedStateStatus.Provisional
            )
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, provisionalLeaf, proof, 300);

        bytes32[] memory forgedProof = new bytes32[](proof.length);
        for (uint256 i; i < proof.length; ++i) {
            forgedProof[i] = proof[i];
        }
        forgedProof[0] ^= bytes32(uint256(1));
        bytes32 leafHash = anchorB.computeLeafHash(leaf);
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidMerkleProof.selector, anchorId, leafHash));
        policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, forgedProof, 300);

        // A proof for the original leaf must fail if any committed field changes.
        AVACrossKernelAnchor.ForeignRecognitionLeaf memory tamperedLeaf = _cloneLeaf(leaf);
        tamperedLeaf.sourceStateCommitment = keccak256("forged.commitment");
        bytes32 tamperedLeafHash = anchorB.computeLeafHash(tamperedLeaf);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.InvalidMerkleProof.selector, anchorId, tamperedLeafHash)
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, tamperedLeaf, proof, 300);

        // A Registry receipt with an unproven commitment is unusable by the workflow.
        bytes32 forgedCommitment = keccak256("unregistered.foreign.commitment");
        uint256 badEvidenceId = _registerForeignEvidenceOnB(forgedCommitment);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignProofNotRegistered.selector, APP_B, forgedCommitment
            )
        );
        policyB.requireForeignEvidenceLive(badEvidenceId);

        vm.prank(sourceActorB);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignProofNotRegistered.selector, APP_B, forgedCommitment
            )
        );
        stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: WORKFLOW_B,
                packageId: stackB.packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: keccak256("tampered.ev.object"),
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: badEvidenceId,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: keccak256("tampered.ev.object"),
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:tampered-ev"
            })
        );

        bytes32 validCommitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 300);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignProofAlreadyRegistered.selector, APP_B, validCommitment
            )
        );
        policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 300);

        // Exercise rule rotation and anchor deactivation independently.
        uint256 validEvidenceId = _registerForeignEvidenceOnB(validCommitment);
        policyB.requireForeignEvidenceLive(validEvidenceId);

        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_L1, MAX_FRESHNESS_WINDOW, false, 0, 2
            )
        );
        (bool liveAfterRuleChange, AVACrossKernelAnchor.ProofFailureReason rRule) =
            policyB.isForeignEvidenceLive(validEvidenceId);
        require(
            !liveAfterRuleChange && rRule == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
            "finality rule change must invalidate"
        );

        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, MAX_FRESHNESS_WINDOW, false, 0, 2
            )
        );
        policyB.requireForeignEvidenceLive(validEvidenceId);
        anchorB.deactivateAnchor(anchorId, keccak256("emergency.anchor.revoke"));
        (bool liveAfterDeact, AVACrossKernelAnchor.ProofFailureReason rDeact) =
            policyB.isForeignEvidenceLive(validEvidenceId);
        require(
            !liveAfterDeact && rDeact == AVACrossKernelAnchor.ProofFailureReason.AnchorInactive,
            "deactivated anchor must invalidate"
        );
    }

    function testAdversarialInnerPolicyIdentityTamperAndAllocationSeam() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.inner.tamper"));

        vm.chainId(CHAIN_B);
        TamperableInnerCrossKernelPolicies inner = new TamperableInnerCrossKernelPolicies();
        AVACrossKernelEvidencePolicy chainedPolicy = new AVACrossKernelEvidencePolicy(
            anchorB,
            bytes32(0),
            true,
            address(inner),
            address(inner),
            address(inner)
        );

        // Bind the chained policy to all tested interfaces in the second workflow.
        bytes32 chainedWorkflow = keccak256("ava.crosskernel.chained.workflow.v1");
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings =
            _coreBindings(new PermissiveApplicationModule(APP_B));
        bindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(chainedPolicy));
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(chainedPolicy));
        bindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(chainedPolicy));
        uint256 chainedPkgId = stackB.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_B, chainedWorkflow, ROLE_PACKAGE, _auth(APP_B, ROLE_PACKAGE), 1, keccak256("ck.chained"), "ck:chained"
            ),
            bindings
        );
        stackB.kernel.bindTransitionGuard(chainedPkgId, address(chainedPolicy));

        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(700, keccak256("block.700"), stateRoot, BASE_TIME, 1);

        bytes32 commitment = chainedPolicy.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 300);

        vm.startPrank(sourceActorB);
        uint256 evId = stackB.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: chainedWorkflow,
                packageId: chainedPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                commitment: commitment,
                evidenceTypeHash: chainedPolicy.FOREIGN_EVIDENCE_TYPE(),
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:chained-ev"
            })
        );
        bytes32 paramsHash = keccak256("chained.params");
        uint64 validUntil = BASE_TIME + 250;
        bytes32 reqCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );
        uint256 objId = stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: chainedWorkflow,
                packageId: chainedPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: reqCommitment,
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: reqCommitment,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:chained-obj"
            })
        );
        vm.stopPrank();

        vm.startPrank(VERIFIER_ACTOR_B);
        uint256 stateId = stackB.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("chained.form"),
                reasonURI: "ck:form"
            })
        );
        stackB.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("chained.challengeable"),
                reasonURI: "ck:challengeable"
            })
        );
        stackB.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("chained.vest"),
                reasonURI: "ck:vest"
            })
        );
        vm.stopPrank();

        AVARequestAllocation.RequestInput memory reqInput = AVARequestAllocation.RequestInput({
            recognisedStateId: stateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            validUntil: validUntil
        });
        vm.prank(sourceActorB);
        uint256 requestId = stackB.requestAllocation.createRequest(reqInput, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE));

        // An inner module identity change blocks both approval and evidence use.
        inner.tamperConfigTag(keccak256("tampered.inner.policy"));

        vm.prank(ALLOCATOR_ACTOR_B);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelEvidencePolicy.InnerModuleIdentityMismatch.selector, address(inner))
        );
        stackB.requestAllocation.approve(requestId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));

        bytes32 chainedEvType = chainedPolicy.FOREIGN_EVIDENCE_TYPE();
        vm.prank(sourceActorB);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelEvidencePolicy.InnerModuleIdentityMismatch.selector, address(inner))
        );
        stackB.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: chainedWorkflow,
                packageId: chainedPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                commitment: commitment,
                evidenceTypeHash: chainedEvType,
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:tampered-call"
            })
        );
    }


    function testHighRiskSyncConfirmationInvalidatedOnLatestAnchorDeactivationAndRuleRotation() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.sync.hardening"));

        vm.chainId(CHAIN_B);
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: MAX_FRESHNESS_WINDOW,
                requireSyncConfirmation: true,
                syncConfirmationWindowSeconds: 120,
                anchorQuorum: 2
            })
        );

        (bytes32 stateRoot1, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId1 = _submitDefaultAnchor(800, keccak256("block.800"), stateRoot1, BASE_TIME, 1);

        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf, proof, MAX_FRESHNESS_WINDOW);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);

        bytes32 paramsHash = keccak256("sync.hardening.params");
        uint64 validUntil = BASE_TIME + MAX_FRESHNESS_WINDOW;
        bytes32 reqCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );
        uint256 targetStateId = _formAndVestTargetStateOnB(evidenceIdB, reqCommitment);

        AVARequestAllocation.RequestInput memory reqInput = AVARequestAllocation.RequestInput({
            recognisedStateId: targetStateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            validUntil: validUntil
        });
        vm.prank(sourceActorB);
        uint256 requestId = stackB.requestAllocation.createRequest(reqInput, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE));
        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(requestId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));

        vm.warp(BASE_TIME + 125);
        uint256 anchorId2 = _submitDefaultAnchor(805, keccak256("block.805"), keccak256("root.805"), BASE_TIME + 125, 2);
        require(
            stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB)),
            "must be live after anchor #2"
        );

        // Deactivating the latest anchor clears confirmation for older proofs on the same source.
        anchorB.deactivateAnchor(anchorId2, keccak256("compromised.sync.anchor"));
        AVACrossKernelAnchor.SourceConfig memory cfgAfterDeact =
            anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel));
        require(cfgAfterDeact.latestSyncConfirmedAt == 0, "latestSyncConfirmedAt must clear on latest anchor deactivate");

        (bool liveAfterDeact, AVACrossKernelAnchor.ProofFailureReason rDeact) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            !liveAfterDeact && rDeact == AVACrossKernelAnchor.ProofFailureReason.SyncConfirmationExpired,
            "proof #1 must fail closed after latest anchor deactivated"
        );
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB));

        vm.warp(BASE_TIME + 130);
        _submitDefaultAnchor(810, keccak256("block.810"), keccak256("root.810"), BASE_TIME + 130, 3);
        require(
            stackB.requestAllocation.validateExecution(requestId, RESPONSE_CLASS, paramsHash, address(executorB)),
            "must recover after anchor #3"
        );

        // Rotate from R1 to R2, record an R2 anchor, then restore the R1 configuration.
        // The R1 proof cannot use the R2 anchor for confirmation.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_L1, MAX_FRESHNESS_WINDOW, true, 120, 2
            )
        );
        vm.warp(BASE_TIME + 135);
        _submitAnchorWithRule(815, keccak256("block.815"), keccak256("root.815"), FINALITY_RULE_L1, BASE_TIME + 135, 4);

        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, MAX_FRESHNESS_WINDOW, true, 120, 2
            )
        );
        (bool liveAfterRuleBounce, AVACrossKernelAnchor.ProofFailureReason rBounce) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            !liveAfterRuleBounce && rBounce == AVACrossKernelAnchor.ProofFailureReason.SyncConfirmationExpired,
            "R1 proof must not inherit sync confirmation from R2 anchor"
        );
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);

        vm.warp(BASE_TIME + 140);
        _submitDefaultAnchor(820, keccak256("block.820"), keccak256("root.820"), BASE_TIME + 140, 5);
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);
        require(executorB.executions() == 1, "execution after fresh R1 anchor failed");
    }

    function testConfigureSourcePreservesPausedState() public {
        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), false);
        require(anchorB.activeSourceCountByApp(APP_B) == 0, "active count must be 0 when paused");
        require(!anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel)).enabled, "must be paused");

        // Update the limits and quorum without re-enabling the source.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: 600,
                requireSyncConfirmation: true,
                syncConfirmationWindowSeconds: 60,
                anchorQuorum: 3
            })
        );

        AVACrossKernelAnchor.SourceConfig memory cfg = anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel));
        require(!cfg.enabled && anchorB.activeSourceCountByApp(APP_B) == 0, "configureSource must not unpause");
        require(cfg.maxFreshnessWindowSeconds == 600 && cfg.anchorQuorum == 3, "config params not updated");

        bytes32 sourceKey = anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel));
        AVACrossKernelAnchor.AnchorInput memory input = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 900,
            sourceBlockHash: keccak256("block.900"),
            stateRoot: keccak256("root.900"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME,
            anchorSequence: 1
        });
        address[] memory signers = new address[](3);
        bytes[] memory sigs = new bytes[](3);
        bytes32 digest = anchorB.anchorDigest(input);
        signers[0] = anchorer1;
        signers[1] = anchorer2;
        signers[2] = anchorer3;
        sigs[0] = _signBytes(ANCHORER_1_PK, digest);
        sigs[1] = _signBytes(ANCHORER_2_PK, digest);
        sigs[2] = _signBytes(ANCHORER_3_PK, digest);
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.SourceNotActive.selector, sourceKey));
        anchorB.submitAnchor(input, signers, sigs);

        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), true);
        require(anchorB.activeSourceCountByApp(APP_B) == 1, "active count must be 1 after unpause");
        anchorB.submitAnchor(input, signers, sigs);
    }

    function testRevocationImmutabilityAndUpgradeToWholeState() public {
        bytes32 sourceKey = anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel));
        bytes32 origReason = keccak256("orig.revocation.reason");

        _submitRevocation(42, 9, 950, origReason, 1);

        // A second submission for the same occurrence must leave the first revocation record intact.
        AVACrossKernelAnchor.RevocationInput memory dupInput = AVACrossKernelAnchor.RevocationInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceRecognisedStateId: 42,
            sourceTransitionId: 9,
            revokedAtSourceBlock: 999,
            revocationReasonHash: keccak256("tampered.reason"),
            revocationSequence: 2
        });
        bytes32 dupDigest = anchorB.revocationDigest(dupInput);
        address[] memory signers = new address[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = anchorer2;
        signers[1] = anchorer3;
        sigs[0] = _signBytes(ANCHORER_2_PK, dupDigest);
        sigs[1] = _signBytes(ANCHORER_3_PK, dupDigest);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.RevocationAlreadyRecorded.selector, sourceKey, uint256(42), uint256(9))
        );
        anchorB.recordUpstreamRevocation(dupInput, signers, sigs);

        AVACrossKernelAnchor.RevocationRecord memory rec =
            anchorB.getRevocation(APP_B, CHAIN_A, address(stackA.kernel), 42, 9);
        require(
            rec.revoked && rec.revokedAtSourceBlock == 950 && rec.revocationReasonHash == origReason
                && rec.revocationSequence == 1,
            "original revocation metadata mutated"
        );

        // Whole-state and transition revocations use distinct keys.
        _submitRevocation(42, 0, 955, keccak256("whole.state.upgrade"), 2);
        require(anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), 42, 10), "upgrade failed");

        AVACrossKernelAnchor.RevocationInput memory dupWhole = AVACrossKernelAnchor.RevocationInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceRecognisedStateId: 42,
            sourceTransitionId: 0,
            revokedAtSourceBlock: 960,
            revocationReasonHash: keccak256("dup.whole"),
            revocationSequence: 3
        });
        bytes32 dupWholeDigest = anchorB.revocationDigest(dupWhole);
        sigs[0] = _signBytes(ANCHORER_2_PK, dupWholeDigest);
        sigs[1] = _signBytes(ANCHORER_3_PK, dupWholeDigest);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.RevocationAlreadyRecorded.selector, sourceKey, uint256(42), uint256(0))
        );
        anchorB.recordUpstreamRevocation(dupWhole, signers, sigs);
    }

    function testKernelBPostRevocationCorrectionNonObstructionAndRestorationFailClosed() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf1) =
            _createVestedSourceStateOnA(keccak256("source.corr.nonobstruct.1"));
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf2) =
            _createVestedSourceStateOnA(keccak256("source.corr.nonobstruct.2"));

        vm.chainId(CHAIN_B);

        // Allow foreign support and local challenge or review evidence in the same workflow.
        AVACrossKernelEvidencePolicy mixedPolicy =
            new AVACrossKernelEvidencePolicy(anchorB, bytes32(0), false, address(0), address(0), address(0));
        AVAChallengeExtension challengesB = new AVAChallengeExtension(
            stackB.kernel,
            stackB.authorityMatrix,
            stackB.identityRegistry,
            stackB.packageRegistry,
            stackB.evidenceRegistry
        );

        address challengerB = address(0xB004);
        address reviewerB = address(0xB005);
        bytes32 challengerSubjB = keccak256("b.challenger");
        stackB.identityRegistry.assignSubject(challengerB, APP_B, ROLE_SOURCE, challengerSubjB, "b:ch");
        stackB.identityRegistry.assignSubject(reviewerB, APP_B, ROLE_REVIEWER, _auth(APP_B, ROLE_REVIEWER), "b:rev");
        stackB.authorityMatrix.setPermission(APP_B, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_SOURCE, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_REVIEWER, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);

        bytes32 corrWorkflow = keccak256("ava.crosskernel.corr.workflow.v1");
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings =
            _coreBindings(new PermissiveApplicationModule(APP_B));
        bindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(mixedPolicy));
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(mixedPolicy));
        uint256 corrPkgId = stackB.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_B, corrWorkflow, ROLE_PACKAGE, _auth(APP_B, ROLE_PACKAGE), 1, keccak256("ck.corr.B"), "ck:corrB"
            ),
            bindings
        );
        stackB.kernel.bindSourceBoundTransitionRequester(corrPkgId, address(challengesB));
        stackB.kernel.bindTransitionGuard(corrPkgId, address(challengesB));

        // Include both occurrences in one source root.
        bytes32 n0 = anchorB.computeMerkleLeafNode(leaf1);
        bytes32 n1 = anchorB.computeMerkleLeafNode(leaf2);
        bytes32 root = _hashSortedPair(n0, n1);
        bytes32[] memory proof1 = new bytes32[](1);
        proof1[0] = n1;
        bytes32[] memory proof2 = new bytes32[](1);
        proof2[0] = n0;
        uint256 anchorId = _submitDefaultAnchor(980, keccak256("block.980"), root, BASE_TIME, 1);

        // Use separate states to exercise challenge correction and independent review.
        bytes32 comm1 = mixedPolicy.registerForeignEvidenceProof(APP_B, anchorId, leaf1, proof1, 300);
        bytes32 comm2 = mixedPolicy.registerForeignEvidenceProof(APP_B, anchorId, leaf2, proof2, 300);
        uint256 evId1 = _registerEvidenceForWorkflowOnB(corrWorkflow, corrPkgId, comm1, mixedPolicy.FOREIGN_EVIDENCE_TYPE());
        uint256 evId2 = _registerEvidenceForWorkflowOnB(corrWorkflow, corrPkgId, comm2, mixedPolicy.FOREIGN_EVIDENCE_TYPE());

        uint256 state1 = _formAndVestForWorkflowOnB(corrWorkflow, corrPkgId, evId1, keccak256("corr.obj.1"));
        uint256 state2 = _formAndVestForWorkflowOnB(corrWorkflow, corrPkgId, evId2, keccak256("corr.obj.2"));

        // Open both challenges before the foreign evidence expires.
        uint256 ch1 = _fileAndScreenChallengeOnB(challengesB, corrWorkflow, corrPkgId, state1, challengerB, challengerSubjB);
        uint256 ch2 = _fileAndScreenChallengeOnB(challengesB, corrWorkflow, corrPkgId, state2, challengerB, challengerSubjB);
        uint256 caseId2 = challengesB.correctionReviewCaseIdByChallenge(ch2);

        // Reach both proofs' exact cutoff and record the first occurrence's revocation.
        vm.warp(BASE_TIME + 300);
        _submitRevocation(leaf1.sourceRecognisedStateId, leaf1.sourceTransitionId, 985, keccak256("rev.leaf1"), 1);

        // The guard permits correction and repair. Restoration still requires live foreign evidence.
        mixedPolicy.validateTransition(
            corrPkgId,
            state1,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.ChallengeCorrection
        );
        mixedPolicy.validateTransition(
            corrPkgId,
            state1,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.AuthorisedRepair
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evId1,
                AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked
            )
        );
        mixedPolicy.validateTransition(
            corrPkgId,
            state1,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.RecognisedStateStatus.Restored,
            AVACoreTypes.TransitionKind.Restoration
        );

        vm.prank(VERIFIER_ACTOR_B);
        challengesB.resolveChallenge(
            AVAChallengeExtension.ChallengeResolutionInput({
                challengeId: ch1,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                outcome: AVAChallengeExtension.ChallengeOutcome.Upheld,
                correctionStatus: AVACoreTypes.RecognisedStateStatus.Downgraded,
                reasonHash: keccak256("b.upheld.downgraded"),
                reasonURI: "ck:upheld",
                finding: _findingInput(true)
            })
        );
        require(
            stackB.kernel.getRecognisedStateReference(state1).status == AVACoreTypes.RecognisedStateStatus.Downgraded,
            "Level-1 ChallengeCorrection must succeed post-revocation"
        );

        // Independent review can withdraw the second state after its foreign proof expires.
        vm.startPrank(reviewerB);
        uint256 reviewEvId2 = stackB.evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: corrWorkflow,
                packageId: corrPkgId,
                roleKey: ROLE_REVIEWER,
                subjectId: _auth(APP_B, ROLE_REVIEWER),
                commitment: keccak256(abi.encode("b.review.ev", caseId2)),
                evidenceTypeHash: keccak256("b.review.ev"),
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: _auth(APP_B, ROLE_REVIEWER),
                uri: "ck:revEvB"
            }),
            IAVACorrectionReview(address(stackB.kernel.CORRECTIONS())),
            caseId2
        );
        stackB.kernel.CORRECTIONS().review(
            IAVACorrectionReview.ReviewInput({
                caseId: caseId2,
                expectedTargetVersion: stackB.kernel.getRecognisedStateReference(state2).lastTransitionId,
                outcome: IAVACorrectionReview.Outcome.Withdrawn,
                evidenceId: reviewEvId2,
                roleKey: ROLE_REVIEWER,
                authorityId: _auth(APP_B, ROLE_REVIEWER),
                reasonHash: keccak256("b.withdrawn.post.expiry"),
                asset: address(0),
                recipient: address(0),
                amount: 0,
                finding: _findingInput(true)
            })
        );
        vm.stopPrank();
        require(
            stackB.kernel.getRecognisedStateReference(state2).status == AVACoreTypes.RecognisedStateStatus.Voided,
            "Level-2 AuthorisedRepair must succeed post-expiry"
        );

        // Use a third state to test expiry between restoration availability and application.
        vm.warp(BASE_TIME + 400);
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf3) =
            _createVestedSourceStateOnA(keccak256("source.corr.restore.fail"));
        vm.chainId(CHAIN_B);
        (bytes32 root3, bytes32[] memory proof3) = _buildFourLeafMerkleTree(leaf3);
        uint256 anchorId3 = _submitDefaultAnchor(990, keccak256("block.990"), root3, BASE_TIME + 400, 2);
        bytes32 comm3 = mixedPolicy.registerForeignEvidenceProof(APP_B, anchorId3, leaf3, proof3, 100);
        uint256 evId3 = _registerEvidenceForWorkflowOnB(corrWorkflow, corrPkgId, comm3, mixedPolicy.FOREIGN_EVIDENCE_TYPE());
        uint256 state3 = _formAndVestForWorkflowOnB(corrWorkflow, corrPkgId, evId3, keccak256("corr.obj.3"));
        uint256 ch3 = _fileAndScreenChallengeOnB(challengesB, corrWorkflow, corrPkgId, state3, challengerB, challengerSubjB);

        // Record restoration availability while the proof is live.
        vm.prank(VERIFIER_ACTOR_B);
        challengesB.resolveChallenge(
            AVAChallengeExtension.ChallengeResolutionInput({
                challengeId: ch3,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                outcome: AVAChallengeExtension.ChallengeOutcome.Upheld,
                correctionStatus: AVACoreTypes.RecognisedStateStatus.Downgraded,
                reasonHash: keccak256("b.downgraded.temp"),
                reasonURI: "ck:downgraded",
                finding: _findingInput(true)
            })
        );
        vm.prank(VERIFIER_ACTOR_B);
        challengesB.recordRestorationAvailability(
            ch3, ROLE_VERIFIER, _auth(APP_B, ROLE_VERIFIER), keccak256("b.restore.avail"), "ck:restoreAvail"
        );
        // Apply restoration at the exact expiry second.
        vm.warp(BASE_TIME + 500);
        vm.prank(VERIFIER_ACTOR_B);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evId3));
        challengesB.applyRestoration(
            ch3, ROLE_VERIFIER, _auth(APP_B, ROLE_VERIFIER), keccak256("b.restore.apply"), "ck:restoreApply"
        );
    }

    function testTightenedFreshnessWindowAndRevokedAnchorer() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.tighten.revoke.anchorer"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(1000, keccak256("block.1000"), stateRoot, BASE_TIME, 1);

        // Register a 600-second proof within the initial 3,600-second source limit.
        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 600);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);
        policyB.requireForeignEvidenceLive(evidenceIdB);

        // A lower maximum applies to the existing proof as soon as the configuration changes.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, 300, false, 0, 2
            )
        );
        vm.warp(BASE_TIME + 10);
        (bool liveAfterTighten, AVACrossKernelAnchor.ProofFailureReason rTighten) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            !liveAfterTighten && rTighten == AVACrossKernelAnchor.ProofFailureReason.FreshnessWindowExceeded,
            "tightened maxFreshnessWindowSeconds must invalidate wider existing proof"
        );
        require(
            !stackB.evidenceRegistry.isEvidenceAvailableForPackage(evidenceIdB, stackB.packageId),
            "tightened proof must be unavailable"
        );

        anchorB.setAnchorer(APP_B, CHAIN_A, address(stackA.kernel), anchorer2, false);
        require(
            !anchorB.isAnchorer(anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel)), anchorer2),
            "anchorer2 must be revoked"
        );

        AVACrossKernelAnchor.AnchorInput memory nextInput = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 1005,
            sourceBlockHash: keccak256("block.1005"),
            stateRoot: keccak256("root.1005"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME + 10,
            anchorSequence: 2
        });
        bytes32 nextDigest = anchorB.anchorDigest(nextInput);
        address[] memory revokedSigners = new address[](2);
        bytes[] memory revokedSigs = new bytes[](2);
        revokedSigners[0] = anchorer1;
        revokedSigners[1] = anchorer2;
        revokedSigs[0] = _signBytes(ANCHORER_1_PK, nextDigest);
        revokedSigs[1] = _signBytes(ANCHORER_2_PK, nextDigest);

        bytes32 sourceKey = anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel));
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.UnauthorizedAnchorer.selector, sourceKey, anchorer2));
        anchorB.submitAnchor(nextInput, revokedSigners, revokedSigs);

        revokedSigners[1] = anchorer3;
        revokedSigs[1] = _signBytes(ANCHORER_3_PK, nextDigest);
        uint256 anchorId2 = anchorB.submitAnchor(nextInput, revokedSigners, revokedSigs);
        require(anchorId2 == 2, "remaining active anchorers must succeed");
    }

    function testOutOfOrderRevocationRelayPreventsCensorship() public {
        (uint256 sourceState1, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf1) =
            _createVestedSourceStateOnA(keccak256("source.ooo.rev.1"));
        (uint256 sourceState2, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf2) =
            _createVestedSourceStateOnA(keccak256("source.ooo.rev.2"));

        vm.chainId(CHAIN_B);
        bytes32 n0 = anchorB.computeMerkleLeafNode(leaf1);
        bytes32 n1 = anchorB.computeMerkleLeafNode(leaf2);
        bytes32 root = _hashSortedPair(n0, n1);
        bytes32[] memory proof1 = new bytes32[](1);
        proof1[0] = n1;
        bytes32[] memory proof2 = new bytes32[](1);
        proof2[0] = n0;
        uint256 anchorId = _submitDefaultAnchor(1100, keccak256("block.1100"), root, BASE_TIME, 1);

        bytes32 comm1 = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf1, proof1, MAX_FRESHNESS_WINDOW);
        bytes32 comm2 = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf2, proof2, MAX_FRESHNESS_WINDOW);
        uint256 evId1 = _registerForeignEvidenceOnB(comm1);
        uint256 evId2 = _registerForeignEvidenceOnB(comm2);

        policyB.requireForeignEvidenceLive(evId1);
        policyB.requireForeignEvidenceLive(evId2);

        // Relay sequence 5 before sequence 4. Both distinct revocations must take effect.
        _submitRevocation(sourceState2, leaf2.sourceTransitionId, 1105, keccak256("ooo.rev.5"), 5);
        _submitRevocation(sourceState1, leaf1.sourceTransitionId, 1104, keccak256("ooo.rev.4"), 4);

        require(
            anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), sourceState2, leaf2.sourceTransitionId),
            "seq #5 recognition must be revoked"
        );
        require(
            anchorB.isForeignRecognitionRevoked(APP_B, CHAIN_A, address(stackA.kernel), sourceState1, leaf1.sourceTransitionId),
            "seq #4 recognition must be revoked despite arriving after #5"
        );
        require(
            anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel)).latestRevocationSequence == 5,
            "latestRevocationSequence high-water mark must remain 5"
        );

        (bool live1, AVACrossKernelAnchor.ProofFailureReason r1) = policyB.isForeignEvidenceLive(evId1);
        (bool live2, AVACrossKernelAnchor.ProofFailureReason r2) = policyB.isForeignEvidenceLive(evId2);
        require(!live1 && r1 == AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked, "evId1 must be revoked");
        require(!live2 && r2 == AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked, "evId2 must be revoked");
    }

    function testRefreshForeignEvidenceProofRenewsLiveRelianceAndRejectsInvalidRefreshes() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.refresh.leaf.1"));
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory unregisteredLeaf) =
            _createVestedSourceStateOnA(keccak256("source.refresh.unregistered"));

        vm.chainId(CHAIN_B);
        bytes32 nLeaf = anchorB.computeMerkleLeafNode(leaf);
        bytes32 nUnreg = anchorB.computeMerkleLeafNode(unregisteredLeaf);
        bytes32 root1 = _hashSortedPair(nLeaf, nUnreg);
        bytes32[] memory proofLeaf = new bytes32[](1);
        proofLeaf[0] = nUnreg;
        bytes32[] memory proofUnreg = new bytes32[](1);
        proofUnreg[0] = nLeaf;

        uint256 anchorId1 = _submitDefaultAnchor(1200, keccak256("block.1200"), root1, BASE_TIME, 1);
        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf, proofLeaf, 200);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);
        bytes32 histEvidenceHash = keccak256(abi.encode(stackB.evidenceRegistry.getEvidence(evidenceIdB)));

        bytes32 paramsHash = keccak256("refresh.params");
        uint64 validUntil = BASE_TIME + 1_000;
        bytes32 reqCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );
        uint256 targetStateId = _formAndVestTargetStateOnB(evidenceIdB, reqCommitment);

        AVARequestAllocation.RequestInput memory reqInput = AVARequestAllocation.RequestInput({
            recognisedStateId: targetStateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            validUntil: validUntil
        });
        vm.prank(sourceActorB);
        uint256 requestId = stackB.requestAllocation.createRequest(reqInput, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE));
        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(requestId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));

        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.RefreshDoesNotExtendExpiry.selector, BASE_TIME + 200, BASE_TIME + 200
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proofLeaf, 200);

        vm.warp(BASE_TIME + 250);
        (bool liveExpired, AVACrossKernelAnchor.ProofFailureReason reasonExpired) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            !liveExpired && reasonExpired == AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired,
            "expired proof must fail closed"
        );
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evidenceIdB));
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);

        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.ForeignProofNotLive.selector,
                anchorId1,
                AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired,
                AVAEventTime.Relation.After,
                AVAEventTime.Relation.Unknown
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proofLeaf, 200);

        // Anchor 2 includes the original occurrence after the proof on anchor 1 has expired.
        uint256 anchorId2 = _submitDefaultAnchor(1205, keccak256("block.1205"), root1, BASE_TIME + 250, 2);

        // Refreshing a different leaf would change its commitment and cannot update this proof.
        bytes32 unregCommitment = policyB.computeForeignEvidenceCommitment(APP_B, unregisteredLeaf, FINALITY_RULE_QBFT);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignProofNotRegistered.selector, APP_B, unregCommitment
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId2, unregisteredLeaf, proofUnreg, 300);

        // After refresh, the original evidence ID is usable again.
        (bytes32 refreshedCommitment, uint64 newExpiresAt) =
            policyB.refreshForeignEvidenceProof(APP_B, anchorId2, leaf, proofLeaf, 300);
        require(refreshedCommitment == commitment, "refreshed commitment must stay immutable");
        require(newExpiresAt == BASE_TIME + 550, "newExpiresAt mismatch");

        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory updatedProof =
            policyB.getForeignEvidenceProof(APP_B, commitment);
        require(updatedProof.anchorId == anchorId2 && updatedProof.expiresAt == BASE_TIME + 550, "proof not updated");

        require(
            keccak256(abi.encode(stackB.evidenceRegistry.getEvidence(evidenceIdB))) == histEvidenceHash,
            "evidence history must stay immutable"
        );
        (bool liveRefreshed, AVACrossKernelAnchor.ProofFailureReason reasonRefreshed) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(liveRefreshed && reasonRefreshed == AVACrossKernelAnchor.ProofFailureReason.None, "must be live");
        executorB.execute(stackB.requestAllocation, requestId, RESPONSE_CLASS, paramsHash);
        require(executorB.executions() == 1, "allocation must succeed after refresh");

        uint256 anchorId3 = _submitDefaultAnchor(1210, keccak256("block.1210"), root1, BASE_TIME + 250, 3);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.RefreshAnchorNotNewer.selector, anchorId2, anchorId1
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proofLeaf, 600);

        // Even a fresh anchor cannot renew a revoked occurrence.
        _submitRevocation(leaf.sourceRecognisedStateId, leaf.sourceTransitionId, 1212, keccak256("refresh.revoked"), 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.ForeignProofNotLive.selector,
                anchorId3,
                AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked,
                AVAEventTime.Relation.Unknown,
                AVAEventTime.Relation.Unknown
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId3, leaf, proofLeaf, 300);
    }

    function testRefreshPreventsExpiryDowngradeAndAllowsSameAnchorRecoveryAndInactiveRefresh() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.refresh.antigrief"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId1 = _submitDefaultAnchor(1250, keccak256("block.1250"), stateRoot, BASE_TIME, 1);

        // An early submitter registers a 10-second proof. Another caller can extend it on the same anchor.
        vm.prank(NON_ADMIN);
        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 10);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);

        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.RefreshDoesNotExtendExpiry.selector, BASE_TIME + 10, BASE_TIME + 10
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 10);

        (, uint64 extendedExpiresAt) = policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 1_800);
        require(extendedExpiresAt == BASE_TIME + 1_800, "same-anchor extension mismatch");
        require(
            policyB.getForeignEvidenceProof(APP_B, commitment).anchorId == anchorId1
                && policyB.getForeignEvidenceProof(APP_B, commitment).expiresAt == BASE_TIME + 1_800,
            "same-anchor proof metadata mismatch"
        );

        // A newer anchor arrives while the original proof is live.
        // The proposed two-second window would shorten the stored expiry.
        vm.warp(BASE_TIME + 60);
        uint256 anchorId2 = _submitDefaultAnchor(1255, keccak256("block.1255"), stateRoot, BASE_TIME + 60, 2);

        vm.prank(NON_ADMIN);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.RefreshDoesNotExtendExpiry.selector, BASE_TIME + 1_800, BASE_TIME + 62
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId2, leaf, proof, 2);

        // The failed refresh leaves the original proof intact and the newer anchor usable.
        require(
            policyB.getForeignEvidenceProof(APP_B, commitment).anchorId == anchorId1
                && policyB.getForeignEvidenceProof(APP_B, commitment).expiresAt == BASE_TIME + 1_800,
            "failed downgrade must not mutate proof"
        );
        (, uint64 upgradedExpiresAt) = policyB.refreshForeignEvidenceProof(APP_B, anchorId2, leaf, proof, 3_600);
        require(upgradedExpiresAt == BASE_TIME + 3_660, "honest refresh onto unburned #2 must succeed");

        // Deactivation makes the previous proof ineligible. A newer anchor can restore it with a shorter expiry.
        anchorB.deactivateAnchor(anchorId2, keccak256("deactivate.anchor2"));
        (bool liveAfterDeact, AVACrossKernelAnchor.ProofFailureReason rDeact) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            !liveAfterDeact && rDeact == AVACrossKernelAnchor.ProofFailureReason.AnchorInactive,
            "deactivated #2 must make proof inactive"
        );

        vm.warp(BASE_TIME + 70);
        uint256 anchorId3 = _submitDefaultAnchor(1260, keccak256("block.1260"), stateRoot, BASE_TIME + 70, 3);
        (, uint64 recoveredExpiresAt) = policyB.refreshForeignEvidenceProof(APP_B, anchorId3, leaf, proof, 600);
        require(recoveredExpiresAt == BASE_TIME + 670, "inactive proof recovery with shorter window must succeed");
        (bool liveRecovered, AVACrossKernelAnchor.ProofFailureReason rRecovered) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            liveRecovered && rRecovered == AVACrossKernelAnchor.ProofFailureReason.None,
            "proof must be live again after recovery onto #3"
        );
    }

    function testRefreshForeignEvidenceProofRepairsSameAnchorAfterNarrowingMaxFreshnessWindow() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.refresh.narrow.window"));

        vm.chainId(CHAIN_B);
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: 600,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 2
            })
        );

        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId1 = _submitDefaultAnchor(1600, keccak256("narrow.block.1600"), stateRoot, BASE_TIME, 1);

        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 600);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);
        (bool liveInitial, AVACrossKernelAnchor.ProofFailureReason rInitial) = policyB.isForeignEvidenceLive(evidenceIdB);
        require(liveInitial && rInitial == AVACrossKernelAnchor.ProofFailureReason.None, "initial 600s proof live");

        // The lower source maximum makes the existing 600-second proof ineligible.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: 300,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 2
            })
        );
        vm.warp(BASE_TIME + 10);
        (bool liveNarrowed, AVACrossKernelAnchor.ProofFailureReason rNarrowed) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(
            !liveNarrowed && rNarrowed == AVACrossKernelAnchor.ProofFailureReason.FreshnessWindowExceeded,
            "narrowed maxFreshnessWindowSeconds must invalidate 600s proof"
        );
        require(
            !stackB.evidenceRegistry.isEvidenceAvailableForPackage(evidenceIdB, stackB.packageId),
            "narrowed proof must be unavailable before repair"
        );

        // Repair the proof on the same anchor with an eligible window.
        vm.expectEmit(true, true, true, true, address(policyB));
        emit AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed(
            APP_B, commitment, anchorId1, anchorId1, BASE_TIME + 300, NON_ADMIN
        );
        vm.prank(NON_ADMIN);
        (bytes32 repairedCommitment, uint64 repairedExpiresAt) =
            policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 300);
        require(
            repairedCommitment == commitment && repairedExpiresAt == BASE_TIME + 300,
            "same-anchor repair return mismatch"
        );
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory repairedProof =
            policyB.getForeignEvidenceProof(APP_B, commitment);
        require(
            repairedProof.anchorId == anchorId1 && repairedProof.expiresAt == BASE_TIME + 300,
            "same-anchor repair metadata mismatch"
        );
        (bool liveRepaired, AVACrossKernelAnchor.ProofFailureReason rRepaired) =
            policyB.isForeignEvidenceLive(evidenceIdB);
        require(liveRepaired && rRepaired == AVACrossKernelAnchor.ProofFailureReason.None, "repaired proof live");
        require(
            stackB.evidenceRegistry.isEvidenceAvailableForPackage(evidenceIdB, stackB.packageId),
            "repaired evidence must be available"
        );

        // Once repaired, the live proof cannot be shortened.
        vm.prank(NON_ADMIN);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.RefreshDoesNotExtendExpiry.selector, BASE_TIME + 300, BASE_TIME + 200
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 200);

        vm.prank(NON_ADMIN);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.RefreshDoesNotExtendExpiry.selector, BASE_TIME + 300, BASE_TIME + 300
            )
        );
        policyB.refreshForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 300);

        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory finalProof =
            policyB.getForeignEvidenceProof(APP_B, commitment);
        require(
            finalProof.anchorId == anchorId1 && finalProof.expiresAt == BASE_TIME + 300,
            "failed refreshes must not mutate live proof"
        );
    }

    function testInvalidatingTransitionsUnblockedAfterExpiryAndRevocationWhilePositiveProgressionBlocked() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leafExp) =
            _createVestedSourceStateOnA(keccak256("source.s1.expired"));
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leafRev) =
            _createVestedSourceStateOnA(keccak256("source.s1.revoked"));

        vm.chainId(CHAIN_B);
        // Bind the policy as verification, evidence policy, allocation and transition guard to exercise each path through the kernel.
        bytes32 s1Workflow = keccak256("ava.crosskernel.s1.workflow.v1");
        AVACoreRulePackageRegistry.ModuleBinding[] memory s1Bindings =
            _coreBindings(new PermissiveApplicationModule(APP_B));
        s1Bindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(policyB));
        s1Bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(policyB));
        s1Bindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(policyB));
        uint256 s1PkgId = stackB.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_B, s1Workflow, ROLE_PACKAGE, _auth(APP_B, ROLE_PACKAGE), 1, keccak256("ck.s1"), "ck:s1"
            ),
            s1Bindings
        );
        stackB.kernel.bindTransitionGuard(s1PkgId, address(policyB));

        bytes32 n0 = anchorB.computeMerkleLeafNode(leafExp);
        bytes32 n1 = anchorB.computeMerkleLeafNode(leafRev);
        bytes32 root = _hashSortedPair(n0, n1);
        bytes32[] memory proofExp = new bytes32[](1);
        proofExp[0] = n1;
        bytes32[] memory proofRev = new bytes32[](1);
        proofRev[0] = n0;
        uint256 anchorId = _submitDefaultAnchor(1300, keccak256("block.1300"), root, BASE_TIME, 1);

        bytes32 commExp = policyB.registerForeignEvidenceProof(APP_B, anchorId, leafExp, proofExp, 200);
        bytes32 commRev = policyB.registerForeignEvidenceProof(APP_B, anchorId, leafRev, proofRev, MAX_FRESHNESS_WINDOW);
        uint256 evExp =
            _registerEvidenceForWorkflowOnB(s1Workflow, s1PkgId, commExp, policyB.FOREIGN_EVIDENCE_TYPE());
        uint256 evRev =
            _registerEvidenceForWorkflowOnB(s1Workflow, s1PkgId, commRev, policyB.FOREIGN_EVIDENCE_TYPE());

        uint256 stateExp = _formChallengeableForWorkflowOnB(s1Workflow, s1PkgId, evExp, keccak256("s1.obj.exp"));
        uint256 stateRev = _formChallengeableForWorkflowOnB(s1Workflow, s1PkgId, evRev, keccak256("s1.obj.rev"));

        vm.warp(BASE_TIME + 201);
        _submitRevocation(leafRev.sourceRecognisedStateId, leafRev.sourceTransitionId, 1305, keccak256("s1.rev"), 1);

        // Vesting requires live evidence regardless of whether expiry or revocation caused the loss.
        vm.prank(VERIFIER_ACTOR_B);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evExp,
                AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired
            )
        );
        stackB.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateExp,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("s1.vest.exp"),
                reasonURI: "ck:s1-vest-exp"
            })
        );

        vm.prank(VERIFIER_ACTOR_B);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evRev,
                AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked
            )
        );
        stackB.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateRev,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("s1.vest.rev"),
                reasonURI: "ck:s1-vest-rev"
            })
        );

        // Freezing remains available under either cause of evidence loss.
        vm.prank(VERIFIER_ACTOR_B);
        stackB.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateExp,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Frozen,
                reasonHash: keccak256("s1.freeze.exp"),
                reasonURI: "ck:s1-freeze-exp"
            })
        );
        require(
            stackB.kernel.getRecognisedStateReference(stateExp).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "expired state must allow Frozen transition"
        );

        vm.prank(VERIFIER_ACTOR_B);
        stackB.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateRev,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Frozen,
                reasonHash: keccak256("s1.freeze.rev"),
                reasonURI: "ck:s1-freeze-rev"
            })
        );
        require(
            stackB.kernel.getRecognisedStateReference(stateRev).status == AVACoreTypes.RecognisedStateStatus.Frozen,
            "revoked state must allow Frozen transition"
        );

        // Direct guard calls distinguish invalidation from unfreezing and restoration.
        policyB.validateTransition(
            s1PkgId,
            stateExp,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.Generic
        );
        policyB.validateTransition(
            s1PkgId,
            stateRev,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.Generic
        );

        vm.prank(VERIFIER_ACTOR_B);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evExp,
                AVACrossKernelAnchor.ProofFailureReason.FreshnessExpired
            )
        );
        stackB.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateExp,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("s1.unfreeze.exp"),
                reasonURI: "ck:s1-unfreeze-exp"
            })
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evRev,
                AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked
            )
        );
        policyB.validateTransition(
            s1PkgId,
            stateRev,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.RecognisedStateStatus.Restored,
            AVACoreTypes.TransitionKind.Restoration
        );
    }

    function _formChallengeableForWorkflowOnB(
        bytes32 workflowKey,
        uint256 pkgId,
        uint256 evidenceIdB,
        bytes32 objectCommitment
    ) private returns (uint256 stateId) {
        vm.prank(sourceActorB);
        uint256 objId = stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: workflowKey,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: objectCommitment,
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evidenceIdB,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: objectCommitment,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:s1-obj"
            })
        );

        vm.startPrank(VERIFIER_ACTOR_B);
        stateId = stackB.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("s1.form"),
                reasonURI: "ck:s1-form"
            })
        );
        stackB.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("s1.challengeable"),
                reasonURI: "ck:s1-ch"
            })
        );
        vm.stopPrank();
    }


    function testEip7702ContractSlotsRejectDesignatorAndNativeEcdsaAnchorerSucceeds() public {
        vm.chainId(CHAIN_B);
        address eip7702Slot = vm.addr(uint256(keccak256("crosskernel.7702.slot")));
        vm.etch(eip7702Slot, abi.encodePacked(bytes3(0xef0100), address(stackB.kernel)));
        require(eip7702Slot.code.length == 23 && !AVACoreTypes.hasContractCode(eip7702Slot), "7702 slot fixture");

        // Constructor slots that expect contract code reject EIP-7702 delegation designators.
        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVACrossKernelAnchor(AVAGovernanceKernel(eip7702Slot));

        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVACrossKernelEvidencePolicy(
            AVACrossKernelAnchor(eip7702Slot), bytes32(0), false, address(0), address(0), address(0)
        );

        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVACrossKernelEvidencePolicy(anchorB, bytes32(0), false, eip7702Slot, address(0), address(0));

        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVACrossKernelEvidencePolicy(anchorB, bytes32(0), false, address(0), eip7702Slot, address(0));

        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVACrossKernelEvidencePolicy(anchorB, bytes32(0), false, address(0), address(0), eip7702Slot);

        // ECDSA from an EIP-7702 account is still accepted for anchors, revocations and signed evidence.
        (uint256 sourceStateId, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("crosskernel.7702.claim"));

        vm.chainId(CHAIN_B);
        vm.etch(anchorer1, abi.encodePacked(bytes3(0xef0100), address(stackB.kernel)));
        vm.etch(sourceActorB, abi.encodePacked(bytes3(0xef0100), address(stackB.kernel)));
        require(anchorer1.code.length == 23 && !AVACoreTypes.hasContractCode(anchorer1), "anchorer1 must be 7702 EOA");
        require(
            sourceActorB.code.length == 23 && !AVACoreTypes.hasContractCode(sourceActorB),
            "sourceActorB must be 7702 EOA"
        );

        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(101, keccak256("block.7702"), stateRoot, BASE_TIME, 1);
        require(anchorId != 0, "7702 anchorer1 quorum anchor submission must succeed");

        bytes32 expectedCommitment = policyB.computeForeignEvidenceCommitment(APP_B, leaf, FINALITY_RULE_QBFT);
        AVAEvidenceRegistry.EvidenceRegistrationInput memory evInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP_B,
            workflowKey: WORKFLOW_B,
            packageId: stackB.packageId,
            roleKey: ROLE_SOURCE,
            subjectId: _auth(APP_B, ROLE_SOURCE),
            commitment: expectedCommitment,
            evidenceTypeHash: policyB.FOREIGN_EVIDENCE_TYPE(),
            disclosurePolicyId: stackB.disclosurePolicyId,
            authorityId: _auth(APP_B, ROLE_SOURCE),
            uri: "ck:7702-signed-foreign-ev"
        });
        bytes32 evNonce = keccak256("ck.7702.signed-ev.nonce");
        uint64 evDeadline = BASE_TIME + 1 hours;
        bytes32 evDigest =
            stackB.evidenceRegistry.signedEvidenceDigest(evInput, sourceActorB, evDeadline, evNonce);
        (uint256 evidenceId, bytes32 registeredCommitment) = policyB.registerSignedForeignEvidence(
            evInput,
            sourceActorB,
            evDeadline,
            evNonce,
            _signBytes(SOURCE_SIGNER_B_PK, evDigest),
            anchorId,
            leaf,
            proof,
            MAX_FRESHNESS_WINDOW
        );
        require(evidenceId != 0 && registeredCommitment == expectedCommitment, "7702 signed foreign evidence");
        (bool liveBefore,) = policyB.isForeignEvidenceLive(evidenceId);
        require(liveBefore, "7702 registered foreign evidence must be live");

        AVACrossKernelAnchor.RevocationInput memory revInput = AVACrossKernelAnchor.RevocationInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceRecognisedStateId: sourceStateId,
            sourceTransitionId: leaf.sourceTransitionId,
            revokedAtSourceBlock: 102,
            revocationReasonHash: keccak256("ck.7702.revoked"),
            revocationSequence: 1
        });
        bytes32 revDigest = anchorB.revocationDigest(revInput);
        address[] memory signers = new address[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = anchorer1;
        signers[1] = anchorer2;
        sigs[0] = _signBytes(ANCHORER_1_PK, revDigest);
        sigs[1] = _signBytes(ANCHORER_2_PK, revDigest);
        anchorB.recordUpstreamRevocation(revInput, signers, sigs);
        require(
            anchorB.isForeignRecognitionRevoked(
                APP_B, CHAIN_A, address(stackA.kernel), sourceStateId, leaf.sourceTransitionId
            ),
            "7702 anchorer1 revocation must record"
        );
    }

    function testEip712DomainAndDomainSeparatorTrackChainFork() public {
        vm.chainId(CHAIN_B);
        bytes32 domainTypeHash =
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
        bytes32 origSep = anchorB.domainSeparator();
        (
            bytes1 f0,
            string memory n0,
            string memory v0,
            uint256 cid0,
            address vc0,
            bytes32 salt0,
            uint256[] memory ext0
        ) = anchorB.eip712Domain();
        require(f0 == hex"0f" && cid0 == CHAIN_B && vc0 == address(anchorB), "orig eip712Domain");
        require(salt0 == bytes32(0) && ext0.length == 0, "orig salt/ext");
        bytes32 expectedOrigSep =
            keccak256(abi.encode(domainTypeHash, keccak256(bytes(n0)), keccak256(bytes(v0)), cid0, vc0));
        require(origSep == expectedOrigSep, "orig domainSeparator mismatch");

        AVACrossKernelAnchor.AnchorInput memory input = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 200,
            sourceBlockHash: keccak256("fork.block.200"),
            stateRoot: keccak256("fork.root.200"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME,
            anchorSequence: 1
        });
        bytes32 digestOld = anchorB.anchorDigest(input);
        address[] memory signers = new address[](2);
        bytes[] memory oldSigs = new bytes[](2);
        signers[0] = anchorer1;
        signers[1] = anchorer2;
        oldSigs[0] = _signBytes(ANCHORER_1_PK, digestOld);
        oldSigs[1] = _signBytes(ANCHORER_2_PK, digestOld);

        // Change the receiving chain ID to simulate a fork.
        uint256 forkedChainId = CHAIN_B + 777;
        vm.chainId(forkedChainId);

        (
            bytes1 f1,
            string memory n1,
            string memory v1,
            uint256 cid1,
            address vc1,
            bytes32 salt1,
            uint256[] memory ext1
        ) = anchorB.eip712Domain();
        require(f1 == hex"0f" && cid1 == forkedChainId && vc1 == address(anchorB), "forked eip712Domain");
        require(salt1 == bytes32(0) && ext1.length == 0, "forked salt/ext");

        bytes32 newSep = anchorB.domainSeparator();
        bytes32 expectedNewSep =
            keccak256(abi.encode(domainTypeHash, keccak256(bytes(n1)), keccak256(bytes(v1)), cid1, vc1));
        require(newSep == expectedNewSep && newSep != origSep, "forked domainSeparator parity mismatch");

        // Re-sign after the fork so the domain matches the new chain ID.
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorerSignature.selector, anchorer1));
        anchorB.submitAnchor(input, signers, oldSigs);

        bytes32 digestNew = anchorB.anchorDigest(input);
        require(digestNew != digestOld, "forked anchor digest must differ");
        bytes[] memory newSigs = new bytes[](2);
        newSigs[0] = _signBytes(ANCHORER_1_PK, digestNew);
        newSigs[1] = _signBytes(ANCHORER_2_PK, digestNew);
        uint256 anchorId = anchorB.submitAnchor(input, signers, newSigs);
        require(anchorId != 0, "forked-chain anchor submission must succeed");
    }

    function testCrossKernelBytecodeSizesUnderLimit() public view {
        uint256 anchorSize = address(anchorB).code.length;
        uint256 policySize = address(policyB).code.length;
        require(anchorSize > 0 && anchorSize <= MAX_EXTENSION_RUNTIME_BYTES, "AVACrossKernelAnchor exceeds size cap");
        require(
            policySize > 0 && policySize <= MAX_EXTENSION_RUNTIME_BYTES,
            "AVACrossKernelEvidencePolicy exceeds size cap"
        );
    }


    function testSourceCheckpointResetRecoveryReplayProtectionAndGuardrails() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.ckpt.checkpoint"));

        vm.chainId(CHAIN_B);
        // Require recent source confirmation so the test also checks that reset clears it.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: MAX_FRESHNESS_WINDOW,
                requireSyncConfirmation: true,
                syncConfirmationWindowSeconds: 120,
                anchorQuorum: 2
            })
        );

        bytes32 sourceKey = anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel));
        bytes32 ruleV2 = keccak256("ava.finality.qbft.2f+1.v2");
        bytes32 ruleV3 = keccak256("ava.finality.qbft.2f+1.v3");
        bytes32 reasonReset = keccak256("ckpt.recovery");

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector, sourceKey, uint256(0))
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(0, 0, 0, ruleV2, reasonReset));

        // Start from a valid checkpoint at block 100.
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        AVACrossKernelAnchor.AnchorInput memory goodInput1 = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 100,
            sourceBlockHash: keccak256("ckpt.block.100"),
            stateRoot: stateRoot,
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME,
            anchorSequence: 1
        });
        bytes32 goodDigest1 = anchorB.anchorDigest(goodInput1);
        address[] memory signers = new address[](2);
        bytes[] memory goodSigs1 = new bytes[](2);
        signers[0] = anchorer1;
        signers[1] = anchorer3;
        goodSigs1[0] = _signBytes(ANCHORER_1_PK, goodDigest1);
        goodSigs1[1] = _signBytes(ANCHORER_3_PK, goodDigest1);
        uint256 anchorId1 = anchorB.submitAnchor(goodInput1, signers, goodSigs1);
        require(anchorB.usedAnchorDigests(goodDigest1), "goodDigest1 must be marked used");

        uint256 evidenceIdB;
        {
            bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf, proof, MAX_FRESHNESS_WINDOW);
            evidenceIdB = _registerForeignEvidenceOnB(commitment);
        }

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector, sourceKey, anchorId1)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(50, 0, BASE_TIME, ruleV2, reasonReset));

        // A mistaken anchor at the maximum block and sequence prevents any strictly greater submission.
        vm.warp(BASE_TIME + 10);
        AVACrossKernelAnchor.AnchorInput memory badInput = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: type(uint64).max,
            sourceBlockHash: keccak256("ckpt.block.max"),
            stateRoot: keccak256("ckpt.root.max"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME + 10,
            anchorSequence: type(uint64).max
        });
        bytes32 badDigest = anchorB.anchorDigest(badInput);
        bytes[] memory badSigs = new bytes[](2);
        badSigs[0] = _signBytes(ANCHORER_1_PK, badDigest);
        badSigs[1] = _signBytes(ANCHORER_3_PK, badDigest);
        uint256 badAnchorId = anchorB.submitAnchor(badInput, signers, badSigs);
        require(anchorB.usedAnchorDigests(badDigest), "badDigest must be marked used");

        AVACrossKernelAnchor.AnchorInput memory wedgedInput = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 101,
            sourceBlockHash: keccak256("ckpt.block.101"),
            stateRoot: stateRoot,
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME + 10,
            anchorSequence: 2
        });
        bytes32 wedgedDigest = anchorB.anchorDigest(wedgedInput);
        bytes[] memory wedgedSigs = new bytes[](2);
        wedgedSigs[0] = _signBytes(ANCHORER_1_PK, wedgedDigest);
        wedgedSigs[1] = _signBytes(ANCHORER_3_PK, wedgedDigest);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.NonMonotonicSourceBlock.selector, type(uint64).max, uint64(101)
            )
        );
        anchorB.submitAnchor(wedgedInput, signers, wedgedSigs);

        // Disabling the source leaves the latest-anchor deactivation requirement in force.
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector, sourceKey, badAnchorId)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME, ruleV2, reasonReset));

        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), false);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector, sourceKey, badAnchorId)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME, ruleV2, reasonReset));
        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), true);

        anchorB.deactivateAnchor(badAnchorId, keccak256("ckpt.deactivate.bad"));

        // Exercise invalid reason and rule hashes, authority, source, and rollback values.
        {
            vm.expectRevert(AVACoreTypes.EmptyValue.selector);
            anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME, ruleV2, bytes32(0)));

            vm.expectRevert(AVACoreTypes.EmptyValue.selector);
            anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME, bytes32(0), reasonReset));

            vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidCheckpointReset.selector, sourceKey));
            anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME, FINALITY_RULE_QBFT, reasonReset));

            vm.prank(NON_ADMIN);
            vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAdmin.selector, NON_ADMIN));
            anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME, ruleV2, reasonReset));

            bytes32 missingKey = anchorB.computeSourceKey(APP_B, CHAIN_A + 99, address(stackA.kernel));
            vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.SourceNotConfigured.selector, missingKey));
            anchorB.resetSourceCheckpoint(
                AVACrossKernelAnchor.CheckpointResetInput({
                    localAppId: APP_B,
                    sourceChainId: CHAIN_A + 99,
                    sourceKernel: address(stackA.kernel),
                    newLatestSourceBlockNumber: 0,
                    newLatestAnchorSequence: 0,
                    newLatestSourceTimestamp: 0,
                    newFinalityRuleHash: ruleV2,
                    reasonHash: reasonReset
                })
            );

            vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidCheckpointReset.selector, sourceKey));
            anchorB.resetSourceCheckpoint(
                _resetCheckpointInput(type(uint64).max, type(uint64).max, BASE_TIME + 10, ruleV2, reasonReset)
            );

            // Rolling back the other fields cannot offset a forward timestamp.
            vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidCheckpointReset.selector, sourceKey));
            anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME + 11, ruleV2, reasonReset));
        }

        // Check checkpoint values, rule retirement and the reset event together.
        vm.expectEmit(true, true, false, true, address(anchorB));
        emit AVACrossKernelAnchor.SourceCheckpointReset(
            sourceKey,
            APP_B,
            type(uint64).max,
            type(uint64).max,
            BASE_TIME + 10,
            100,
            1,
            BASE_TIME,
            FINALITY_RULE_QBFT,
            ruleV2,
            reasonReset,
            address(this)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 1, BASE_TIME, ruleV2, reasonReset));

        {
            AVACrossKernelAnchor.SourceConfig memory cfgAfter =
                anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel));
            require(cfgAfter.latestSourceBlockNumber == 100, "block watermark not rolled back");
            require(cfgAfter.latestAnchorSequence == 1, "sequence watermark not rolled back");
            require(cfgAfter.latestSourceTimestamp == BASE_TIME, "timestamp watermark not rolled back");
            require(cfgAfter.latestSyncConfirmedAt == 0, "latestSyncConfirmedAt must be zeroed");
            require(cfgAfter.finalityRuleHash == ruleV2, "finalityRuleHash not rotated");
            require(anchorB.retiredFinalityRuleHashes(sourceKey, FINALITY_RULE_QBFT), "old finalityRuleHash not retired");
            require(!anchorB.retiredFinalityRuleHashes(sourceKey, ruleV2), "new finalityRuleHash must not be retired");

            // The earlier active anchor loses eligibility under the replacement rule.
            (bool liveBeforeFresh, AVACrossKernelAnchor.ProofFailureReason rBeforeFresh) =
                policyB.isForeignEvidenceLive(evidenceIdB);
            require(
                !liveBeforeFresh && rBeforeFresh == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                "earlier active anchor must fail FinalityRuleChanged after checkpoint reset"
            );
        }

        // Both submitted and unused old-rule digests fail under the new configuration.
        // The previous submission remains in usedAnchorDigests.
        require(!anchorB.usedAnchorDigests(wedgedDigest), "wedgedDigest was never submitted");
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleMismatch.selector, ruleV2, FINALITY_RULE_QBFT)
        );
        anchorB.submitAnchor(wedgedInput, signers, wedgedSigs);

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleMismatch.selector, ruleV2, FINALITY_RULE_QBFT)
        );
        anchorB.submitAnchor(badInput, signers, badSigs);
        require(anchorB.usedAnchorDigests(badDigest), "badDigest must remain marked used");

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, FINALITY_RULE_QBFT)
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: MAX_FRESHNESS_WINDOW,
                requireSyncConfirmation: true,
                syncConfirmationWindowSeconds: 120,
                anchorQuorum: 2
            })
        );

        // A new signature under the replacement rule lets the source resume.
        vm.warp(BASE_TIME + 20);
        uint256 recoveredAnchorId =
            _submitAnchorWithRule(101, keccak256("ckpt.block.101"), stateRoot, ruleV2, BASE_TIME + 20, 2);
        require(recoveredAnchorId == badAnchorId + 1, "recovered anchorId mismatch");
        {
            AVACrossKernelAnchor.SourceConfig memory cfgRecovered =
                anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel));
            require(
                cfgRecovered.latestSourceBlockNumber == 101 && cfgRecovered.latestAnchorSequence == 2
                    && cfgRecovered.latestSourceTimestamp == BASE_TIME + 20
                    && cfgRecovered.latestSyncConfirmedAt == BASE_TIME + 20
                    && cfgRecovered.finalityRuleHash == ruleV2,
                "recovered watermarks mismatch"
            );
            // A proof under the replacement rule is live while the old evidence stays ineligible.
            (bool oldStillDead, AVACrossKernelAnchor.ProofFailureReason oldReason) =
                policyB.isForeignEvidenceLive(evidenceIdB);
            require(
                !oldStillDead && oldReason == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                "retired-rule proof must stay non-live after recovery"
            );
            bytes32 commitmentV2 =
                policyB.registerForeignEvidenceProof(APP_B, recoveredAnchorId, leaf, proof, MAX_FRESHNESS_WINDOW);
            uint256 evidenceIdV2 = _registerForeignEvidenceOnB(commitmentV2);
            (bool liveRecovered, AVACrossKernelAnchor.ProofFailureReason rRecovered) =
                policyB.isForeignEvidenceLive(evidenceIdV2);
            require(liveRecovered && rRecovered == AVACrossKernelAnchor.ProofFailureReason.None, "live recovery failed");
        }

        // Repeat recovery for a disabled source. It still requires deactivation and preserves digest history.
        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), false);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector, sourceKey, recoveredAnchorId
            )
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(0, 0, 0, ruleV3, reasonReset));

        anchorB.deactivateAnchor(recoveredAnchorId, keccak256("ckpt.deactivate.recovered"));

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, FINALITY_RULE_QBFT)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(0, 0, 0, FINALITY_RULE_QBFT, reasonReset));

        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidCheckpointReset.selector, sourceKey));
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(102, 1, BASE_TIME, ruleV3, reasonReset));
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidCheckpointReset.selector, sourceKey));
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(100, 3, BASE_TIME, ruleV3, reasonReset));

        anchorB.resetSourceCheckpoint(_resetCheckpointInput(0, 0, 0, ruleV3, keccak256("ckpt.full.reset")));
        {
            AVACrossKernelAnchor.SourceConfig memory cfgFullReset =
                anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel));
            require(cfgFullReset.latestSyncConfirmedAt == 0, "disabled reset must zero latestSyncConfirmedAt");
            require(cfgFullReset.finalityRuleHash == ruleV3, "full reset must rotate to ruleV3");
            require(anchorB.retiredFinalityRuleHashes(sourceKey, ruleV2), "ruleV2 must be retired");
        }

        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), true);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleMismatch.selector, ruleV3, FINALITY_RULE_QBFT)
        );
        anchorB.submitAnchor(goodInput1, signers, goodSigs1);
        require(anchorB.usedAnchorDigests(goodDigest1), "goodDigest1 must remain marked used");

        vm.warp(BASE_TIME + 25);
        uint256 anchorV3 =
            _submitAnchorWithRule(1, keccak256("ckpt.block.v3.1"), stateRoot, ruleV3, BASE_TIME + 25, 1);
        require(anchorV3 == recoveredAnchorId + 1, "ruleV3 anchor must succeed");
    }

    function testSourceCheckpointResetPreventsDualActiveTimelinesAndDisabledBypass() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.ckpt.dual.timeline"));

        vm.chainId(CHAIN_B);
        bytes32 sourceKey = anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel));
        bytes32 ruleV2 = keccak256("ava.finality.dual.v2");
        bytes32 ruleV3 = keccak256("ava.finality.dual.v3");
        bytes32 reason = keccak256("ckpt.dual.reset");

        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), false);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector, sourceKey, uint256(0))
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(0, 0, 0, ruleV2, reason));
        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), true);

        // Place one earlier anchor below the reset checkpoint and one above it.
        // The third anchor is the latest and will be deactivated for reset.
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId1 = _submitDefaultAnchor(100, keccak256("dual.blk.100"), stateRoot, BASE_TIME, 1);
        vm.warp(BASE_TIME + 5);
        uint256 anchorId2 = _submitDefaultAnchor(200, keccak256("dual.blk.200"), stateRoot, BASE_TIME + 5, 2);
        vm.warp(BASE_TIME + 10);
        uint256 anchorId3 = _submitDefaultAnchor(300, keccak256("dual.blk.300"), stateRoot, BASE_TIME + 10, 3);

        // Keep a signed old-rule anchor unsubmitted inside the range reopened by rollback.
        AVACrossKernelAnchor.AnchorInput memory presignedOldRule = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 160,
            sourceBlockHash: keccak256("dual.blk.presigned.160"),
            stateRoot: stateRoot,
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME + 10,
            anchorSequence: 2
        });
        address[] memory presignedSigners = new address[](2);
        bytes[] memory presignedSigs = new bytes[](2);
        {
            bytes32 presignedDigest = anchorB.anchorDigest(presignedOldRule);
            presignedSigners[0] = anchorer1;
            presignedSigners[1] = anchorer3;
            presignedSigs[0] = _signBytes(ANCHORER_1_PK, presignedDigest);
            presignedSigs[1] = _signBytes(ANCHORER_3_PK, presignedDigest);
            require(!anchorB.usedAnchorDigests(presignedDigest), "pre-signed anchor must be unsubmitted");
        }

        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), false);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.SourceCheckpointResetForbidden.selector, sourceKey, anchorId3)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, ruleV2, reason));
        anchorB.setSourceEnabled(APP_B, CHAIN_A, address(stackA.kernel), true);

        {
            (bool live1Before,,,) = anchorB.evaluateForeignProof(
                APP_B, anchorId1, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + MAX_FRESHNESS_WINDOW
            );
            (bool live2Before,,,) = anchorB.evaluateForeignProof(
                APP_B,
                anchorId2,
                leaf.sourceRecognisedStateId,
                leaf.sourceTransitionId,
                BASE_TIME + 5 + MAX_FRESHNESS_WINDOW
            );
            require(live1Before && live2Before, "anchorId1 and anchorId2 must be live before reset");
        }

        // Leave both earlier anchors active in storage across the reset.
        anchorB.deactivateAnchor(anchorId3, keccak256("dual.deact.3"));

        vm.expectRevert(AVACoreTypes.EmptyValue.selector);
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, bytes32(0), reason));

        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidCheckpointReset.selector, sourceKey));
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, FINALITY_RULE_QBFT, reason));

        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, ruleV2, reason));

        // Both prior anchors lose eligibility regardless of their position relative to the reset checkpoint.
        require(anchorB.getAnchor(anchorId1).active && anchorB.getAnchor(anchorId2).active, "still active in storage");
        {
            (bool live1After, AVACrossKernelAnchor.ProofFailureReason reason1After,,) = anchorB.evaluateForeignProof(
                APP_B, anchorId1, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + MAX_FRESHNESS_WINDOW
            );
            (bool live2After, AVACrossKernelAnchor.ProofFailureReason reason2After,,) = anchorB.evaluateForeignProof(
                APP_B,
                anchorId2,
                leaf.sourceRecognisedStateId,
                leaf.sourceTransitionId,
                BASE_TIME + 5 + MAX_FRESHNESS_WINDOW
            );
            require(
                !live1After && reason1After == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                "anchor below reset watermark must fail FinalityRuleChanged"
            );
            require(
                !live2After && reason2After == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                "anchor above reset watermark must fail FinalityRuleChanged"
            );
        }

        // The previously signed submission still fails under the retired rule.
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleMismatch.selector, ruleV2, FINALITY_RULE_QBFT)
        );
        anchorB.submitAnchor(presignedOldRule, presignedSigners, presignedSigs);

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, FINALITY_RULE_QBFT)
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, MAX_FRESHNESS_WINDOW, false, 0, 2
            )
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(APP_B, CHAIN_A, address(stackA.kernel), ruleV2, 1_800, false, 0, 2)
        );

        // An anchor under the new rule becomes live while the old anchors remain ineligible.
        vm.warp(BASE_TIME + 15);
        uint256 freshAnchorId =
            _submitAnchorWithRule(160, keccak256("dual.blk.fresh.160"), stateRoot, ruleV2, BASE_TIME + 15, 2);
        {
            bytes32 freshCommitment = policyB.registerForeignEvidenceProof(APP_B, freshAnchorId, leaf, proof, 1_800);
            uint256 freshEvidenceId = _registerForeignEvidenceOnB(freshCommitment);
            (bool freshLive, AVACrossKernelAnchor.ProofFailureReason freshReason) =
                policyB.isForeignEvidenceLive(freshEvidenceId);
            require(freshLive && freshReason == AVACrossKernelAnchor.ProofFailureReason.None, "fresh ruleV2 proof live");

            (bool live1Post, AVACrossKernelAnchor.ProofFailureReason reason1Post,,) = anchorB.evaluateForeignProof(
                APP_B, anchorId1, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + 1_800
            );
            (bool live2Post, AVACrossKernelAnchor.ProofFailureReason reason2Post,,) = anchorB.evaluateForeignProof(
                APP_B, anchorId2, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + 5 + 1_800
            );
            require(
                !live1Post && reason1Post == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                "anchorId1 must stay non-live after new anchor"
            );
            require(
                !live2Post && reason2Post == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                "anchorId2 must stay non-live after new anchor"
            );
        }

        // After deactivation, reset must still reject a retired rule. A rule that has never been used succeeds.
        anchorB.deactivateAnchor(freshAnchorId, keccak256("dual.deact.fresh"));
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, FINALITY_RULE_QBFT)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, FINALITY_RULE_QBFT, reason));

        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, ruleV3, reason));
        require(anchorB.retiredFinalityRuleHashes(sourceKey, ruleV2), "ruleV2 must be retired");
        require(
            anchorB.getSourceConfig(APP_B, CHAIN_A, address(stackA.kernel)).finalityRuleHash == ruleV3,
            "ruleV3 must be active"
        );
    }

    function testSourceCheckpointResetRetiresAllPriorRulesAndBlocksIntakeAndBounce() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf1) =
            _createVestedSourceStateOnA(keccak256("source.ckpt.multirule.1"));
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf2) =
            _createVestedSourceStateOnA(keccak256("source.ckpt.multirule.2"));

        vm.chainId(CHAIN_B);
        bytes32 sourceKey = anchorB.computeSourceKey(APP_B, CHAIN_A, address(stackA.kernel));
        bytes32 ruleV3 = keccak256("ava.finality.multirule.v3");
        bytes32 ruleDummy = keccak256("ava.finality.multirule.dummy");
        bytes32 ruleV4 = keccak256("ava.finality.multirule.v4");
        bytes32 reason = keccak256("ckpt.multirule.reset");

        bytes32 stateRoot;
        bytes32[] memory proof1 = new bytes32[](1);
        bytes32[] memory proof2 = new bytes32[](1);
        {
            bytes32 n0 = anchorB.computeMerkleLeafNode(leaf1);
            bytes32 n1 = anchorB.computeMerkleLeafNode(leaf2);
            stateRoot = _hashSortedPair(n0, n1);
            proof1[0] = n1;
            proof2[0] = n0;
        }

        // Keep two active anchors under the first finality rule.
        uint256 anchorId1 = _submitDefaultAnchor(100, keccak256("mr.blk.100"), stateRoot, BASE_TIME, 1);
        policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf1, proof1, 600);
        vm.warp(BASE_TIME + 5);
        uint256 anchorId2 = _submitDefaultAnchor(200, keccak256("mr.blk.200"), stateRoot, BASE_TIME + 5, 2);

        // Change the configured rule before incident recovery.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_L1, MAX_FRESHNESS_WINDOW, false, 0, 2
            )
        );
        vm.warp(BASE_TIME + 10);
        uint256 anchorId3 =
            _submitAnchorWithRule(300, keccak256("mr.blk.300"), stateRoot, FINALITY_RULE_L1, BASE_TIME + 10, 3);
        anchorB.deactivateAnchor(anchorId3, keccak256("mr.deact.3"));

        // Reset also rejects a rule that was configured earlier in the current epoch.
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, FINALITY_RULE_QBFT)
        );
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, FINALITY_RULE_QBFT, reason));

        // A reset retires the current and previously configured rules together.
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 5, ruleV3, reason));
        require(anchorB.retiredFinalityRuleHashes(sourceKey, FINALITY_RULE_QBFT), "prior R1 must be retired");
        require(anchorB.retiredFinalityRuleHashes(sourceKey, FINALITY_RULE_L1), "current R2 must be retired");
        require(!anchorB.retiredFinalityRuleHashes(sourceKey, ruleV3), "fresh ruleV3 must be active");

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, FINALITY_RULE_QBFT)
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_QBFT, MAX_FRESHNESS_WINDOW, false, 0, 2
            )
        );
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, FINALITY_RULE_L1)
        );
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), FINALITY_RULE_L1, MAX_FRESHNESS_WINDOW, false, 0, 2
            )
        );

        // Intake and refresh fail on both previous anchors, including the one below the reset checkpoint.
        {
            bytes memory expectedErr = abi.encodeWithSelector(
                AVACrossKernelAnchor.FinalityRuleMismatch.selector, ruleV3, FINALITY_RULE_QBFT
            );
            vm.expectRevert(expectedErr);
            anchorB.verifyForeignLeafInclusion(APP_B, anchorId1, leaf2, proof2, 600);

            vm.expectRevert(expectedErr);
            policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf2, proof2, 600);

            vm.expectRevert(expectedErr);
            policyB.registerForeignEvidenceProof(APP_B, anchorId2, leaf2, proof2, 600);

            vm.expectRevert(expectedErr);
            policyB.refreshForeignEvidenceProof(APP_B, anchorId2, leaf1, proof1, 600);
        }

        {
            AVACrossKernelAnchor.AnchorInput memory oldR1Input = AVACrossKernelAnchor.AnchorInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                sourceBlockNumber: 160,
                sourceBlockHash: keccak256("mr.presigned.r1.160"),
                stateRoot: stateRoot,
                finalityRuleHash: FINALITY_RULE_QBFT,
                sourceTimestamp: BASE_TIME + 10,
                anchorSequence: 2
            });
            bytes32 oldR1Digest = anchorB.anchorDigest(oldR1Input);
            address[] memory signers = new address[](2);
            bytes[] memory sigs = new bytes[](2);
            signers[0] = anchorer1;
            signers[1] = anchorer3;
            sigs[0] = _signBytes(ANCHORER_1_PK, oldR1Digest);
            sigs[1] = _signBytes(ANCHORER_3_PK, oldR1Digest);
            vm.expectRevert(
                abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleMismatch.selector, ruleV3, FINALITY_RULE_QBFT)
            );
            anchorB.submitAnchor(oldR1Input, signers, sigs);
        }

        // Try to reuse rule V3 by first switching the configuration to a temporary rule.
        // The reset must still reject V3 because the source already used it.
        vm.warp(BASE_TIME + 15);
        uint256 anchorId4 = _submitAnchorWithRule(160, keccak256("mr.blk.160"), stateRoot, ruleV3, BASE_TIME + 15, 2);
        vm.warp(BASE_TIME + 20);
        uint256 anchorId5 = _submitAnchorWithRule(170, keccak256("mr.blk.170"), stateRoot, ruleV3, BASE_TIME + 20, 3);
        anchorB.deactivateAnchor(anchorId5, keccak256("mr.deact.5"));

        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput(
                APP_B, CHAIN_A, address(stackA.kernel), ruleDummy, MAX_FRESHNESS_WINDOW, false, 0, 2
            )
        );
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.FinalityRuleRetired.selector, sourceKey, ruleV3));
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 10, ruleV3, reason));

        // The successful reset retires both the former live rule and the temporary one.
        anchorB.resetSourceCheckpoint(_resetCheckpointInput(150, 1, BASE_TIME + 10, ruleV4, reason));
        require(anchorB.retiredFinalityRuleHashes(sourceKey, ruleV3), "ruleV3 must be retired");
        require(anchorB.retiredFinalityRuleHashes(sourceKey, ruleDummy), "ruleDummy must be retired");
        {
            (bool live4, AVACrossKernelAnchor.ProofFailureReason reason4,,) = anchorB.evaluateForeignProof(
                APP_B, anchorId4, leaf1.sourceRecognisedStateId, leaf1.sourceTransitionId, BASE_TIME + 15 + 600
            );
            require(
                !live4 && reason4 == AVACrossKernelAnchor.ProofFailureReason.FinalityRuleChanged,
                "A4 under ruleV3 must fail FinalityRuleChanged after bounce-resistant reset"
            );
        }
    }

    function _resetCheckpointInput(uint64 newBlk, uint64 newSeq, uint64 newTs, bytes32 newRule, bytes32 reasonHash)
        private
        view
        returns (AVACrossKernelAnchor.CheckpointResetInput memory)
    {
        return AVACrossKernelAnchor.CheckpointResetInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            newLatestSourceBlockNumber: newBlk,
            newLatestAnchorSequence: newSeq,
            newLatestSourceTimestamp: newTs,
            newFinalityRuleHash: newRule,
            reasonHash: reasonHash
        });
    }


    function testSignedForeignEvidenceAutoRefreshDefeatsFrontRunWithoutDowngrade() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.autorefresh.frontrun"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId1 = _submitDefaultAnchor(1500, keccak256("autorefresh.block.1500"), stateRoot, BASE_TIME, 1);

        bytes32 expectedCommitment = policyB.computeForeignEvidenceCommitment(APP_B, leaf, FINALITY_RULE_QBFT);

        // Register the same proof first with only two seconds of freshness.
        vm.prank(NON_ADMIN);
        policyB.registerForeignEvidenceProof(APP_B, anchorId1, leaf, proof, 2);
        require(
            policyB.getForeignEvidenceProof(APP_B, expectedCommitment).expiresAt == BASE_TIME + 2,
            "frontrun short window setup"
        );

        // Signed admission extends the proof to the full window and emits a refresh event.
        vm.expectEmit(true, true, true, true, address(policyB));
        emit AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed(
            APP_B, expectedCommitment, anchorId1, anchorId1, BASE_TIME + MAX_FRESHNESS_WINDOW, address(this)
        );
        uint256 evId1 = _registerSignedForeignEvidenceOnB(
            expectedCommitment,
            keccak256("autorefresh.nonce.1"),
            BASE_TIME + 500,
            anchorId1,
            leaf,
            proof,
            MAX_FRESHNESS_WINDOW
        );
        require(evId1 != 0, "victim signed evidence must register");
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory pAfterFrontRun =
            policyB.getForeignEvidenceProof(APP_B, expectedCommitment);
        require(
            pAfterFrontRun.anchorId == anchorId1 && pAfterFrontRun.expiresAt == BASE_TIME + MAX_FRESHNESS_WINDOW,
            "victim proof must auto-refresh to full 3600s"
        );

        // Use the evidence after the early submitter's window would have expired.
        vm.warp(BASE_TIME + 10);
        (bool liveAfter2s,) = policyB.isForeignEvidenceLive(evId1);
        require(liveAfter2s, "evidence must remain live beyond frontrunner 2s window");

        // Admission on the same anchor with a shorter window succeeds and preserves the stored proof.
        // The call emits no refresh event.
        vm.recordLogs();
        uint256 evId2 = _registerSignedForeignEvidenceOnB(
            expectedCommitment, keccak256("autorefresh.nonce.2"), BASE_TIME + 500, anchorId1, leaf, proof, 20
        );
        require(evId2 == evId1 + 1, "duplicate signed evidence with shorter window must succeed");
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory pNoDowngrade1 =
            policyB.getForeignEvidenceProof(APP_B, expectedCommitment);
        require(
            pNoDowngrade1.anchorId == anchorId1 && pNoDowngrade1.expiresAt == BASE_TIME + MAX_FRESHNESS_WINDOW,
            "live proof must NEVER be downgraded on same anchor"
        );
        _assertNoEventEmitted(vm.getRecordedLogs(), AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed.selector);

        // A newer anchor with an earlier expiry also leaves the live proof intact.
        uint256 anchorId2 = _submitDefaultAnchor(1505, keccak256("autorefresh.block.1505"), stateRoot, BASE_TIME + 10, 2);
        vm.recordLogs();
        uint256 evId3 = _registerSignedForeignEvidenceOnB(
            expectedCommitment, keccak256("autorefresh.nonce.3"), BASE_TIME + 500, anchorId2, leaf, proof, 100
        );
        require(evId3 == evId2 + 1, "duplicate signed evidence on newer anchor with shorter expiry must succeed");
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory pNoDowngrade2 =
            policyB.getForeignEvidenceProof(APP_B, expectedCommitment);
        require(
            pNoDowngrade2.anchorId == anchorId1 && pNoDowngrade2.expiresAt == BASE_TIME + MAX_FRESHNESS_WINDOW,
            "live proof must NEVER be downgraded on newer anchor"
        );
        _assertNoEventEmitted(vm.getRecordedLogs(), AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed.selector);

        // A later signed admission refreshes an expired proof on a newer eligible anchor.
        vm.warp(BASE_TIME + MAX_FRESHNESS_WINDOW + 5);
        (bool liveExpired,) = policyB.isForeignEvidenceLive(evId1);
        require(!liveExpired, "evId1 must be expired");
        uint256 anchorId3 = _submitDefaultAnchor(
            1510, keccak256("autorefresh.block.1510"), stateRoot, BASE_TIME + MAX_FRESHNESS_WINDOW + 5, 3
        );
        uint64 exp3 = BASE_TIME + MAX_FRESHNESS_WINDOW + 5 + 1_200;
        vm.expectEmit(true, true, true, true, address(policyB));
        emit AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed(
            APP_B, expectedCommitment, anchorId3, anchorId1, exp3, address(this)
        );
        uint256 evId4 = _registerSignedForeignEvidenceOnB(
            expectedCommitment,
            keccak256("autorefresh.nonce.4"),
            BASE_TIME + MAX_FRESHNESS_WINDOW + 500,
            anchorId3,
            leaf,
            proof,
            1_200
        );
        require(evId4 == evId3 + 1, "post-expiry signed re-registration must succeed");
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory pPostExp =
            policyB.getForeignEvidenceProof(APP_B, expectedCommitment);
        require(pPostExp.anchorId == anchorId3 && pPostExp.expiresAt == exp3, "post-expiry proof not refreshed");
        (bool livePostExp,) = policyB.isForeignEvidenceLive(evId1);
        require(livePostExp, "post-expiry proof must be live again");

        // A deactivated anchor allows recovery with an earlier expiry.
        anchorB.deactivateAnchor(anchorId3, keccak256("autorefresh.deactivate.anchor3"));
        (bool liveDeact, AVACrossKernelAnchor.ProofFailureReason rDeact) = policyB.isForeignEvidenceLive(evId4);
        require(
            !liveDeact && rDeact == AVACrossKernelAnchor.ProofFailureReason.AnchorInactive,
            "deactivated anchor must make proof inactive"
        );
        vm.warp(BASE_TIME + MAX_FRESHNESS_WINDOW + 20);
        uint256 anchorId4 = _submitDefaultAnchor(
            1515, keccak256("autorefresh.block.1515"), stateRoot, BASE_TIME + MAX_FRESHNESS_WINDOW + 20, 4
        );
        uint64 exp4 = BASE_TIME + MAX_FRESHNESS_WINDOW + 20 + 600; // The recovered proof expires earlier than the proof it replaces.
        require(exp4 < exp3, "test setup requires shorter expiry on recovery");
        vm.expectEmit(true, true, true, true, address(policyB));
        emit AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed(
            APP_B, expectedCommitment, anchorId4, anchorId3, exp4, address(this)
        );
        uint256 evId5 = _registerSignedForeignEvidenceOnB(
            expectedCommitment,
            keccak256("autorefresh.nonce.5"),
            BASE_TIME + MAX_FRESHNESS_WINDOW + 500,
            anchorId4,
            leaf,
            proof,
            600
        );
        require(evId5 == evId4 + 1, "post-deactivation signed re-registration must succeed");
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory pPostDeact =
            policyB.getForeignEvidenceProof(APP_B, expectedCommitment);
        require(pPostDeact.anchorId == anchorId4 && pPostDeact.expiresAt == exp4, "post-deactivation refresh mismatch");
        (bool livePostDeact,) = policyB.isForeignEvidenceLive(evId5);
        require(livePostDeact, "post-deactivation proof must be live again");

        // Reducing the source maximum invalidates the stored window.
        // Signed admission repairs the proof on the same anchor with a valid shorter window.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: 300,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 2
            })
        );
        (bool liveNarrowed, AVACrossKernelAnchor.ProofFailureReason rNarrowed) = policyB.isForeignEvidenceLive(evId5);
        require(
            !liveNarrowed && rNarrowed == AVACrossKernelAnchor.ProofFailureReason.FreshnessWindowExceeded,
            "narrowed maxFreshnessWindowSeconds must invalidate existing proof"
        );
        uint64 exp4Repaired = BASE_TIME + MAX_FRESHNESS_WINDOW + 20 + 300;
        vm.expectEmit(true, true, true, true, address(policyB));
        emit AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed(
            APP_B, expectedCommitment, anchorId4, anchorId4, exp4Repaired, address(this)
        );
        uint256 evId6 = _registerSignedForeignEvidenceOnB(
            expectedCommitment,
            keccak256("autorefresh.nonce.6"),
            BASE_TIME + MAX_FRESHNESS_WINDOW + 500,
            anchorId4,
            leaf,
            proof,
            300
        );
        require(evId6 == evId5 + 1, "repaired signed re-registration must succeed");
        (bool liveRepaired,) = policyB.isForeignEvidenceLive(evId6);
        require(liveRepaired, "repaired proof must be live again");

        // Signed admission on an older eligible anchor can succeed while the proof stays on its current anchor.
        vm.warp(BASE_TIME + MAX_FRESHNESS_WINDOW + 25);
        uint256 anchorId5 = _submitDefaultAnchor(
            1520, keccak256("autorefresh.block.1520"), stateRoot, BASE_TIME + MAX_FRESHNESS_WINDOW + 25, 5
        );
        uint64 exp5 = BASE_TIME + MAX_FRESHNESS_WINDOW + 25 + 300;
        _registerSignedForeignEvidenceOnB(
            expectedCommitment,
            keccak256("autorefresh.nonce.7"),
            BASE_TIME + MAX_FRESHNESS_WINDOW + 500,
            anchorId5,
            leaf,
            proof,
            300
        );
        require(policyB.getForeignEvidenceProof(APP_B, expectedCommitment).anchorId == anchorId5, "anchorId5 setup");
        vm.recordLogs();
        uint256 evId8 = _registerSignedForeignEvidenceOnB(
            expectedCommitment,
            keccak256("autorefresh.nonce.8"),
            BASE_TIME + MAX_FRESHNESS_WINDOW + 500,
            anchorId4,
            leaf,
            proof,
            300
        );
        require(evId8 != 0, "older active anchor signed re-registration must succeed");
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory pNoRegress =
            policyB.getForeignEvidenceProof(APP_B, expectedCommitment);
        require(
            pNoRegress.anchorId == anchorId5 && pNoRegress.expiresAt == exp5,
            "older anchor must NEVER regress currentAnchorId"
        );
        _assertNoEventEmitted(vm.getRecordedLogs(), AVACrossKernelEvidencePolicy.ForeignEvidenceProofRefreshed.selector);
    }

    function _registerSignedForeignEvidenceOnB(
        bytes32 commitment,
        bytes32 nonce,
        uint64 deadline,
        uint256 anchorId,
        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf,
        bytes32[] memory proof,
        uint64 freshnessWindowSeconds
    ) private returns (uint256 evidenceId) {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory evInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP_B,
            workflowKey: WORKFLOW_B,
            packageId: stackB.packageId,
            roleKey: ROLE_SOURCE,
            subjectId: _auth(APP_B, ROLE_SOURCE),
            commitment: commitment,
            evidenceTypeHash: policyB.FOREIGN_EVIDENCE_TYPE(),
            disclosurePolicyId: stackB.disclosurePolicyId,
            authorityId: _auth(APP_B, ROLE_SOURCE),
            uri: "ck:autorefresh-signed-ev"
        });
        bytes32 digest = stackB.evidenceRegistry.signedEvidenceDigest(evInput, sourceActorB, deadline, nonce);
        (evidenceId,) = policyB.registerSignedForeignEvidence(
            evInput,
            sourceActorB,
            deadline,
            nonce,
            _signBytes(SOURCE_SIGNER_B_PK, digest),
            anchorId,
            leaf,
            proof,
            freshnessWindowSeconds
        );
    }

    function _assertNoEventEmitted(Log[] memory logs, bytes32 topic0) private pure {
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == topic0) {
                revert("unexpected event emitted");
            }
        }
    }


    function _deployStackA() private {
        stackA.appRegistry = new AVAApplicationRegistry(address(this));
        stackA.appRegistry.registerApplication(
            APP_A, keccak256("appA.name"), keccak256("appA.auth"), address(this), "ck:appA"
        );
        stackA.identityRegistry = new AVAIdentityRegistry(stackA.appRegistry);
        stackA.authorityMatrix = new AVAAuthorityMatrix(stackA.appRegistry, stackA.identityRegistry);

        stackA.identityRegistry.assignSubject(address(this), APP_A, ROLE_PACKAGE, _auth(APP_A, ROLE_PACKAGE), "a:pkg");
        stackA.identityRegistry.assignSubject(SOURCE_ACTOR_A, APP_A, ROLE_SOURCE, _auth(APP_A, ROLE_SOURCE), "a:src");
        stackA.identityRegistry.assignSubject(
            CHALLENGER_ACTOR_A, APP_A, ROLE_SOURCE, keccak256("a.challenger"), "a:challenger"
        );
        stackA.identityRegistry.assignSubject(
            VERIFIER_ACTOR_A, APP_A, ROLE_VERIFIER, _auth(APP_A, ROLE_VERIFIER), "a:ver"
        );
        stackA.identityRegistry.assignSubject(
            REVIEWER_ACTOR_A, APP_A, ROLE_REVIEWER, _auth(APP_A, ROLE_REVIEWER), "a:rev"
        );

        stackA.authorityMatrix.setPermission(APP_A, ROLE_PACKAGE, AVACoreTypes.ACTION_REGISTER_RULE_PACKAGE, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_DISCLOSURE_POLICY, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_SOURCE, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        stackA.authorityMatrix.setPermission(
            APP_A, ROLE_VERIFIER, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true
        );
        stackA.authorityMatrix.setPermission(APP_A, ROLE_VERIFIER, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        stackA.authorityMatrix.setPermission(APP_A, ROLE_REVIEWER, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);

        stackA.packageRegistry = new AVACoreRulePackageRegistry(stackA.appRegistry, stackA.authorityMatrix);
        stackA.disclosureRegistry = new AVADisclosurePolicyRegistry(stackA.appRegistry, stackA.authorityMatrix);
        stackA.evidenceRegistry = new AVAEvidenceRegistry(
            stackA.authorityMatrix, stackA.identityRegistry, stackA.packageRegistry, stackA.disclosureRegistry
        );
        stackA.policyRouter = new AVAWorkflowPolicyRouter(
            stackA.packageRegistry, stackA.evidenceRegistry, stackA.disclosureRegistry
        );
        stackA.kernel = new AVAGovernanceKernel(
            stackA.authorityMatrix,
            stackA.identityRegistry,
            stackA.packageRegistry,
            stackA.evidenceRegistry,
            stackA.disclosureRegistry,
            stackA.policyRouter
        );
        stackA.challenges = new AVAChallengeExtension(
            stackA.kernel,
            stackA.authorityMatrix,
            stackA.identityRegistry,
            stackA.packageRegistry,
            stackA.evidenceRegistry
        );

        stackA.packageId = stackA.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_A, WORKFLOW_A, ROLE_PACKAGE, _auth(APP_A, ROLE_PACKAGE), 1, keccak256("ck.compat.A"), "ck:rulesA"
            ),
            _coreBindings(new PermissiveApplicationModule(APP_A))
        );
        stackA.kernel.bindSourceBoundTransitionRequester(stackA.packageId, address(stackA.challenges));
        stackA.kernel.bindTransitionGuard(stackA.packageId, address(stackA.challenges));

        vm.prank(SOURCE_ACTOR_A);
        stackA.disclosurePolicyId = stackA.disclosureRegistry.registerPolicy(
            APP_A, ROLE_SOURCE, _auth(APP_A, ROLE_SOURCE), keccak256("a.disc"), "AppA", "ck:discA"
        );
    }

    function _deployStackB() private {
        stackB.appRegistry = new AVAApplicationRegistry(address(this));
        stackB.appRegistry.registerApplication(
            APP_B, keccak256("appB.name"), keccak256("appB.auth"), address(this), "ck:appB"
        );
        stackB.identityRegistry = new AVAIdentityRegistry(stackB.appRegistry);
        stackB.authorityMatrix = new AVAAuthorityMatrix(stackB.appRegistry, stackB.identityRegistry);

        stackB.identityRegistry.assignSubject(address(this), APP_B, ROLE_PACKAGE, _auth(APP_B, ROLE_PACKAGE), "b:pkg");
        stackB.identityRegistry.assignSubject(sourceActorB, APP_B, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE), "b:src");
        stackB.identityRegistry.assignSubject(
            VERIFIER_ACTOR_B, APP_B, ROLE_VERIFIER, _auth(APP_B, ROLE_VERIFIER), "b:ver"
        );
        stackB.identityRegistry.assignSubject(
            ALLOCATOR_ACTOR_B, APP_B, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR), "b:alloc"
        );

        stackB.authorityMatrix.setPermission(APP_B, ROLE_PACKAGE, AVACoreTypes.ACTION_REGISTER_RULE_PACKAGE, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_DISCLOSURE_POLICY, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_SOURCE, keccak256("ava.extension.request.create.v1"), true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        stackB.authorityMatrix.setPermission(
            APP_B, ROLE_VERIFIER, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true
        );
        stackB.authorityMatrix.setPermission(APP_B, ROLE_VERIFIER, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, true);
        stackB.authorityMatrix.setPermission(APP_B, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, true);

        stackB.packageRegistry = new AVACoreRulePackageRegistry(stackB.appRegistry, stackB.authorityMatrix);
        stackB.disclosureRegistry = new AVADisclosurePolicyRegistry(stackB.appRegistry, stackB.authorityMatrix);
        stackB.evidenceRegistry = new AVAEvidenceRegistry(
            stackB.authorityMatrix, stackB.identityRegistry, stackB.packageRegistry, stackB.disclosureRegistry
        );
        stackB.policyRouter = new AVAWorkflowPolicyRouter(
            stackB.packageRegistry, stackB.evidenceRegistry, stackB.disclosureRegistry
        );
        stackB.kernel = new AVAGovernanceKernel(
            stackB.authorityMatrix,
            stackB.identityRegistry,
            stackB.packageRegistry,
            stackB.evidenceRegistry,
            stackB.disclosureRegistry,
            stackB.policyRouter
        );
        stackB.requestAllocation = new AVARequestAllocation(stackB.kernel);
        stackB.kernel.CORRECTIONS().bindRequestOrigin(APP_B, address(stackB.requestAllocation));
        executorB = new CrossKernelAtomicExecutor();

        anchorB = new AVACrossKernelAnchor(stackB.kernel);
        policyB = new AVACrossKernelEvidencePolicy(
            anchorB, bytes32(0), true, address(0), address(0), address(0)
        );

        // Configure the source kernel with a two-of-three anchorer quorum.
        anchorB.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP_B,
                sourceChainId: CHAIN_A,
                sourceKernel: address(stackA.kernel),
                finalityRuleHash: FINALITY_RULE_QBFT,
                maxFreshnessWindowSeconds: MAX_FRESHNESS_WINDOW,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 2
            })
        );
        address[] memory anchorers = new address[](3);
        anchorers[0] = anchorer1;
        anchorers[1] = anchorer2;
        anchorers[2] = anchorer3;
        anchorB.setAnchorers(APP_B, CHAIN_A, address(stackA.kernel), anchorers, true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings =
            _coreBindings(new PermissiveApplicationModule(APP_B));
        bindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(policyB));
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(policyB));
        bindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(policyB));
        stackB.packageId = stackB.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_B, WORKFLOW_B, ROLE_PACKAGE, _auth(APP_B, ROLE_PACKAGE), 1, keccak256("ck.compat.B"), "ck:rulesB"
            ),
            bindings
        );

        vm.prank(sourceActorB);
        stackB.disclosurePolicyId = stackB.disclosureRegistry.registerPolicy(
            APP_B, ROLE_SOURCE, _auth(APP_B, ROLE_SOURCE), keccak256("b.disc"), "AppB", "ck:discB"
        );
    }

    function _createVestedSourceStateOnA(bytes32 claimCommitment)
        private
        returns (uint256 stateId, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf)
    {
        vm.chainId(CHAIN_A);
        vm.startPrank(SOURCE_ACTOR_A);
        uint256 evId = stackA.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_A,
                workflowKey: WORKFLOW_A,
                packageId: stackA.packageId,
                roleKey: ROLE_SOURCE,
                subjectId: _auth(APP_A, ROLE_SOURCE),
                commitment: keccak256(abi.encode(claimCommitment, "evidenceA")),
                evidenceTypeHash: keccak256("a.evidence.type"),
                disclosurePolicyId: stackA.disclosurePolicyId,
                authorityId: _auth(APP_A, ROLE_SOURCE),
                uri: "ck:evA"
            })
        );
        uint256 objId = stackA.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_A,
                workflowKey: WORKFLOW_A,
                packageId: stackA.packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_A,
                objectCommitment: claimCommitment,
                parentObjectId: 0,
                subjectId: _auth(APP_A, ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: stackA.disclosurePolicyId,
                metadataHash: claimCommitment,
                authorityId: _auth(APP_A, ROLE_SOURCE),
                uri: "ck:objA"
            })
        );
        vm.stopPrank();

        vm.startPrank(VERIFIER_ACTOR_A);
        stateId = stackA.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_A, ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("a.form"),
                reasonURI: "ck:formA"
            })
        );
        stackA.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_A, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("a.challengeable"),
                reasonURI: "ck:chA"
            })
        );
        uint256 vestTransitionId = stackA.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_A, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("a.vest"),
                reasonURI: "ck:vestA"
            })
        );
        vm.stopPrank();

        AVACoreRulePackageRegistry.RulePackage memory pkgA = stackA.packageRegistry.getRulePackageById(stackA.packageId);
        leaf = AVACrossKernelAnchor.ForeignRecognitionLeaf({
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceAppId: APP_A,
            sourceRecognisedStateId: stateId,
            sourceTransitionId: vestTransitionId,
            sourceObjectId: objId,
            sourceStatus: AVACoreTypes.RecognisedStateStatus.Vested,
            sourceStateCommitment: claimCommitment,
            sourceRulePackageHash: pkgA.modulesIdentityHash
        });
    }

    function _withdrawStateOnAViaCoreCorrection(uint256 sourceStateId) private {
        bytes32 challengerSubj = keccak256("a.challenger");
        vm.startPrank(CHALLENGER_ACTOR_A);
        uint256 filingEvId = stackA.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_A,
                workflowKey: WORKFLOW_A,
                packageId: stackA.packageId,
                roleKey: ROLE_SOURCE,
                subjectId: challengerSubj,
                commitment: keccak256(abi.encode("challenge.ev", sourceStateId)),
                evidenceTypeHash: keccak256("a.challenge.ev"),
                disclosurePolicyId: stackA.disclosurePolicyId,
                authorityId: challengerSubj,
                uri: "ck:chEvA"
            })
        );
        uint256 chObjId = stackA.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_A,
                workflowKey: WORKFLOW_A,
                packageId: stackA.packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: keccak256("a.challenge.obj"),
                objectCommitment: keccak256(abi.encode("challenge.obj", sourceStateId)),
                parentObjectId: stackA.kernel.getRecognisedStateReference(sourceStateId).governedObjectId,
                subjectId: challengerSubj,
                evidenceReceiptId: filingEvId,
                disclosurePolicyId: stackA.disclosurePolicyId,
                metadataHash: keccak256(abi.encode("challenge.obj", sourceStateId)),
                authorityId: challengerSubj,
                uri: "ck:chObjA"
            })
        );
        uint256 chStateId = stackA.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chObjId,
                roleKey: ROLE_SOURCE,
                authorityId: challengerSubj,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256("a.challenge.state"),
                reasonURI: "ck:chStateA"
            })
        );
        uint256 challengeId = stackA.challenges.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP_A,
                workflowKey: WORKFLOW_A,
                packageId: stackA.packageId,
                challengeRecognisedStateId: chStateId,
                challengedRecognisedStateId: sourceStateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256("a.challenge.reason"),
                reasonURI: "ck:chReasonA"
            })
        );
        vm.stopPrank();

        vm.prank(VERIFIER_ACTOR_A);
        stackA.challenges.screenChallenge(challengeId, ROLE_VERIFIER, _auth(APP_A, ROLE_VERIFIER));
        uint256 caseId = stackA.challenges.correctionReviewCaseIdByChallenge(challengeId);

        vm.startPrank(REVIEWER_ACTOR_A);
        uint256 reviewEvId = stackA.evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_A,
                workflowKey: WORKFLOW_A,
                packageId: stackA.packageId,
                roleKey: ROLE_REVIEWER,
                subjectId: _auth(APP_A, ROLE_REVIEWER),
                commitment: keccak256(abi.encode("review.ev", caseId)),
                evidenceTypeHash: keccak256("a.review.ev"),
                disclosurePolicyId: stackA.disclosurePolicyId,
                authorityId: _auth(APP_A, ROLE_REVIEWER),
                uri: "ck:revEvA"
            }),
            IAVACorrectionReview(address(stackA.kernel.CORRECTIONS())),
            caseId
        );
        stackA.kernel.CORRECTIONS().review(
            IAVACorrectionReview.ReviewInput({
                caseId: caseId,
                expectedTargetVersion: stackA.kernel.getRecognisedStateReference(sourceStateId).lastTransitionId,
                outcome: IAVACorrectionReview.Outcome.Withdrawn,
                evidenceId: reviewEvId,
                roleKey: ROLE_REVIEWER,
                authorityId: _auth(APP_A, ROLE_REVIEWER),
                reasonHash: keccak256("a.withdrawn"),
                asset: address(0),
                recipient: address(0),
                amount: 0,
                finding: _findingInput(true)
            })
        );
        vm.stopPrank();
    }

    function _registerForeignEvidenceOnB(bytes32 commitment) private returns (uint256) {
        bytes32 evType = policyB.FOREIGN_EVIDENCE_TYPE();
        vm.prank(sourceActorB);
        return stackB.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: WORKFLOW_B,
                packageId: stackB.packageId,
                roleKey: ROLE_SOURCE,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                commitment: commitment,
                evidenceTypeHash: evType,
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:foreign-ev"
            })
        );
    }

    function _cloneLeaf(AVACrossKernelAnchor.ForeignRecognitionLeaf memory src)
        private
        pure
        returns (AVACrossKernelAnchor.ForeignRecognitionLeaf memory)
    {
        return AVACrossKernelAnchor.ForeignRecognitionLeaf({
            sourceChainId: src.sourceChainId,
            sourceKernel: src.sourceKernel,
            sourceAppId: src.sourceAppId,
            sourceRecognisedStateId: src.sourceRecognisedStateId,
            sourceTransitionId: src.sourceTransitionId,
            sourceObjectId: src.sourceObjectId,
            sourceStatus: src.sourceStatus,
            sourceStateCommitment: src.sourceStateCommitment,
            sourceRulePackageHash: src.sourceRulePackageHash
        });
    }

    function _formAndVestTargetStateOnB(uint256 evidenceIdB, bytes32 objectCommitment)
        private
        returns (uint256 stateId)
    {
        vm.prank(sourceActorB);
        uint256 objId = stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: WORKFLOW_B,
                packageId: stackB.packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: objectCommitment,
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evidenceIdB,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: objectCommitment,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:target-obj"
            })
        );

        vm.startPrank(VERIFIER_ACTOR_B);
        stateId = stackB.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("b.form"),
                reasonURI: "ck:formB"
            })
        );
        stackB.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("b.challengeable"),
                reasonURI: "ck:chB"
            })
        );
        stackB.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("b.vest"),
                reasonURI: "ck:vestB"
            })
        );
        vm.stopPrank();
    }

    function _submitDefaultAnchor(
        uint64 sourceBlockNumber,
        bytes32 sourceBlockHash,
        bytes32 stateRoot,
        uint64 sourceTimestamp,
        uint64 anchorSequence
    ) private returns (uint256) {
        return _submitAnchorWithRule(
            sourceBlockNumber, sourceBlockHash, stateRoot, FINALITY_RULE_QBFT, sourceTimestamp, anchorSequence
        );
    }

    function _submitAnchorWithRule(
        uint64 sourceBlockNumber,
        bytes32 sourceBlockHash,
        bytes32 stateRoot,
        bytes32 finalityRuleHash,
        uint64 sourceTimestamp,
        uint64 anchorSequence
    ) private returns (uint256) {
        AVACrossKernelAnchor.AnchorInput memory input = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: sourceBlockNumber,
            sourceBlockHash: sourceBlockHash,
            stateRoot: stateRoot,
            finalityRuleHash: finalityRuleHash,
            sourceTimestamp: sourceTimestamp,
            anchorSequence: anchorSequence
        });
        bytes32 digest = anchorB.anchorDigest(input);
        address[] memory signers = new address[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = anchorer1;
        signers[1] = anchorer3;
        sigs[0] = _signBytes(ANCHORER_1_PK, digest);
        sigs[1] = _signBytes(ANCHORER_3_PK, digest);
        return anchorB.submitAnchor(input, signers, sigs);
    }

    function _registerEvidenceForWorkflowOnB(
        bytes32 workflowKey,
        uint256 pkgId,
        bytes32 commitment,
        bytes32 evidenceTypeHash
    ) private returns (uint256) {
        vm.prank(sourceActorB);
        return stackB.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: workflowKey,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                commitment: commitment,
                evidenceTypeHash: evidenceTypeHash,
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:wf-ev"
            })
        );
    }

    function _formAndVestForWorkflowOnB(
        bytes32 workflowKey,
        uint256 pkgId,
        uint256 evidenceIdB,
        bytes32 objectCommitment
    ) private returns (uint256 stateId) {
        vm.prank(sourceActorB);
        uint256 objId = stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: workflowKey,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: objectCommitment,
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evidenceIdB,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: objectCommitment,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:wf-obj"
            })
        );

        vm.startPrank(VERIFIER_ACTOR_B);
        stateId = stackB.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("b.wf.form"),
                reasonURI: "ck:wfForm"
            })
        );
        stackB.kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("b.wf.challengeable"),
                reasonURI: "ck:wfCh"
            })
        );
        stackB.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("b.wf.vest"),
                reasonURI: "ck:wfVest"
            })
        );
        vm.stopPrank();
    }

    function _fileAndScreenChallengeOnB(
        AVAChallengeExtension challengesB,
        bytes32 workflowKey,
        uint256 pkgId,
        uint256 targetStateId,
        address challenger,
        bytes32 challengerSubj
    ) private returns (uint256 challengeId) {
        vm.startPrank(challenger);
        uint256 chEvId = stackB.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: workflowKey,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                subjectId: challengerSubj,
                commitment: keccak256(abi.encode("b.ch.ev", targetStateId)),
                evidenceTypeHash: keccak256("b.local.challenge.ev"),
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: challengerSubj,
                uri: "ck:bChEv"
            })
        );
        uint256 chObjId = stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: workflowKey,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: keccak256("b.local.challenge.obj"),
                objectCommitment: keccak256(abi.encode("b.ch.obj", targetStateId)),
                parentObjectId: stackB.kernel.getRecognisedStateReference(targetStateId).governedObjectId,
                subjectId: challengerSubj,
                evidenceReceiptId: chEvId,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: keccak256(abi.encode("b.ch.obj", targetStateId)),
                authorityId: challengerSubj,
                uri: "ck:bChObj"
            })
        );
        uint256 chStateId = stackB.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chObjId,
                roleKey: ROLE_SOURCE,
                authorityId: challengerSubj,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256(abi.encode("b.ch.state", targetStateId)),
                reasonURI: "ck:bChState"
            })
        );
        challengeId = challengesB.fileChallenge(
            AVAChallengeExtension.ChallengeFilingInput({
                appId: APP_B,
                workflowKey: workflowKey,
                packageId: pkgId,
                challengeRecognisedStateId: chStateId,
                challengedRecognisedStateId: targetStateId,
                roleKey: ROLE_SOURCE,
                reasonHash: keccak256(abi.encode("b.ch.reason", targetStateId)),
                reasonURI: "ck:bChReason"
            })
        );
        vm.stopPrank();

        vm.prank(VERIFIER_ACTOR_B);
        challengesB.screenChallenge(challengeId, ROLE_VERIFIER, _auth(APP_B, ROLE_VERIFIER));
    }

    function _submitRevocation(
        uint256 sourceStateId,
        uint256 sourceTransitionId,
        uint64 revokedAtSourceBlock,
        bytes32 reasonHash,
        uint64 revocationSequence
    ) private {
        AVACrossKernelAnchor.RevocationInput memory input = AVACrossKernelAnchor.RevocationInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceRecognisedStateId: sourceStateId,
            sourceTransitionId: sourceTransitionId,
            revokedAtSourceBlock: revokedAtSourceBlock,
            revocationReasonHash: reasonHash,
            revocationSequence: revocationSequence
        });
        bytes32 digest = anchorB.revocationDigest(input);
        address[] memory signers = new address[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = anchorer2;
        signers[1] = anchorer3;
        sigs[0] = _signBytes(ANCHORER_2_PK, digest);
        sigs[1] = _signBytes(ANCHORER_3_PK, digest);
        anchorB.recordUpstreamRevocation(input, signers, sigs);
    }

    function _buildFourLeafMerkleTree(AVACrossKernelAnchor.ForeignRecognitionLeaf memory targetLeaf)
        private
        view
        returns (bytes32 root, bytes32[] memory proof)
    {
        bytes32 n0 = anchorB.computeMerkleLeafNode(targetLeaf);
        bytes32 n1 = keccak256(abi.encodePacked(uint8(0x01), keccak256("sibling.leaf.1")));
        bytes32 n2 = keccak256(abi.encodePacked(uint8(0x01), keccak256("sibling.leaf.2")));
        bytes32 n3 = keccak256(abi.encodePacked(uint8(0x01), keccak256("sibling.leaf.3")));

        bytes32 p01 = _hashSortedPair(n0, n1);
        bytes32 p23 = _hashSortedPair(n2, n3);
        root = _hashSortedPair(p01, p23);

        proof = new bytes32[](2);
        proof[0] = n1;
        proof[1] = p23;
    }

    function _hashSortedPair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a <= b ? keccak256(abi.encodePacked(uint8(0x02), a, b)) : keccak256(abi.encodePacked(uint8(0x02), b, a));
    }

    function _signBytes(uint256 pk, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _auth(bytes32 appId, bytes32 roleKey) private pure returns (bytes32) {
        return keccak256(abi.encode(appId, roleKey));
    }

    function testForeignEvidenceProofUint64BoundaryAndLargeIdFallbackWithRefresh() public {
        vm.chainId(CHAIN_B);
        uint256 maxU64 = type(uint64).max;
        uint256 overU64 = uint256(type(uint64).max) + 1;

        uint64 nextBlock = 900;
        uint64 nextSeq = 1;

        // Exercise the packed path with all three IDs at the uint64 limit.
        (nextBlock, nextSeq) = _assertForeignIdBoundaryAndRefresh(maxU64, maxU64, maxU64, nextBlock, nextSeq);

        // Cross the uint64 limit in each field independently to exercise the fallback.
        (nextBlock, nextSeq) = _assertForeignIdBoundaryAndRefresh(overU64, maxU64, maxU64, nextBlock, nextSeq);
        (nextBlock, nextSeq) = _assertForeignIdBoundaryAndRefresh(maxU64, overU64, maxU64, nextBlock, nextSeq);
        (nextBlock, nextSeq) = _assertForeignIdBoundaryAndRefresh(maxU64, maxU64, overU64, nextBlock, nextSeq);

        // Distinct large IDs must also agree with the revocation lookup.
        uint256 evId;
        (nextBlock, nextSeq, evId) =
            _assertForeignIdBoundaryRefreshAndEvidence(overU64, overU64 + 1, overU64 + 2, nextBlock, nextSeq);
        _submitRevocation(overU64, overU64 + 1, nextBlock, keccak256("large.id.revocation"), 1);
        (bool liveAfterRevoke, AVACrossKernelAnchor.ProofFailureReason revokeReason) =
            policyB.isForeignEvidenceLive(evId);
        require(
            !liveAfterRevoke && revokeReason == AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked,
            "large-id revocation not observed"
        );
    }

    function _assertForeignIdBoundaryAndRefresh(
        uint256 stateId,
        uint256 transitionId,
        uint256 objectId,
        uint64 startBlock,
        uint64 startSeq
    ) private returns (uint64 nextBlock, uint64 nextSeq) {
        (nextBlock, nextSeq,) =
            _assertForeignIdBoundaryRefreshAndEvidence(stateId, transitionId, objectId, startBlock, startSeq);
    }

    function _assertForeignIdBoundaryRefreshAndEvidence(
        uint256 stateId,
        uint256 transitionId,
        uint256 objectId,
        uint64 startBlock,
        uint64 startSeq
    ) private returns (uint64 nextBlock, uint64 nextSeq, uint256 evidenceIdB) {
        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf = AVACrossKernelAnchor.ForeignRecognitionLeaf({
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceAppId: APP_A,
            sourceRecognisedStateId: stateId,
            sourceTransitionId: transitionId,
            sourceObjectId: objectId,
            sourceStatus: AVACoreTypes.RecognisedStateStatus.Vested,
            sourceStateCommitment: keccak256(abi.encode("ck.boundary.state", stateId, transitionId, objectId)),
            sourceRulePackageHash: keccak256("ck.boundary.pkg")
        });
        bytes32 expectedLeafHash = anchorB.computeLeafHash(leaf);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);

        uint256 anchor1 = _submitDefaultAnchor(
            startBlock, keccak256(abi.encode("ck.boundary.blk", startBlock)), stateRoot, BASE_TIME, startSeq
        );
        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchor1, leaf, proof, 100);
        _assertFullForeignProof(
            policyB.getForeignEvidenceProof(APP_B, commitment), leaf, expectedLeafHash, anchor1, BASE_TIME + 100
        );

        evidenceIdB = _registerForeignEvidenceOnB(commitment);
        (bool live1, AVACrossKernelAnchor.ProofFailureReason reason1) = policyB.isForeignEvidenceLive(evidenceIdB);
        require(live1 && reason1 == AVACrossKernelAnchor.ProofFailureReason.None, "initial boundary proof not live");

        uint256 anchor2 = _submitDefaultAnchor(
            startBlock + 1, keccak256(abi.encode("ck.boundary.blk", startBlock + 1)), stateRoot, BASE_TIME, startSeq + 1
        );
        (bytes32 refreshedCommitment, uint64 newExpiresAt) =
            policyB.refreshForeignEvidenceProof(APP_B, anchor2, leaf, proof, 300);
        require(refreshedCommitment == commitment && newExpiresAt == BASE_TIME + 300, "refresh return mismatch");

        _assertFullForeignProof(
            policyB.getForeignEvidenceProof(APP_B, commitment), leaf, expectedLeafHash, anchor2, BASE_TIME + 300
        );

        (bool live2, AVACrossKernelAnchor.ProofFailureReason reason2) = policyB.isForeignEvidenceLive(evidenceIdB);
        require(live2 && reason2 == AVACrossKernelAnchor.ProofFailureReason.None, "refreshed boundary proof not live");

        nextBlock = startBlock + 2;
        nextSeq = startSeq + 2;
    }

    function testUnregisteredForeignProofReturnsFalseInAvailabilityAndBatchQueriesWhileAdmissionReverts() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.unreg.avail"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(1900, keccak256("block.1900"), stateRoot, BASE_TIME, 1);

        bytes32 validCommitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 300);
        uint256 validEvidenceId = _registerForeignEvidenceOnB(validCommitment);

        bytes32 unregCommitment = keccak256("unregistered.foreign.availability.commitment");
        uint256 unregEvidenceId = _registerForeignEvidenceOnB(unregCommitment);

        // Availability queries must return false instead of reverting the single or batched call.
        require(
            !stackB.evidenceRegistry.isEvidenceAvailableForPackage(unregEvidenceId, stackB.packageId),
            "unregistered foreign proof must report unavailable"
        );

        uint256[] memory evIds = new uint256[](2);
        evIds[0] = validEvidenceId;
        evIds[1] = unregEvidenceId;
        uint256[] memory pkgIds = new uint256[](2);
        pkgIds[0] = stackB.packageId;
        pkgIds[1] = stackB.packageId;

        bool[] memory avail = stackB.evidenceRegistry.areEvidenceAvailableForPackages(evIds, pkgIds);
        require(avail.length == 2 && avail[0] && !avail[1], "batch availability mismatch");

        uint256[] memory bits = stackB.evidenceRegistry.areEvidenceAvailableForPackagesBitmask(evIds, pkgIds);
        require(bits.length == 1 && bits[0] == 1, "batch availability bitmask mismatch");

        // Strict policy and governed-object admission must still fail closed with ForeignProofNotRegistered.
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignProofNotRegistered.selector, APP_B, unregCommitment
            )
        );
        policyB.requireForeignEvidenceLive(unregEvidenceId);

        vm.prank(sourceActorB);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignProofNotRegistered.selector, APP_B, unregCommitment
            )
        );
        stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: WORKFLOW_B,
                packageId: stackB.packageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: keccak256("unreg.avail.obj"),
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: unregEvidenceId,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: keccak256("unreg.avail.obj"),
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:unreg-avail"
            })
        );
    }

    function testEvaluateForeignProofRejectsOneSecondFreshnessWindow() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.one.second.window"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot,) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(1901, keccak256("block.1901"), stateRoot, BASE_TIME, 1);

        // A 1-second window leaves no interior integer second for strict-before comparison.
        (bool liveOne, AVACrossKernelAnchor.ProofFailureReason reasonOne,,) = anchorB.evaluateForeignProof(
            APP_B, anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + 1
        );
        require(
            !liveOne && reasonOne == AVACrossKernelAnchor.ProofFailureReason.FreshnessWindowExceeded,
            "1-second freshness window must fail"
        );

        // A 2-second window leaves BASE_TIME + 1 strictly inside (BASE_TIME, BASE_TIME + 2).
        (bool liveTwo, AVACrossKernelAnchor.ProofFailureReason reasonTwo,,) = anchorB.evaluateForeignProof(
            APP_B, anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, BASE_TIME + 2
        );
        require(
            liveTwo && reasonTwo == AVACrossKernelAnchor.ProofFailureReason.None,
            "2-second freshness window should remain live at BASE_TIME"
        );
    }

    function testRegisterSignedForeignEvidenceRevertsOnOlderAnchorWhenStoredProofDead() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.signed.stale.anchor"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchor1 = _submitDefaultAnchor(1910, keccak256("block.1910"), stateRoot, BASE_TIME, 1);
        vm.warp(BASE_TIME + 10);
        uint256 anchor2 = _submitDefaultAnchor(1911, keccak256("block.1911"), stateRoot, BASE_TIME + 10, 2);

        // Register proof on newer anchor2 with short freshness window, then deactivate anchor2 so stored proof dies.
        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchor2, leaf, proof, 100);
        anchorB.deactivateAnchor(anchor2, keccak256("deactivate.anchor2"));

        AVAEvidenceRegistry.EvidenceRegistrationInput memory evInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP_B,
            workflowKey: WORKFLOW_B,
            packageId: stackB.packageId,
            roleKey: ROLE_SOURCE,
            subjectId: _auth(APP_B, ROLE_SOURCE),
            commitment: commitment,
            evidenceTypeHash: policyB.FOREIGN_EVIDENCE_TYPE(),
            disclosurePolicyId: stackB.disclosurePolicyId,
            authorityId: _auth(APP_B, ROLE_SOURCE),
            uri: "ck:signed-stale"
        });
        uint64 deadline = BASE_TIME + 500;
        bytes32 nonce = keccak256("signed.stale.nonce");
        bytes memory sig = _signBytes(
            SOURCE_SIGNER_B_PK, stackB.evidenceRegistry.signedEvidenceDigest(evInput, sourceActorB, deadline, nonce)
        );

        // Older anchor1 is still live, but stored proof on anchor2 is dead: must revert without minting or burning nonce.
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelEvidencePolicy.RefreshAnchorNotNewer.selector, anchor2, anchor1)
        );
        policyB.registerSignedForeignEvidence(
            evInput, sourceActorB, deadline, nonce, sig, anchor1, leaf, proof, 500
        );
        require(!stackB.evidenceRegistry.usedSignedEvidenceNonces(sourceActorB, nonce), "nonce must not be burned");

        // Supplying a newer live anchor3 refreshes the proof and succeeds with the unburned nonce.
        vm.warp(BASE_TIME + 20);
        uint256 anchor3 = _submitDefaultAnchor(1912, keccak256("block.1912"), stateRoot, BASE_TIME + 20, 3);
        (uint256 evidenceId,) = policyB.registerSignedForeignEvidence(
            evInput, sourceActorB, deadline, nonce, sig, anchor3, leaf, proof, 500
        );
        policyB.requireForeignEvidenceLive(evidenceId);
    }

    function testValidateAllocationAndTransitionEnforceForeignEvidenceOnStateAndRestorations() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf1) =
            _createVestedSourceStateOnA(keccak256("source.alloc.state.ev"));
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf2) =
            _createVestedSourceStateOnA(keccak256("source.alloc.fresh.ev"));

        vm.chainId(CHAIN_B);
        bytes32 n0 = anchorB.computeMerkleLeafNode(leaf1);
        bytes32 n1 = anchorB.computeMerkleLeafNode(leaf2);
        bytes32 root = _hashSortedPair(n0, n1);
        bytes32[] memory proof1 = new bytes32[](1);
        proof1[0] = n1;
        bytes32[] memory proof2 = new bytes32[](1);
        proof2[0] = n0;
        uint256 anchorId = _submitDefaultAnchor(1920, keccak256("block.1920"), root, BASE_TIME, 1);

        bytes32 comm1 = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf1, proof1, 600);
        bytes32 comm2 = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf2, proof2, 600);
        uint256 evId1 = _registerForeignEvidenceOnB(comm1);
        uint256 evId2 = _registerForeignEvidenceOnB(comm2);
        uint256 targetStateId = _formAndVestTargetStateOnB(evId1, keccak256("alloc.state.commit"));
        uint256 targetObjId = stackB.kernel.getRecognisedStateReference(targetStateId).governedObjectId;

        // Revoke leaf1 (the state's evidence) while leaf2 remains live.
        _submitRevocation(leaf1.sourceRecognisedStateId, leaf1.sourceTransitionId, 1925, keccak256("rev.alloc"), 1);

        // validateAllocation must reject even when context.record.evidenceReceiptId points to fresh live evId2.
        IAVAAllocationPolicyModule.AllocationPolicyContext memory allocCtx = IAVAAllocationPolicyModule
            .AllocationPolicyContext({
            record: IAVAApplicationModule.DownstreamRecordContext({
                appId: APP_B,
                workflowKey: WORKFLOW_B,
                packageId: stackB.packageId,
                actionKey: AVACoreTypes.ACTION_RECORD_ALLOCATION,
                roleKey: ROLE_ALLOCATOR,
                recognisedStateId: targetStateId,
                governedObjectId: targetObjId,
                objectTypeKey: OBJECT_TYPE_B,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evId2,
                recordTypeKey: keccak256("alloc.kind"),
                authorityId: _auth(APP_B, ROLE_ALLOCATOR),
                actor: ALLOCATOR_ACTOR_B
            }),
            units: 1
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evId1,
                AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked
            )
        );
        policyB.validateAllocation(allocCtx);

        // Cross-application record context must revert CrossApplicationReference.
        allocCtx.record.appId = APP_A;
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.CrossApplicationReference.selector, APP_A, APP_B));
        policyB.validateAllocation(allocCtx);

        // ChallengeCorrection and AuthorisedRepair to Restored or Vested must be blocked when foreign evidence is revoked.
        AVACoreTypes.TransitionKind[2] memory kinds =
            [AVACoreTypes.TransitionKind.ChallengeCorrection, AVACoreTypes.TransitionKind.AuthorisedRepair];
        AVACoreTypes.RecognisedStateStatus[2] memory blockedTargets =
            [AVACoreTypes.RecognisedStateStatus.Restored, AVACoreTypes.RecognisedStateStatus.Vested];
        for (uint256 i; i < 2; ++i) {
            for (uint256 j; j < 2; ++j) {
                vm.expectRevert(
                    abi.encodeWithSelector(
                        AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                        evId1,
                        AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked
                    )
                );
                policyB.validateTransition(
                    stackB.packageId,
                    targetStateId,
                    AVACoreTypes.RecognisedStateStatus.Downgraded,
                    blockedTargets[j],
                    kinds[i]
                );
            }
        }
        // Downgrade and voiding remain allowed under ChallengeCorrection and AuthorisedRepair.
        policyB.validateTransition(
            stackB.packageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.ChallengeCorrection
        );
        policyB.validateTransition(
            stackB.packageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.AuthorisedRepair
        );
        // Non-invalidation targets (such as Challengeable) under ChallengeCorrection also require live foreign evidence.
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACrossKernelEvidencePolicy.ForeignEvidenceNotLive.selector,
                evId1,
                AVACrossKernelAnchor.ProofFailureReason.UpstreamRevoked
            )
        );
        policyB.validateTransition(
            stackB.packageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.TransitionKind.ChallengeCorrection
        );
    }

    function testWrappedBuiltInRequestPoliciesAndSpoofedCallerRejection() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.wrapped.builtin.request"));

        vm.chainId(CHAIN_B);

        // Constructor rejects decision-backed policies that expose DECISION_REGISTRY().
        MockDecisionBackedPolicyStub decisionStub = new MockDecisionBackedPolicyStub(address(0xDEC1));
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelEvidencePolicy.InvalidRequestPolicyContext.selector, 0));
        new AVACrossKernelEvidencePolicy(anchorB, bytes32(0), true, address(0), address(0), address(decisionStub));

        // 1) Wrap AVABoundRequestPolicy as INNER_REQUEST_POLICY and execute a full request lifecycle.
        bytes32 boundWorkflow = keccak256("ava.crosskernel.wrapped-bound.workflow.v1");
        AVABoundRequestPolicy boundInner = new AVABoundRequestPolicy(
            address(stackB.requestAllocation), APP_B, boundWorkflow, address(executorB), RESPONSE_CLASS, BURDEN_HASH
        );
        AVACrossKernelEvidencePolicy boundWrapper = new AVACrossKernelEvidencePolicy(
            anchorB, bytes32(0), true, address(0), address(0), address(boundInner)
        );

        AVACoreRulePackageRegistry.ModuleBinding[] memory boundBindings =
            _coreBindings(new PermissiveApplicationModule(APP_B));
        boundBindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(boundWrapper));
        boundBindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(boundWrapper));
        boundBindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(boundWrapper));
        uint256 boundPkgId = stackB.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_B, boundWorkflow, ROLE_PACKAGE, _auth(APP_B, ROLE_PACKAGE), 1, keccak256("ck.wrapped.bound"), "ck:wb"
            ),
            boundBindings
        );
        stackB.kernel.bindTransitionGuard(boundPkgId, address(boundWrapper));

        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(720, keccak256("block.720"), stateRoot, BASE_TIME, 1);
        bytes32 commitment = boundWrapper.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 300);

        uint64 validUntil = BASE_TIME + 250;
        bytes32 paramsHash = keccak256("wrapped.bound.params");
        bytes32 reqCommitment = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash, BURDEN_HASH, validUntil
        );

        vm.startPrank(sourceActorB);
        uint256 evId = stackB.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: boundWorkflow,
                packageId: boundPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                commitment: commitment,
                evidenceTypeHash: boundWrapper.FOREIGN_EVIDENCE_TYPE(),
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:wb-ev"
            })
        );
        uint256 objId = stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: boundWorkflow,
                packageId: boundPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: reqCommitment,
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: reqCommitment,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:wb-obj"
            })
        );
        vm.stopPrank();

        vm.startPrank(VERIFIER_ACTOR_B);
        uint256 stateId = stackB.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("wb.form"),
                reasonURI: "ck:wb-form"
            })
        );
        stackB.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("wb.vest"),
                reasonURI: "ck:wb-vest"
            })
        );
        vm.stopPrank();

        vm.prank(sourceActorB);
        uint256 reqId = stackB.requestAllocation.createRequest(
            AVARequestAllocation.RequestInput({
                recognisedStateId: stateId,
                executor: address(executorB),
                responseClass: RESPONSE_CLASS,
                parametersHash: paramsHash,
                burdenHash: BURDEN_HASH,
                validUntil: validUntil
            }),
            ROLE_SOURCE,
            _auth(APP_B, ROLE_SOURCE)
        );
        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(reqId, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));
        executorB.execute(stackB.requestAllocation, reqId, RESPONSE_CLASS, paramsHash);
        require(stackB.requestAllocation.getRequest(reqId).completed, "wrapped AVABoundRequestPolicy must complete");
        require(
            policyB.COMBINED_DECISION_VALIDATION() == IAVARequestPolicy.validateRequestAllocation.selector,
            "standalone cross-kernel policy must opt into combined decision validation"
        );
        require(
            boundWrapper.COMBINED_DECISION_VALIDATION() == IAVARequestPolicy.validateRequestAllocation.selector,
            "cross-kernel wrapper over opted-in inner policy must opt into combined decision validation"
        );
        // Wrapping a custom third-party request policy without COMBINED_DECISION_VALIDATION must NOT opt in.
        AVACrossKernelEvidencePolicy nonOptedWrapper = new AVACrossKernelEvidencePolicy(
            anchorB, bytes32(0), true, address(0), address(0), address(new PermissiveApplicationModule(APP_B))
        );
        require(
            nonOptedWrapper.COMBINED_DECISION_VALIDATION() == bytes4(0),
            "cross-kernel wrapper over non-opted-in inner policy must keep dual-call validation"
        );
        AVACrossKernelEvidencePolicy openDefaultWrapper = new AVACrossKernelEvidencePolicy(
            anchorB, bytes32(0), true, address(0), address(0), address(new DefaultCoreAllocationPolicyModule())
        );
        require(
            openDefaultWrapper.COMBINED_DECISION_VALIDATION() == bytes4(0),
            "cross-kernel wrapper over open default allocation policy must keep dual-call validation"
        );

        // Direct spoofed calls to AVACrossKernelEvidencePolicy (with INNER_REQUEST_POLICY != 0) must revert
        // BEFORE forwarding to INNER_REQUEST_POLICY.
        AVAGovernanceKernel.RecognisedStateReference memory stRef = stackB.kernel.getRecognisedStateReference(stateId);
        IAVARequestPolicy.RequestContext memory spoofReq = IAVARequestPolicy.RequestContext({
            requestAllocation: address(stackB.requestAllocation),
            requestId: reqId,
            appId: APP_B,
            workflowKey: boundWorkflow,
            packageId: boundPkgId,
            primaryRecognisedStateId: stateId,
            executor: address(executorB),
            responseClass: RESPONSE_CLASS,
            parametersHash: paramsHash,
            burdenHash: BURDEN_HASH,
            commitment: reqCommitment,
            validUntil: validUntil,
            exactCommitment: true
        });
        IAVARequestPolicy.Witness[] memory spoofWitness = new IAVARequestPolicy.Witness[](1);
        spoofWitness[0] = IAVARequestPolicy.Witness({
            recognisedStateId: stateId,
            transitionId: stRef.lastTransitionId,
            governedObjectId: objId,
            packageId: boundPkgId,
            objectTypeKey: OBJECT_TYPE_B,
            subjectId: _auth(APP_B, ROLE_SOURCE),
            evidenceReceiptId: evId,
            scope: IAVARequestPolicy.RecognitionScope({
                claimHash: reqCommitment,
                useHash: RESPONSE_CLASS,
                burdenHash: BURDEN_HASH
            })
        });
        IAVARequestPolicy.DecisionContext memory spoofDecision = IAVARequestPolicy.DecisionContext({
            roleKey: ROLE_ALLOCATOR,
            authorityId: _auth(APP_B, ROLE_ALLOCATOR),
            actor: ALLOCATOR_ACTOR_B,
            evaluatedAt: uint64(block.timestamp)
        });

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelEvidencePolicy.InvalidRequestPolicyContext.selector, reqId)
        );
        boundWrapper.validateResponseSupport(spoofReq, spoofWitness);

        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelEvidencePolicy.InvalidRequestPolicyContext.selector, reqId)
        );
        boundWrapper.validateRequestAllocation(spoofReq, spoofWitness, spoofDecision);

        // An unbound wrapper claiming INNER_REQUEST_POLICY == boundInner must also be rejected by boundInner.
        UnboundRequestWrapperStub fakeWrapper = new UnboundRequestWrapperStub(address(boundInner));
        vm.expectRevert(
            abi.encodeWithSelector(DefaultCoreExactRequestPolicy.InvalidRequestPolicyContext.selector, reqId)
        );
        fakeWrapper.forwardSupport(spoofReq, spoofWitness);

        // Even when a wrapper IS bound as ALLOCATION on a DIFFERENT workflow's packageId, claiming another
        // (appId, workflowKey) with that foreign packageId must still be rejected by DefaultCoreExactRequestPolicy.
        bytes32 siblingWorkflow = keccak256("ava.crosskernel.sibling-wrapper.workflow.v1");
        AVACoreRulePackageRegistry.ModuleBinding[] memory siblingBindings =
            _coreBindings(new PermissiveApplicationModule(APP_B));
        siblingBindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(fakeWrapper));
        uint256 siblingPkgId = stackB.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_B,
                siblingWorkflow,
                ROLE_PACKAGE,
                _auth(APP_B, ROLE_PACKAGE),
                1,
                keccak256("ck.sibling.wrapper"),
                "ck:sw"
            ),
            siblingBindings
        );
        IAVARequestPolicy.RequestContext memory crossScopeReq = spoofReq;
        crossScopeReq.packageId = siblingPkgId;
        IAVARequestPolicy.Witness[] memory crossScopeWitness = new IAVARequestPolicy.Witness[](1);
        crossScopeWitness[0] = spoofWitness[0];
        crossScopeWitness[0].packageId = siblingPkgId;
        vm.expectRevert(
            abi.encodeWithSelector(DefaultCoreExactRequestPolicy.InvalidRequestPolicyContext.selector, reqId)
        );
        fakeWrapper.forwardSupport(crossScopeReq, crossScopeWitness);

        // 2) Wrap DefaultAVACorePolicyBundle as INNER_REQUEST_POLICY and execute end-to-end.
        bytes32 defaultWorkflow = keccak256("ava.crosskernel.wrapped-default.workflow.v1");
        DefaultAVACorePolicyBundle defaultInner = new DefaultAVACorePolicyBundle();
        AVACrossKernelEvidencePolicy defaultWrapper = new AVACrossKernelEvidencePolicy(
            anchorB, bytes32(0), true, address(0), address(0), address(defaultInner)
        );
        require(
            defaultWrapper.COMBINED_DECISION_VALIDATION() == IAVARequestPolicy.validateRequestAllocation.selector,
            "cross-kernel wrapper over DefaultAVACorePolicyBundle must opt into combined decision validation"
        );

        AVACoreRulePackageRegistry.ModuleBinding[] memory defaultBindings =
            _coreBindings(new PermissiveApplicationModule(APP_B));
        defaultBindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(defaultWrapper));
        defaultBindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(defaultWrapper));
        defaultBindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(defaultWrapper));
        uint256 defaultPkgId = stackB.packageRegistry.registerRulePackage(
            _corePackageInput(
                APP_B,
                defaultWorkflow,
                ROLE_PACKAGE,
                _auth(APP_B, ROLE_PACKAGE),
                1,
                keccak256("ck.wrapped.default"),
                "ck:wd"
            ),
            defaultBindings
        );
        stackB.kernel.bindTransitionGuard(defaultPkgId, address(defaultWrapper));

        bytes32 commitment2 = defaultWrapper.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 300);
        bytes32 paramsHash2 = keccak256("wrapped.default.params");
        bytes32 reqCommitment2 = stackB.requestAllocation.commitmentFor(
            APP_B, address(executorB), RESPONSE_CLASS, paramsHash2, BURDEN_HASH, validUntil
        );

        vm.startPrank(sourceActorB);
        uint256 evId2 = stackB.evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_B,
                workflowKey: defaultWorkflow,
                packageId: defaultPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                commitment: commitment2,
                evidenceTypeHash: defaultWrapper.FOREIGN_EVIDENCE_TYPE(),
                disclosurePolicyId: stackB.disclosurePolicyId,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:wd-ev"
            })
        );
        uint256 objId2 = stackB.kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP_B,
                workflowKey: defaultWorkflow,
                packageId: defaultPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE_B,
                objectCommitment: reqCommitment2,
                parentObjectId: 0,
                subjectId: _auth(APP_B, ROLE_SOURCE),
                evidenceReceiptId: evId2,
                disclosurePolicyId: stackB.disclosurePolicyId,
                metadataHash: reqCommitment2,
                authorityId: _auth(APP_B, ROLE_SOURCE),
                uri: "ck:wd-obj"
            })
        );
        vm.stopPrank();

        vm.startPrank(VERIFIER_ACTOR_B);
        uint256 stateId2 = stackB.kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId2,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("wd.form"),
                reasonURI: "ck:wd-form"
            })
        );
        stackB.kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId2,
                roleKey: ROLE_VERIFIER,
                authorityId: _auth(APP_B, ROLE_VERIFIER),
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("wd.vest"),
                reasonURI: "ck:wd-vest"
            })
        );
        vm.stopPrank();

        vm.prank(sourceActorB);
        uint256 reqId2 = stackB.requestAllocation.createRequest(
            AVARequestAllocation.RequestInput({
                recognisedStateId: stateId2,
                executor: address(executorB),
                responseClass: RESPONSE_CLASS,
                parametersHash: paramsHash2,
                burdenHash: BURDEN_HASH,
                validUntil: validUntil
            }),
            ROLE_SOURCE,
            _auth(APP_B, ROLE_SOURCE)
        );
        vm.prank(ALLOCATOR_ACTOR_B);
        stackB.requestAllocation.approve(reqId2, ROLE_ALLOCATOR, _auth(APP_B, ROLE_ALLOCATOR));
        executorB.execute(stackB.requestAllocation, reqId2, RESPONSE_CLASS, paramsHash2);
        require(stackB.requestAllocation.getRequest(reqId2).completed, "wrapped DefaultAVACorePolicyBundle must complete");
    }

    function testDirectValidateTransitionRejectsMismatchedPackageId() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.validate-transition.pkg"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(990, keccak256("block.990"), stateRoot, BASE_TIME, 1);

        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 600);
        uint256 evidenceIdB = _registerForeignEvidenceOnB(commitment);
        uint256 targetStateId = _formAndVestTargetStateOnB(evidenceIdB, keccak256("validate-transition.claim"));

        // Direct calls with canonical packageId succeed for both live-checked and bypass statuses.
        policyB.validateTransition(
            stackB.packageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.TransitionKind.Generic
        );
        policyB.validateTransition(
            stackB.packageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.TransitionKind.Generic
        );

        // Direct calls with mismatched packageId must revert InvalidState(targetStateId) regardless of toStatus.
        uint256 wrongPackageId = stackB.packageId + 1;
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, targetStateId));
        policyB.validateTransition(
            wrongPackageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Challengeable,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.TransitionKind.Generic
        );

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, targetStateId));
        policyB.validateTransition(
            wrongPackageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.TransitionKind.Generic
        );

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, targetStateId));
        policyB.validateTransition(
            wrongPackageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Downgraded,
            AVACoreTypes.TransitionKind.ChallengeCorrection
        );

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, targetStateId));
        policyB.validateTransition(
            wrongPackageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Voided,
            AVACoreTypes.TransitionKind.AuthorisedRepair
        );

        // Direct call for unknown recognisedStateId must revert UnknownReference even on Frozen bypass status.
        uint256 missingStateId = 999_999;
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, missingStateId));
        policyB.validateTransition(
            stackB.packageId,
            missingStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.TransitionKind.Generic
        );

        // Kernel-originated calls bypass the redundant source-state packageId check cleanly.
        vm.prank(address(stackB.kernel));
        policyB.validateTransition(
            stackB.packageId,
            targetStateId,
            AVACoreTypes.RecognisedStateStatus.Vested,
            AVACoreTypes.RecognisedStateStatus.Frozen,
            AVACoreTypes.TransitionKind.Generic
        );
    }

    function testDirectValidateEvidenceUseRejectsInactiveForeignReceipt() public {
        (, AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf) =
            _createVestedSourceStateOnA(keccak256("source.validate-evidence-use.inactive"));

        vm.chainId(CHAIN_B);
        (bytes32 stateRoot, bytes32[] memory proof) = _buildFourLeafMerkleTree(leaf);
        uint256 anchorId = _submitDefaultAnchor(991, keccak256("block.991"), stateRoot, BASE_TIME, 1);

        bytes32 commitment = policyB.registerForeignEvidenceProof(APP_B, anchorId, leaf, proof, 600);
        uint256 revokedEvId = _registerForeignEvidenceOnB(commitment);
        uint256 expiredEvId = _registerForeignEvidenceOnB(commitment);

        stackB.authorityMatrix.setPermission(APP_B, ROLE_SOURCE, AVACoreTypes.ACTION_RECORD_EVIDENCE_LIFECYCLE, true);
        vm.startPrank(sourceActorB);
        stackB.evidenceRegistry.recordEvidenceLifecycle(
            revokedEvId,
            ROLE_SOURCE,
            _auth(APP_B, ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("ev.revoked"),
            "ck:ev-revoked"
        );
        stackB.evidenceRegistry.recordEvidenceLifecycle(
            expiredEvId,
            ROLE_SOURCE,
            _auth(APP_B, ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Expire,
            0,
            keccak256("ev.expired"),
            "ck:ev-expired"
        );
        vm.stopPrank();

        bytes32 evType = policyB.FOREIGN_EVIDENCE_TYPE();
        bytes32 subjectId = _auth(APP_B, ROLE_SOURCE);
        uint256[2] memory evIds = [revokedEvId, expiredEvId];
        for (uint256 i; i < evIds.length; ++i) {
            uint256 evId = evIds[i];
            IAVAApplicationModule.EvidenceUseContext memory ctx = IAVAApplicationModule.EvidenceUseContext({
                appId: APP_B,
                workflowKey: WORKFLOW_B,
                packageId: stackB.packageId,
                actionKey: AVACoreTypes.ACTION_REQUIRE_USABLE_EVIDENCE,
                roleKey: ROLE_SOURCE,
                stage: AVACoreTypes.Stage.Verification,
                targetId: 0,
                objectTypeKey: OBJECT_TYPE_B,
                subjectId: subjectId,
                evidenceId: evId,
                evidenceTypeHash: evType,
                disclosurePolicyId: stackB.disclosurePolicyId,
                evidenceStatus: AVACoreTypes.EvidenceStatus.Active,
                authorityId: subjectId,
                actor: sourceActorB
            });

            vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EvidenceUnavailable.selector, evId));
            policyB.validateEvidenceUse(ctx);

            ctx.actionKey = AVACoreTypes.ACTION_FORM_RECOGNISED_STATE;
            vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, evId));
            policyB.validateEvidenceUse(ctx);

            ctx.actionKey = AVACoreTypes.ACTION_RESOLVE_CHALLENGE;
            policyB.validateEvidenceUse(ctx);
        }
    }

    function _assertFullForeignProof(
        AVACrossKernelEvidencePolicy.ForeignEvidenceProof memory got,
        AVACrossKernelAnchor.ForeignRecognitionLeaf memory leaf,
        bytes32 expectedLeafHash,
        uint256 expectedAnchorId,
        uint64 expectedExpiresAt
    ) private view {
        require(
            got.localAppId == APP_B && got.sourceChainId == leaf.sourceChainId && got.sourceKernel == leaf.sourceKernel
                && got.sourceAppId == leaf.sourceAppId && got.sourceRecognisedStateId == leaf.sourceRecognisedStateId
                && got.sourceTransitionId == leaf.sourceTransitionId && got.sourceObjectId == leaf.sourceObjectId
                && got.sourceStatus == leaf.sourceStatus && got.sourceStateCommitment == leaf.sourceStateCommitment
                && got.sourceRulePackageHash == leaf.sourceRulePackageHash && got.finalityRuleHash == FINALITY_RULE_QBFT
                && got.leafHash == expectedLeafHash && got.anchorId == expectedAnchorId
                && got.expiresAt == expectedExpiresAt && got.attestedAt == BASE_TIME && got.attestedBy == address(this),
            "full foreign evidence proof readback mismatch"
        );
    }

    function testCompactEip2098AndMalleabilityParityForSubmitAnchor() public {
        vm.chainId(CHAIN_B);
        AVACrossKernelAnchor.AnchorInput memory input = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP_B,
            sourceChainId: CHAIN_A,
            sourceKernel: address(stackA.kernel),
            sourceBlockNumber: 777,
            sourceBlockHash: keccak256("block.777"),
            stateRoot: keccak256("root.777"),
            finalityRuleHash: FINALITY_RULE_QBFT,
            sourceTimestamp: BASE_TIME,
            anchorSequence: 77
        });
        bytes32 digest = anchorB.anchorDigest(input);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(ANCHORER_1_PK, digest);
        (uint8 v3, bytes32 r3, bytes32 s3) = vm.sign(ANCHORER_3_PK, digest);
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

        address[] memory signers = new address[](2);
        signers[0] = anchorer1;
        signers[1] = anchorer3;
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(r1, bytes32(secp256k1n - uint256(s1)), uint8(v1 == 27 ? 28 : 27));
        sigs[1] = abi.encodePacked(r3, bytes32((uint256(v3 - 27) << 255) | uint256(s3)));

        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorerSignature.selector, anchorer1));
        anchorB.submitAnchor(input, signers, sigs);

        sigs[0] = abi.encodePacked(r1, s1, uint8(v1 - 27));
        vm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorerSignature.selector, anchorer1));
        anchorB.submitAnchor(input, signers, sigs);

        sigs[0] = abi.encodePacked(r1, bytes32((uint256(v1 - 27) << 255) | uint256(s1)));
        uint256 anchorId = anchorB.submitAnchor(input, signers, sigs);
        require(anchorId != 0, "compact quorum anchor failed");
    }
}
