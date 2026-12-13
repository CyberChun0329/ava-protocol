// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../../src/core/AVAIdentityRegistry.sol";
import {IAVAEvidencePolicyModule, IAVAVerificationModule} from "../../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVAApplicationModule} from "../../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../src/interfaces/IRuleModuleIdentity.sol";
import {AVARequestAllocation} from "../../src/extensions/requests/AVARequestAllocation.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";

/// @notice Encoding shared by the evaluator and the application for claims, verdicts and model provenance.
library ActorProvenanceCodec {
    bytes32 internal constant PROVENANCE_DOMAIN = keccak256("ava.pattern.actor-provenance.v1");
    bytes32 internal constant ASSESSMENT_DOMAIN = keccak256("ava.pattern.ai-assessment.v1");
    bytes32 internal constant METADATA_DOMAIN = keccak256("ava.pattern.ai-metadata.v1");

    enum AssessmentVerdict {
        Abstain,
        Pass,
        Fail
    }

    struct ActorProvenance {
        string model;
        string version;
        bytes32 promptHash;
        bytes32 toolsetHash;
    }

    function provenanceHash(ActorProvenance memory p) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(PROVENANCE_DOMAIN, keccak256(bytes(p.model)), keccak256(bytes(p.version)), p.promptHash, p.toolsetHash)
        );
    }

    function assessmentCommitment(bytes32 claimHash, AssessmentVerdict verdict, ActorProvenance memory p)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(ASSESSMENT_DOMAIN, claimHash, uint8(verdict), provenanceHash(p)));
    }

    function objectMetadataHash(bytes32 claimHash, ActorProvenance memory p) internal pure returns (bytes32) {
        return keccak256(abi.encode(METADATA_DOMAIN, claimHash, provenanceHash(p)));
    }
}

/// @notice Accepts only Pass, Abstain or Fail from an evaluator with a provenance URI.
///         Only Pass can support recognition under this rule.
contract BoundedAIEvaluatorPolicyModule is IAVAEvidencePolicyModule, IAVAVerificationModule, RuleModuleIdentity {
    error MissingActorProvenanceURI(bytes32 subjectId);
    error UnrecognizedVerdictDomain(bytes32 evidenceTypeHash);
    error AIEvaluatorAbstainedOrFailed(uint256 evidenceId, bytes32 evidenceTypeHash);
    error ExpectedEvaluatorEvidenceNotFromAI(uint256 evidenceId, bytes32 subjectId);
    error UnapprovedProvenanceDigest(bytes32 actualMetadataHash, bytes32 expectedMetadataHash);

    bytes32 public constant AI_VERDICT_PASS = keccak256("ava.pattern.ai.verdict.pass.v1");
    bytes32 public constant AI_VERDICT_ABSTAIN = keccak256("ava.pattern.ai.verdict.abstain.v1");
    bytes32 public constant AI_VERDICT_FAIL = keccak256("ava.pattern.ai.verdict.fail.v1");

    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVAGovernanceKernel public immutable KERNEL;
    bytes32 public immutable AI_ROLE;

    constructor(
        AVAIdentityRegistry identityRegistry_,
        AVAEvidenceRegistry evidenceRegistry_,
        AVAGovernanceKernel kernel_,
        bytes32 aiRole_
    ) {
        IDENTITY_REGISTRY = identityRegistry_;
        EVIDENCE_REGISTRY = evidenceRegistry_;
        KERNEL = kernel_;
        AI_ROLE = aiRole_;
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata context) external view {
        if (context.roleKey == AI_ROLE) {
            // Check the verdict type before accepting the evidence.
            if (
                context.evidenceTypeHash != AI_VERDICT_PASS && context.evidenceTypeHash != AI_VERDICT_ABSTAIN
                    && context.evidenceTypeHash != AI_VERDICT_FAIL
            ) {
                revert UnrecognizedVerdictDomain(context.evidenceTypeHash);
            }
            // The policy checks that a provenance URI is present. The application must verify what it identifies.
            AVACoreTypes.SubjectRecord memory sub = IDENTITY_REGISTRY.getSubject(context.authorityId);
            if (bytes(sub.uri).length == 0) {
                revert MissingActorProvenanceURI(context.authorityId);
            }
        }
    }

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure {}

    function validateVerification(IAVAApplicationModule.RecognisedStateFormationContext calldata context) external view {
        AVACoreTypes.GovernedObjectRecord memory obj = KERNEL.getGovernedObject(context.governedObjectId);
        AVACoreTypes.EvidenceRecord memory ev = EVIDENCE_REGISTRY.getEvidence(obj.evidenceReceiptId);
        AVACoreTypes.SubjectRecord memory evAttestor = IDENTITY_REGISTRY.getSubject(ev.authorityId);
        if (evAttestor.roleKey != AI_ROLE) {
            revert ExpectedEvaluatorEvidenceNotFromAI(obj.evidenceReceiptId, ev.authorityId);
        }
        // Keep a failed or abstained assessment as evidence without recognising the claim.
        if (ev.evidenceTypeHash != AI_VERDICT_PASS) {
            revert AIEvaluatorAbstainedOrFailed(obj.evidenceReceiptId, ev.evidenceTypeHash);
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(address(IDENTITY_REGISTRY), address(EVIDENCE_REGISTRY), address(KERNEL), AI_ROLE));
    }
}

contract AIVerifierExecutor {
    uint256 public executions;

    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 response, bytes32 params) external {
        allocation.consume(requestId, response, params, msg.sender);
        ++executions;
        allocation.complete(requestId, keccak256(abi.encode("pattern7.effect", requestId, executions)));
    }
}

interface AIVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes calldata revertData) external;
}

/// @notice An evaluator supplies evidence. The verifier and allocator retain their own decisions.
contract BoundedAIVerifierPatternTest is RequestAllocationFixture {
    AIVm private constant aivm = AIVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.pattern.bounded-ai-verifier.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.pattern.ai.evaluated-object.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.pattern.ai.response.v1");
    bytes32 private constant PARAMETERS = keccak256("ava.pattern.ai.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.pattern.ai.burden.v1");
    bytes32 private constant ROLE_AI_EVALUATOR = keccak256("ava.pattern.ai.role.evaluator.v1");
    bytes32 private constant AI_SUBJECT_V1 = keccak256("ava.pattern.ai.subject.evaluator.v1");
    bytes32 private constant AI_SUBJECT_V2 = keccak256("ava.pattern.ai.subject.evaluator.v2");

    uint256 private constant AI_PK = 0x7701;
    address private constant RELAYER = address(0x7702);

    address private aiEvaluator;
    BoundedAIEvaluatorPolicyModule private aiPolicy;
    AIVerifierExecutor private executor;
    uint256 private nonceCounter;

    string private constant AI_PROVENANCE_URI_V1 =
        "ava-provenance:v1?model=verifier-llm&version=2026-04-01&prompt=0xprompt1&toolset=0xtools1";
    string private constant AI_PROVENANCE_URI_V2 =
        "ava-provenance:v1?model=verifier-llm&version=2026-05-01&prompt=0xprompt2&toolset=0xtools2";

    function setUp() public {
        PermissiveApplicationModule appMod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appMod, OBJECT_TYPE);

        aiEvaluator = aivm.addr(AI_PK);
        aiPolicy = new BoundedAIEvaluatorPolicyModule(identityRegistry, evidenceRegistry, kernel, ROLE_AI_EVALUATOR);
        executor = new AIVerifierExecutor();

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(aiPolicy));
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(aiPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "pattern:bounded-ai-v2"
            ),
            requestPackageId,
            bindings
        );

        // The evaluator may register evidence. It has no permission to recognise, vest or approve.
        identityRegistry.assignSubject(aiEvaluator, APP, ROLE_AI_EVALUATOR, AI_SUBJECT_V1, AI_PROVENANCE_URI_V1);
        authorityMatrix.setPermission(APP, ROLE_AI_EVALUATOR, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
    }

    function _sampleProvenanceV1() private pure returns (ActorProvenanceCodec.ActorProvenance memory) {
        return ActorProvenanceCodec.ActorProvenance({
            model: "verifier-llm",
            version: "2026-04-01",
            promptHash: keccak256("system-prompt:rubric-v1"),
            toolsetHash: keccak256("toolset:readonly-static-check-v1")
        });
    }

    function _relaySignedAIAssessment(
        bytes32 aiSubject,
        bytes32 claimHash,
        ActorProvenanceCodec.AssessmentVerdict verdict,
        bytes32 verdictTypeHash,
        ActorProvenanceCodec.ActorProvenance memory prov
    ) private returns (uint256 evidenceId) {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_AI_EVALUATOR,
            subjectId: _authority(ROLE_SOURCE),
            commitment: ActorProvenanceCodec.assessmentCommitment(claimHash, verdict, prov),
            evidenceTypeHash: verdictTypeHash,
            disclosurePolicyId: requestPolicyId,
            authorityId: aiSubject,
            uri: AI_PROVENANCE_URI_V1
        });
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 sigNonce = keccak256(abi.encode("pattern7.ai.nonce", ++nonceCounter));
        bytes32 digest = evidenceRegistry.signedEvidenceDigest(input, aiEvaluator, deadline, sigNonce);
        (uint8 v, bytes32 r, bytes32 s) = aivm.sign(AI_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        // A relayer pays for submitting the signed assessment. The evaluator needs no ETH.
        requestVm.prank(RELAYER);
        evidenceId = evidenceRegistry.registerSignedEvidence(input, aiEvaluator, deadline, sigNonce, sig);
    }

    function testBoundedAIEvaluatorPassAllowsAuthorisedVerificationAndAllocationWhileAIBoundaryHolds() public {
        ActorProvenanceCodec.ActorProvenance memory prov = _sampleProvenanceV1();
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
        );
        uint256 aiEvId = _relaySignedAIAssessment(
            AI_SUBJECT_V1, commitment, ActorProvenanceCodec.AssessmentVerdict.Pass, aiPolicy.AI_VERDICT_PASS(), prov
        );

        // The object links to the assessment and commits to the provenance supplied with it.
        bytes32 metaHash = ActorProvenanceCodec.objectMetadataHash(commitment, prov);
        requestVm.prank(SOURCE_ACTOR);
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commitment,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: aiEvId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: metaHash,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern7:evaluated-object"
            })
        );

        // The evaluator cannot turn its own assessment into a recognised state.
        requestVm.prank(aiEvaluator);
        requestVm.expectRevert();
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_AI_EVALUATOR,
                authorityId: AI_SUBJECT_V1,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("ai.self-recognise"),
                reasonURI: "pattern7:ai-self"
            })
        );

        // A separate verifier forms and vests the recognised state.
        requestVm.startPrank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("verifier.accept-ai-pass"),
                reasonURI: "pattern7:verifier-accept"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();

        // Approval requires the allocator even when the evaluator returned Pass.
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );
        requestVm.prank(aiEvaluator);
        requestVm.expectRevert();
        requestAllocation.approve(requestId, ROLE_AI_EVALUATOR, AI_SUBJECT_V1);

        _approveRequest(requestId);
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
        require(requestAllocation.getRequest(requestId).completed, "authorised allocation after AI Pass must complete");
    }

    function testAIAbstentionAndOutOfDomainVerdictsFailClosedPreventingAllocation() public {
        ActorProvenanceCodec.ActorProvenance memory prov = _sampleProvenanceV1();
        bytes32 claimHash = keccak256("pattern7.uncertain-claim");

        // Registration rejects an unknown verdict.
        bytes32 bogusVerdict = keccak256("ava.pattern.ai.verdict.maybe-approve.v1");
        AVAEvidenceRegistry.EvidenceRegistrationInput memory badIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_AI_EVALUATOR,
            subjectId: AI_SUBJECT_V1,
            commitment: keccak256("bogus"),
            evidenceTypeHash: bogusVerdict,
            disclosurePolicyId: requestPolicyId,
            authorityId: AI_SUBJECT_V1,
            uri: AI_PROVENANCE_URI_V1
        });
        requestVm.prank(aiEvaluator);
        aivm.expectRevert(
            abi.encodeWithSelector(BoundedAIEvaluatorPolicyModule.UnrecognizedVerdictDomain.selector, bogusVerdict)
        );
        evidenceRegistry.registerEvidence(badIn);

        // Abstain is a valid record but cannot support recognition.
        uint256 abstainEvId = _relaySignedAIAssessment(
            AI_SUBJECT_V1,
            claimHash,
            ActorProvenanceCodec.AssessmentVerdict.Abstain,
            aiPolicy.AI_VERDICT_ABSTAIN(),
            prov
        );
        requestVm.prank(SOURCE_ACTOR);
        uint256 abstainObjId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: claimHash,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: abstainEvId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: ActorProvenanceCodec.objectMetadataHash(claimHash, prov),
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern7:abstain-obj"
            })
        );

        bytes32 abstainType = aiPolicy.AI_VERDICT_ABSTAIN();
        requestVm.prank(VERIFIER_ACTOR);
        aivm.expectRevert(
            abi.encodeWithSelector(
                BoundedAIEvaluatorPolicyModule.AIEvaluatorAbstainedOrFailed.selector, abstainEvId, abstainType
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: abstainObjId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("try.override.abstain"),
                reasonURI: "pattern7:try-override-abstain"
            })
        );
    }

    /// @notice Recover the provenance URI, recompute both commitments and rotate the evaluator identity.
    ///         The application keeps the model, version, prompt and toolset details off chain.
    function testActorProvenanceFieldCapacityAndQueryBoundaryAudit() public {
        ActorProvenanceCodec.ActorProvenance memory prov = _sampleProvenanceV1();
        bytes32 claimHash = keccak256("pattern7.provenance-audit-claim");

        uint256 evId = _relaySignedAIAssessment(
            AI_SUBJECT_V1, claimHash, ActorProvenanceCodec.AssessmentVerdict.Pass, aiPolicy.AI_VERDICT_PASS(), prov
        );
        bytes32 expectedMetaHash = ActorProvenanceCodec.objectMetadataHash(claimHash, prov);
        requestVm.prank(SOURCE_ACTOR);
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: claimHash,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: expectedMetaHash,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern7:provenance-obj"
            })
        );

        // The subject retains the original provenance URI.
        AVACoreTypes.SubjectRecord memory sub = identityRegistry.getSubject(AI_SUBJECT_V1);
        require(
            keccak256(bytes(sub.uri)) == keccak256(bytes(AI_PROVENANCE_URI_V1)),
            "AVAIdentityRegistry.uri must preserve full provenance URI"
        );

        // The assessment binds the claim, verdict and four provenance fields.
        AVACoreTypes.EvidenceRecord memory ev = evidenceRegistry.getEvidence(evId);
        require(ev.evidenceTypeHash == aiPolicy.AI_VERDICT_PASS(), "evidenceTypeHash carries verdict schema");
        require(
            ev.commitment
                == ActorProvenanceCodec.assessmentCommitment(claimHash, ActorProvenanceCodec.AssessmentVerdict.Pass, prov),
            "commitment binds all 4 provenance attributes"
        );

        // Each change to a provenance field changes the assessment commitment.
        ActorProvenanceCodec.ActorProvenance memory tamperedModel = _sampleProvenanceV1();
        tamperedModel.model = "other-llm";
        require(
            ActorProvenanceCodec.assessmentCommitment(claimHash, ActorProvenanceCodec.AssessmentVerdict.Pass, tamperedModel)
                != ev.commitment,
            "model tamper must break commitment"
        );

        ActorProvenanceCodec.ActorProvenance memory tamperedVersion = _sampleProvenanceV1();
        tamperedVersion.version = "2026-04-02";
        require(
            ActorProvenanceCodec.assessmentCommitment(
                claimHash, ActorProvenanceCodec.AssessmentVerdict.Pass, tamperedVersion
            ) != ev.commitment,
            "version tamper must break commitment"
        );

        ActorProvenanceCodec.ActorProvenance memory tamperedPrompt = _sampleProvenanceV1();
        tamperedPrompt.promptHash = keccak256("system-prompt:tampered");
        require(
            ActorProvenanceCodec.assessmentCommitment(
                claimHash, ActorProvenanceCodec.AssessmentVerdict.Pass, tamperedPrompt
            ) != ev.commitment,
            "promptHash tamper must break commitment"
        );

        ActorProvenanceCodec.ActorProvenance memory tamperedTools = _sampleProvenanceV1();
        tamperedTools.toolsetHash = keccak256("toolset:shell-exec");
        require(
            ActorProvenanceCodec.assessmentCommitment(claimHash, ActorProvenanceCodec.AssessmentVerdict.Pass, tamperedTools)
                != ev.commitment,
            "toolsetHash tamper must break commitment"
        );

        // The object commits to the claim and the same provenance.
        AVACoreTypes.GovernedObjectRecord memory obj = kernel.getGovernedObject(objId);
        require(obj.metadataHash == expectedMetaHash, "metadataHash binds provenance on governed object");

        // The URI is fixed per subject. Deactivate V1 and register V2 under a new ID
        // so past assessments still resolve to the original URI.
        identityRegistry.deactivateSubject(AI_SUBJECT_V1);
        identityRegistry.assignSubject(aiEvaluator, APP, ROLE_AI_EVALUATOR, AI_SUBJECT_V2, AI_PROVENANCE_URI_V2);
        require(
            keccak256(bytes(identityRegistry.getSubject(AI_SUBJECT_V1).uri)) == keccak256(bytes(AI_PROVENANCE_URI_V1)),
            "deactivated V1 retains original provenance URI"
        );
        require(
            keccak256(bytes(identityRegistry.getSubject(AI_SUBJECT_V2).uri)) == keccak256(bytes(AI_PROVENANCE_URI_V2)),
            "new V2 subject binds rotated provenance URI"
        );

        // Core stores the URI and digests. To check a prompt hash, retrieve the inputs and recompute
        // the digest. A rule module can also restrict which digests it accepts.
        bytes32 v1ProvenanceDigest = ActorProvenanceCodec.provenanceHash(prov);
        require(v1ProvenanceDigest != bytes32(0), "canonical provenance digest non-zero");
    }
}
