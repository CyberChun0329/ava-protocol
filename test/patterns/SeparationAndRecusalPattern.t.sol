// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../src/core/AVAGovernanceKernel.sol";
import {
    IAVAAllocationPolicyModule,
    IAVAAntiAbusePolicyModule,
    IAVAAuthorityPolicyModule,
    IAVATransitionRuleModule,
    IAVAVerificationModule
} from "../../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVARequestPolicy} from "../../src/core/interfaces/IAVARequestPolicy.sol";
import {IAVAApplicationModule} from "../../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../../src/interfaces/IRuleModuleIdentity.sol";
import {AVARequestAllocation} from "../../src/extensions/requests/AVARequestAllocation.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";

/// @notice Stores recusals outside the rule module so a new disclosure leaves moduleIdentityHash() unchanged.
contract ConflictRecusalBook {
    address public immutable COMPLIANCE_ADMIN;
    mapping(bytes32 => mapping(address => bool)) public recusedForSubject;
    mapping(uint256 => mapping(address => bool)) public recusedForObject;

    error NotComplianceAdmin();

    event SubjectRecusalRecorded(bytes32 indexed subjectId, address indexed actor, bytes32 reasonHash);
    event ObjectRecusalRecorded(uint256 indexed governedObjectId, address indexed actor, bytes32 reasonHash);

    constructor(address complianceAdmin) {
        COMPLIANCE_ADMIN = complianceAdmin;
    }

    function recordSubjectRecusal(bytes32 subjectId, address actor, bytes32 reasonHash) external {
        if (msg.sender != COMPLIANCE_ADMIN && msg.sender != actor) revert NotComplianceAdmin();
        recusedForSubject[subjectId][actor] = true;
        emit SubjectRecusalRecorded(subjectId, actor, reasonHash);
    }

    function recordObjectRecusal(uint256 governedObjectId, address actor, bytes32 reasonHash) external {
        if (msg.sender != COMPLIANCE_ADMIN && msg.sender != actor) revert NotComplianceAdmin();
        recusedForObject[governedObjectId][actor] = true;
        emit ObjectRecusalRecorded(governedObjectId, actor, reasonHash);
    }

    function isRecused(bytes32 subjectId, uint256 governedObjectId, address actor) external view returns (bool) {
        return recusedForSubject[subjectId][actor] || recusedForObject[governedObjectId][actor];
    }
}

/// @notice Enforces separation of duties and recusals across Attribution, Verification and Allocation.
contract SeparationAndRecusalPolicyModule is
    IAVAApplicationModule,
    IAVAVerificationModule,
    IAVATransitionRuleModule,
    IAVAAuthorityPolicyModule,
    IAVAAntiAbusePolicyModule,
    IAVAAllocationPolicyModule,
    IAVARequestPolicy,
    RuleModuleIdentity
{
    error InvalidRequestPolicyContext(uint256 requestId);
    error SelfRecognitionProhibited(address actor, uint256 governedObjectId);
    error EvidenceAuthorCannotVerify(address actor, uint256 evidenceId);
    error ConflictedActorRecused(address actor, uint256 governedObjectId);
    error SelfAllocationProhibited(address actor, uint256 requestId);
    error VerifierCannotAllocate(address actor, uint256 requestId);

    bytes32 public immutable APP_ID;
    AVAGovernanceKernel public immutable KERNEL;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    ConflictRecusalBook public immutable RECUSAL_BOOK;

    constructor(
        bytes32 appId,
        AVAGovernanceKernel kernel_,
        AVAEvidenceRegistry evidenceRegistry_,
        ConflictRecusalBook recusalBook_
    ) {
        if (appId == bytes32(0)) revert AVACoreTypes.EmptyValue();
        APP_ID = appId;
        KERNEL = kernel_;
        EVIDENCE_REGISTRY = evidenceRegistry_;
        RECUSAL_BOOK = recusalBook_;
    }

    function applicationId() external view returns (bytes32) {
        return APP_ID;
    }

    function validateGovernedObject(GovernedObjectContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateRecognisedStateFormation(RecognisedStateFormationContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
        _enforceVerificationIndependence(context.governedObjectId, context.subjectId, context.authorityId, context.actor);
    }

    function validateRecognisedStateTransition(RecognisedStateTransitionContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
        _enforceVerificationIndependence(context.governedObjectId, context.subjectId, context.authorityId, context.actor);
    }

    function validateEvidence(EvidenceContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateDownstreamRecord(DownstreamRecordContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateAllocation(AllocationPolicyContext calldata context) external view {
        if (context.record.appId != APP_ID) revert AVACoreTypes.InvalidState(context.record.packageId);
    }

    function validateVerification(IAVAApplicationModule.RecognisedStateFormationContext calldata context) external view {
        _enforceVerificationIndependence(context.governedObjectId, context.subjectId, context.authorityId, context.actor);
    }

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata context) external view {
        _enforceVerificationIndependence(context.governedObjectId, context.subjectId, context.authorityId, context.actor);
    }

    function validateAuthority(AuthorityContext calldata context) external pure {
        if (
            context.actionKey == AVACoreTypes.ACTION_FORM_RECOGNISED_STATE
                || context.actionKey == AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE
                || context.actionKey == AVACoreTypes.ACTION_VEST_RECOGNISED_STATE
        ) {
            if (context.authorityId == context.targetSubjectId) {
                revert SelfRecognitionProhibited(context.actor, context.targetId);
            }
        }
    }

    function validateAntiAbuse(AntiAbuseContext calldata context) external view {
        if (
            context.actionKey == AVACoreTypes.ACTION_FORM_RECOGNISED_STATE
                || context.actionKey == AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE
                || context.actionKey == AVACoreTypes.ACTION_VEST_RECOGNISED_STATE
        ) {
            uint256 objectId = context.actionKey == AVACoreTypes.ACTION_FORM_RECOGNISED_STATE
                ? context.targetId
                : KERNEL.getRecognisedStateReference(context.targetId).governedObjectId;
            if (RECUSAL_BOOK.isRecused(context.targetSubjectId, objectId, context.actor)) {
                revert ConflictedActorRecused(context.actor, objectId);
            }
        }
    }

    function validateResponseSupport(RequestContext calldata request, Witness[] calldata witness) external view {
        _validateExactSupport(request, witness);
    }

    function validateRequestAllocation(
        RequestContext calldata request,
        Witness[] calldata witness,
        DecisionContext calldata decision
    ) external view {
        _validateExactSupport(request, witness);
        if (
            decision.roleKey == bytes32(0) || decision.authorityId == bytes32(0) || decision.actor == address(0)
                || decision.evaluatedAt != block.timestamp
        ) {
            revert InvalidRequestPolicyContext(request.requestId);
        }
        Witness calldata source = witness[0];
        _enforceAllocationIndependence(
            source.recognisedStateId,
            source.governedObjectId,
            source.subjectId,
            decision.authorityId,
            decision.actor,
            request.requestId
        );
    }

    function _validateExactSupport(RequestContext calldata request, Witness[] calldata witness) private view {
        if (
            request.requestAllocation == address(0) || request.requestId == 0 || request.appId != APP_ID
                || request.workflowKey == bytes32(0) || request.packageId == 0
                || request.primaryRecognisedStateId == 0 || request.executor == address(0)
                || request.responseClass == bytes32(0) || request.parametersHash == bytes32(0)
                || request.burdenHash == bytes32(0) || request.validUntil <= block.timestamp || !request.exactCommitment
                || witness.length != 1
        ) {
            revert InvalidRequestPolicyContext(request.requestId);
        }
        Witness calldata source = witness[0];
        if (
            source.recognisedStateId != request.primaryRecognisedStateId || source.transitionId == 0
                || source.governedObjectId == 0 || source.packageId != request.packageId
                || source.scope.claimHash != request.commitment || source.scope.useHash != request.responseClass
                || source.scope.burdenHash != request.burdenHash
        ) {
            revert InvalidRequestPolicyContext(request.requestId);
        }
    }

    function _enforceVerificationIndependence(
        uint256 governedObjectId,
        bytes32 subjectId,
        bytes32 authorityId,
        address actor
    ) private view {
        AVACoreTypes.GovernedObjectRecord memory obj = KERNEL.getGovernedObject(governedObjectId);
        if (authorityId == subjectId || actor == obj.registeredBy) {
            revert SelfRecognitionProhibited(actor, governedObjectId);
        }
        AVACoreTypes.EvidenceRecord memory ev = EVIDENCE_REGISTRY.getEvidence(obj.evidenceReceiptId);
        if (actor == ev.registeredBy || authorityId == ev.authorityId) {
            revert EvidenceAuthorCannotVerify(actor, obj.evidenceReceiptId);
        }
        if (RECUSAL_BOOK.isRecused(subjectId, governedObjectId, actor)) {
            revert ConflictedActorRecused(actor, governedObjectId);
        }
    }

    function _enforceAllocationIndependence(
        uint256 recognisedStateId,
        uint256 governedObjectId,
        bytes32 subjectId,
        bytes32 authorityId,
        address actor,
        uint256 requestId
    ) private view {
        AVACoreTypes.GovernedObjectRecord memory obj = KERNEL.getGovernedObject(governedObjectId);
        AVACoreTypes.EvidenceRecord memory ev = EVIDENCE_REGISTRY.getEvidence(obj.evidenceReceiptId);
        if (
            authorityId == subjectId || actor == obj.registeredBy || actor == ev.registeredBy
                || authorityId == ev.authorityId
        ) {
            revert SelfAllocationProhibited(actor, requestId);
        }
        if (RECUSAL_BOOK.isRecused(subjectId, governedObjectId, actor)) {
            revert ConflictedActorRecused(actor, governedObjectId);
        }
        AVACoreTypes.RecognisedStateRecord memory state = KERNEL.getRecognisedState(recognisedStateId);
        AVACoreTypes.RecognisedStateTransitionRecord memory lastTx =
            KERNEL.getRecognisedStateTransition(state.lastTransitionId);
        if (actor == state.createdBy || actor == lastTx.createdBy || authorityId == lastTx.authorityId) {
            revert VerifierCannotAllocate(actor, requestId);
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(APP_ID, address(KERNEL), address(EVIDENCE_REGISTRY), address(RECUSAL_BOOK)));
    }
}

contract SeparationExecutor {
    uint256 public executions;

    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 response, bytes32 params) external {
        allocation.consume(requestId, response, params, msg.sender);
        ++executions;
        allocation.complete(requestId, keccak256(abi.encode("pattern1.effect", requestId, executions)));
    }
}

interface SeparationVm {
    function expectRevert(bytes calldata revertData) external;
}

/// @notice An actor cannot evade a conflict by switching roles or subjects.
contract SeparationAndRecusalPatternTest is RequestAllocationFixture {
    SeparationVm private constant svm = SeparationVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.pattern.separation-recusal.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.pattern.separation.submission.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.pattern.separation.response.v1");
    bytes32 private constant PARAMETERS = keccak256("ava.pattern.separation.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.pattern.separation.burden.v1");

    address private constant EVIDENCE_AUTHOR = address(0xE1);
    address private constant INDEPENDENT_VERIFIER_2 = address(0xE2);
    address private constant INDEPENDENT_ALLOCATOR_2 = address(0xE3);
    bytes32 private constant EVIDENCE_AUTHOR_SUBJECT = keccak256("pattern1.subject.evidence-author");
    bytes32 private constant VERIFIER_2_SUBJECT = keccak256("pattern1.subject.verifier-2");
    bytes32 private constant ALLOCATOR_2_SUBJECT = keccak256("pattern1.subject.allocator-2");

    ConflictRecusalBook private recusalBook;
    SeparationAndRecusalPolicyModule private policyModule;
    SeparationExecutor private executor;

    function setUp() public {
        recusalBook = new ConflictRecusalBook(address(this));
        executor = new SeparationExecutor();
        // Install the rule package after the kernel and evidence registry have addresses.
        _setUpRequestAllocation(APP, _bootstrapPlaceholder(), OBJECT_TYPE);
        policyModule = new SeparationAndRecusalPolicyModule(APP, kernel, evidenceRegistry, recusalBook);

        AVACoreRulePackageRegistry.ModuleBinding[] memory base = _coreBindings(policyModule);
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = new AVACoreRulePackageRegistry.ModuleBinding[](20);
        for (uint256 i; i < base.length; ++i) {
            bindings[i] = base[i];
        }
        bindings[2] = _coreBinding(AVACapabilityKeys.VERIFICATION, address(policyModule));
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(policyModule));
        bindings[7] = _coreBinding(AVACapabilityKeys.AUTHORITY_POLICY, address(policyModule));
        bindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(policyModule));
        bindings[19] = _coreBinding(AVACapabilityKeys.ANTI_ABUSE, address(policyModule));

        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "pattern:separation-recusal-v2"
            ),
            requestPackageId,
            bindings
        );

        identityRegistry.assignSubject(
            EVIDENCE_AUTHOR, APP, ROLE_SOURCE, EVIDENCE_AUTHOR_SUBJECT, "pattern1:evidence-author"
        );
        identityRegistry.assignSubject(
            INDEPENDENT_VERIFIER_2, APP, ROLE_VERIFIER, VERIFIER_2_SUBJECT, "pattern1:verifier-2"
        );
        identityRegistry.assignSubject(
            INDEPENDENT_ALLOCATOR_2, APP, ROLE_ALLOCATOR, ALLOCATOR_2_SUBJECT, "pattern1:allocator-2"
        );
    }

    function _bootstrapPlaceholder() private returns (IAVAApplicationModule) {
        return new _BootstrapApp(APP);
    }

    function _submitObject(address evidenceCreator, bytes32 evidenceAuthority, bytes32 commitment)
        private
        returns (uint256 evidenceId, uint256 objectId)
    {
        requestVm.prank(evidenceCreator);
        evidenceId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(commitment, "ev")),
                evidenceTypeHash: keccak256("pattern1.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: evidenceAuthority,
                uri: "pattern1:evidence"
            })
        );
        requestVm.prank(SOURCE_ACTOR);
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
                evidenceReceiptId: evidenceId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: commitment,
                authorityId: _authority(ROLE_SOURCE),
                uri: "pattern1:object"
            })
        );
    }

    function _verifyAndVest(uint256 objectId, address verifier, bytes32 verifierSubject) private returns (uint256 stateId) {
        requestVm.startPrank(verifier);
        stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("pattern1.form"),
                reasonURI: "pattern1:form"
            })
        );
        kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("pattern1.challengeable"),
                reasonURI: "pattern1:challengeable"
            })
        );
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: verifierSubject,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("pattern1.vest"),
                reasonURI: "pattern1:vest"
            })
        );
        requestVm.stopPrank();
    }

    function testPositiveSeparationOfDutiesFlow() public {
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
        );
        (, uint256 objectId) = _submitObject(SOURCE_ACTOR, _authority(ROLE_SOURCE), commitment);
        uint256 stateId = _verifyAndVest(objectId, VERIFIER_ACTOR, _authority(ROLE_VERIFIER));

        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );
        _approveRequest(requestId);
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
        require(requestAllocation.getRequest(requestId).completed, "positive separated flow must complete");
    }

    function testAdversarialSelfRecognitionBlockedEvenWithDualRoleAlias() public {
        // Give the producer a verifier identity and permission under another role.
        bytes32 producerAliasVerifier = keccak256("pattern1.producer.alias-verifier");
        identityRegistry.assignSubject(SOURCE_ACTOR, APP, ROLE_VERIFIER, producerAliasVerifier, "pattern1:alias");
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);

        bytes32 commitment = keccak256("pattern1.self-recognise");
        (, uint256 objectId) = _submitObject(SOURCE_ACTOR, _authority(ROLE_SOURCE), commitment);

        // The producer tries to verify the work as its author.
        requestVm.prank(SOURCE_ACTOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.SelfRecognitionProhibited.selector, SOURCE_ACTOR, objectId
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_SOURCE,
                authorityId: _authority(ROLE_SOURCE),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("self.attempt.1"),
                reasonURI: "pattern1:self-1"
            })
        );

        // The same account retries under its verifier identity.
        requestVm.prank(SOURCE_ACTOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.SelfRecognitionProhibited.selector, SOURCE_ACTOR, objectId
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: producerAliasVerifier,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("self.attempt.2"),
                reasonURI: "pattern1:self-2"
            })
        );

        // An independent verifier can continue.
        uint256 stateId = _verifyAndVest(objectId, VERIFIER_ACTOR, _authority(ROLE_VERIFIER));
        require(kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Vested);
    }

    function testAdversarialEvidenceAuthorCannotVerifyOrTransition() public {
        bytes32 evAuthorVerifierSubject = keccak256("pattern1.ev-author.verifier");
        identityRegistry.assignSubject(
            EVIDENCE_AUTHOR, APP, ROLE_VERIFIER, evAuthorVerifierSubject, "pattern1:ev-author-verifier"
        );

        bytes32 commitment = keccak256("pattern1.ev-author-conflict");
        (uint256 evidenceId, uint256 objectId) = _submitObject(EVIDENCE_AUTHOR, EVIDENCE_AUTHOR_SUBJECT, commitment);

        // The evidence author cannot verify the work even when someone else created the object.
        requestVm.prank(EVIDENCE_AUTHOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.EvidenceAuthorCannotVerify.selector, EVIDENCE_AUTHOR, evidenceId
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: evAuthorVerifierSubject,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("ev.author.attempt"),
                reasonURI: "pattern1:ev-author-attempt"
            })
        );

        // The author also cannot advance a provisional state formed by an independent verifier.
        requestVm.prank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("indep.form"),
                reasonURI: "pattern1:indep-form"
            })
        );

        requestVm.prank(EVIDENCE_AUTHOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.EvidenceAuthorCannotVerify.selector, EVIDENCE_AUTHOR, evidenceId
            )
        );
        kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: evAuthorVerifierSubject,
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("ev.author.tx"),
                reasonURI: "pattern1:ev-author-tx"
            })
        );
    }

    function testAdversarialRecusedVerifierAndAllocatorBlockedWhileCleanPeersSucceed() public {
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
        );
        (, uint256 objectId) = _submitObject(SOURCE_ACTOR, _authority(ROLE_SOURCE), commitment);

        // The verifier withdraws from this case. The compliance role recuses the allocator for this source subject.
        requestVm.prank(VERIFIER_ACTOR);
        recusalBook.recordObjectRecusal(objectId, VERIFIER_ACTOR, keccak256("coi.financial-tie"));
        recusalBook.recordSubjectRecusal(_authority(ROLE_SOURCE), ALLOCATOR_ACTOR, keccak256("coi.supervisor-tie"));

        // The recusal blocks this verifier.
        requestVm.prank(VERIFIER_ACTOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.ConflictedActorRecused.selector, VERIFIER_ACTOR, objectId
            )
        );
        kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("recused.verifier"),
                reasonURI: "pattern1:recused-verifier"
            })
        );

        // A different verifier can act.
        uint256 stateId = _verifyAndVest(objectId, INDEPENDENT_VERIFIER_2, VERIFIER_2_SUBJECT);
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );

        // The second recusal applies at approval.
        requestVm.prank(ALLOCATOR_ACTOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.ConflictedActorRecused.selector, ALLOCATOR_ACTOR, objectId
            )
        );
        requestAllocation.approve(requestId, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR));

        // An eligible allocator can approve the request so execution can proceed.
        requestVm.prank(INDEPENDENT_ALLOCATOR_2);
        requestAllocation.approve(requestId, ROLE_ALLOCATOR, ALLOCATOR_2_SUBJECT);
        executor.execute(requestAllocation, requestId, RESPONSE_CLASS, PARAMETERS);
        require(requestAllocation.getRequest(requestId).completed, "clean independent allocator must succeed");
    }

    function testAdversarialSelfApprovalAndVerifierAsAllocatorBlocked() public {
        bytes32 producerAllocAlias = keccak256("pattern1.producer.allocator");
        bytes32 verifierAllocAlias = keccak256("pattern1.verifier.allocator");
        identityRegistry.assignSubject(SOURCE_ACTOR, APP, ROLE_ALLOCATOR, producerAllocAlias, "pattern1:prod-alloc");
        identityRegistry.assignSubject(VERIFIER_ACTOR, APP, ROLE_ALLOCATOR, verifierAllocAlias, "pattern1:ver-alloc");

        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
        );
        (, uint256 objectId) = _submitObject(SOURCE_ACTOR, _authority(ROLE_SOURCE), commitment);
        uint256 stateId = _verifyAndVest(objectId, VERIFIER_ACTOR, _authority(ROLE_VERIFIER));
        uint256 requestId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(executor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry)
        );

        // The producer cannot approve its own work.
        requestVm.prank(SOURCE_ACTOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.SelfAllocationProhibited.selector, SOURCE_ACTOR, requestId
            )
        );
        requestAllocation.approve(requestId, ROLE_ALLOCATOR, producerAllocAlias);

        // The verifier who formed and vested the state cannot approve the request either.
        requestVm.prank(VERIFIER_ACTOR);
        svm.expectRevert(
            abi.encodeWithSelector(
                SeparationAndRecusalPolicyModule.VerifierCannotAllocate.selector, VERIFIER_ACTOR, requestId
            )
        );
        requestAllocation.approve(requestId, ROLE_ALLOCATOR, verifierAllocAlias);

        // An independent allocator can approve it.
        _approveRequest(requestId);
        require(requestAllocation.getRequest(requestId).allocator == ALLOCATOR_ACTOR, "allocator recorded");
    }
}

contract _BootstrapApp is IAVAApplicationModule, RuleModuleIdentity {
    bytes32 public immutable APP_ID;

    constructor(bytes32 appId) {
        APP_ID = appId;
    }

    function applicationId() external view returns (bytes32) {
        return APP_ID;
    }

    function validateGovernedObject(GovernedObjectContext calldata) external pure {}
    function validateRecognisedStateFormation(RecognisedStateFormationContext calldata) external pure {}
    function validateRecognisedStateTransition(RecognisedStateTransitionContext calldata) external pure {}
    function validateEvidence(EvidenceContext calldata) external pure {}
    function validateDownstreamRecord(DownstreamRecordContext calldata) external pure {}

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return APP_ID;
    }
}
