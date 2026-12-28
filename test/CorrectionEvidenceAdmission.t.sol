// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAWorkflowPolicyRouter} from "../src/core/AVAWorkflowPolicyRouter.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {IAVACorrectionReview} from "../src/core/interfaces/IAVACorrectionReview.sol";
import {IAVAApplicationModule} from "../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {
    IAVAAuthorityPolicyModule,
    IAVAEvidencePolicyModule,
    IAVADisclosurePolicyModule
} from "../src/core/interfaces/IAVACoreRuleModules.sol";
import {AVAAllocationRecordExtension} from "../src/extensions/downstream/AVADownstreamRecordExtensions.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

error AdmissionPolicyVeto(bytes32 capability, uint256 packageId);

interface AdmissionRevertVm {
    function expectRevert(bytes calldata revertData) external;
}

contract CorrectionAdmissionVetoPolicy is
    IAVAAuthorityPolicyModule,
    IAVAEvidencePolicyModule,
    IAVADisclosurePolicyModule,
    RuleModuleIdentity
{
    bytes32 private immutable capability;

    constructor(bytes32 capability_) {
        capability = capability_;
    }

    function validateAuthority(AuthorityContext calldata context) external view {
        if (capability == AVACapabilityKeys.AUTHORITY_POLICY) {
            revert AdmissionPolicyVeto(capability, context.packageId);
        }
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata context) external view {
        if (capability == AVACapabilityKeys.EVIDENCE_POLICY) {
            revert AdmissionPolicyVeto(capability, context.packageId);
        }
    }

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure {}

    function validateDisclosure(DisclosureContext calldata context) external view {
        if (capability == AVACapabilityKeys.DISCLOSURE_POLICY) {
            revert AdmissionPolicyVeto(capability, context.packageId);
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return capability;
    }
}

contract ExactCorrectionAdmissionAuthorityPolicy is IAVAAuthorityPolicyModule, RuleModuleIdentity {
    bytes32 private immutable expectedAction;
    bytes32 private immutable expectedHash;

    constructor(bytes32 action, bytes32 decisionHash) {
        expectedAction = action;
        expectedHash = decisionHash;
    }

    function validateAuthority(AuthorityContext calldata context) external view {
        require(context.actionKey == expectedAction, "wrong admission authority action");
        require(context.decisionHash == expectedHash, "wrong admission decision hash");
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(expectedAction, expectedHash));
    }
}

error EvidenceUsePolicyReached(uint256 evidenceId);

contract AlwaysVetoEvidenceUsePolicy is IAVAEvidencePolicyModule, RuleModuleIdentity {
    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external pure {}

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata context) external pure {
        revert EvidenceUsePolicyReached(context.evidenceId);
    }

    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("always-veto-evidence-use.v1");
    }
}

contract ConfigurableEvidenceUsePolicy is IAVAEvidencePolicyModule, RuleModuleIdentity {
    bool public drifted;
    bool public vetoUse;

    function setDrifted(bool nextDrifted) external {
        drifted = nextDrifted;
    }

    function setVetoUse(bool nextVetoUse) external {
        vetoUse = nextVetoUse;
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external pure {}

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata context) external view {
        if (vetoUse) revert EvidenceUsePolicyReached(context.evidenceId);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return drifted ? keccak256("configurable-evidence-use.drifted") : keccak256("configurable-evidence-use.v1");
    }
}

contract ActiveScopeReviewRegistryFixture {
    bytes32 private immutable appId;
    bytes32 private immutable workflowKey;
    uint256 private immutable packageId;

    constructor(bytes32 appId_, bytes32 workflowKey_, uint256 packageId_) {
        appId = appId_;
        workflowKey = workflowKey_;
        packageId = packageId_;
    }

    function canRegisterEvidence(uint256, address, bytes32, bytes32)
        external
        view
        returns (bytes32, bytes32, uint256)
    {
        return (appId, workflowKey, packageId);
    }
}

/// @notice Admission and consumption use only deployed public Core/extension APIs.
contract CorrectionEvidenceAdmissionTest is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("correction.admission.test.app");
    bytes32 private constant OTHER_APP = keccak256("correction.admission.other.app");
    bytes32 private constant REASON = keccak256("correction.admission.reason");
    PermissiveApplicationModule private application;

    function setUp() public {
        application = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, application, keccak256("correction.admission.object"));
        authorityMatrix.setPermission(APP, ROLE_SOURCE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
    }

    function testAdmissionRetainsHistoricalReceiptAndExactDecisionProvenance() public {
        uint256 historical = requestPackageId;
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(historical);
        uint256 expectedAdmission = packageRegistry.nextPackageId();
        bytes32 action = evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE();
        require(action != AVACoreTypes.ACTION_REGISTER_EVIDENCE, "permission aliases ordinary registration");
        bytes32 expectedHash =
            keccak256(abi.encode(action, block.chainid, address(evidenceRegistry), input, expectedAdmission, REASON));
        uint256 admission = _upgrade(
            AVACapabilityKeys.AUTHORITY_POLICY,
            address(new ExactCorrectionAdmissionAuthorityPolicy(action, expectedHash))
        );
        require(admission == expectedAdmission, "unexpected package id");
        uint256 id = _admit(input, admission);
        AVACoreTypes.EvidenceRecord memory receipt = evidenceRegistry.getEvidence(id);
        require(receipt.packageId == historical && receipt.appId == APP, "historical identity changed");
        require(receipt.workflowKey == REQUEST_WORKFLOW && receipt.subjectId == input.subjectId, "context changed");
        require(
            receipt.commitment == input.commitment && receipt.evidenceTypeHash == input.evidenceTypeHash,
            "evidence changed"
        );
        require(receipt.disclosurePolicyId == input.disclosurePolicyId, "disclosure changed");
        require(
            receipt.registeredBy == SOURCE_ACTOR && receipt.status == AVACoreTypes.EvidenceStatus.Active,
            "registrar or status"
        );
        require(keccak256(bytes(receipt.uri)) == keccak256(bytes(input.uri)), "uri changed");
        (uint256 storedAdmission, bytes32 storedReason, bytes32 storedHash) =
            evidenceRegistry.correctionEvidenceAdmissions(id);
        require(
            storedAdmission == admission && storedReason == REASON && storedHash == expectedHash, "admission provenance"
        );
        require(evidenceRegistry.isCorrectionEvidence(id), "correction marker absent");
        _assertCorrectionUsable(id, historical);
        requestVm.expectRevert();
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(id, historical);
        requestVm.prank(SOURCE_ACTOR);
        requestVm.expectRevert();
        evidenceRegistry.registerEvidence(input);
    }

    function testAdmissionRequiresBothOrdinaryAndSpecialPermission() public {
        uint256 historical = requestPackageId;
        uint256 admission = _upgrade(bytes32(0), address(0));
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(historical);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, false);
        _expectAdmissionRevert(input, admission);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), false);
        _expectAdmissionRevert(input, admission);
        require(evidenceRegistry.nextEvidenceId() == 1, "unauthorised admission persisted");
        authorityMatrix.setPermission(APP, ROLE_SOURCE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        require(_admit(input, admission) == 1, "restored permissions did not admit");
    }

    function testAdmissionRequiresActiveEvidenceSubjectAndActor() public {
        uint256 historical = requestPackageId;
        uint256 admission = _upgrade(bytes32(0), address(0));
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(historical);
        input.subjectId = _authority(ROLE_VERIFIER);
        identityRegistry.deactivateSubject(input.subjectId);
        _expectAdmissionRevert(input, admission);
        input.subjectId = _authority(ROLE_SOURCE);
        identityRegistry.deactivateSubject(input.subjectId);
        _expectAdmissionRevert(input, admission);
        require(evidenceRegistry.nextEvidenceId() == 1, "inactive identity admitted");
    }

    function testUnknownAndForeignDisclosureCannotBeAdmitted() public {
        uint256 historical = requestPackageId;
        uint256 admission = _upgrade(bytes32(0), address(0));
        (, uint256 foreignDisclosure) = _foreignPackageAndDisclosure();
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(historical);
        input.disclosurePolicyId = type(uint256).max;
        _expectAdmissionRevert(input, admission);
        input.disclosurePolicyId = foreignDisclosure;
        _expectAdmissionRevert(input, admission);
        input.disclosurePolicyId = requestPolicyId;
        _assertCorrectionUsable(_admit(input, admission), historical);
    }

    function testAdmissionRejectsWrongApplicationAndWorkflowPackages() public {
        uint256 historical = requestPackageId;
        uint256 admission = _upgrade(bytes32(0), address(0));
        (uint256 foreignPackage,) = _foreignPackageAndDisclosure();
        uint256 otherWorkflowPackage = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                keccak256("other.workflow"),
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("request.compatibility"),
                "test:other-workflow"
            ),
            _coreBindings(application)
        );
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(historical);
        _expectAdmissionRevert(input, foreignPackage);
        _expectAdmissionRevert(input, otherWorkflowPackage);
        input.packageId = foreignPackage;
        _expectAdmissionRevert(input, admission);
        input.packageId = otherWorkflowPackage;
        _expectAdmissionRevert(input, admission);
    }

    function testSameUnknownAndStalePackageReferencesCannotAdmit() public {
        uint256 historical = requestPackageId;
        uint256 admission = _upgrade(bytes32(0), address(0));
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(admission);
        _expectAdmissionRevert(input, admission);
        input.packageId = type(uint256).max;
        _expectAdmissionRevert(input, admission);
        input.packageId = historical;
        _expectAdmissionRevert(input, type(uint256).max);
        uint256 current = _upgrade(bytes32(0), address(0));
        _expectAdmissionRevert(input, admission);
        _assertCorrectionUsable(_admit(input, current), historical);
    }

    function testAuthorityPolicyCanVetoActiveAndHistoricalAdmission() public {
        _assertBothPackagePolicyVetoes(AVACapabilityKeys.AUTHORITY_POLICY);
    }

    function testEvidencePolicyCanVetoActiveAndHistoricalAdmission() public {
        _assertBothPackagePolicyVetoes(AVACapabilityKeys.EVIDENCE_POLICY);
    }

    function testDisclosurePolicyCanVetoActiveAndHistoricalAdmission() public {
        _assertBothPackagePolicyVetoes(AVACapabilityKeys.DISCLOSURE_POLICY);
    }

    function testCorrectionReaderAcceptsOrdinaryButRejectsRevokedAndExpiredEvidence() public {
        uint256 historical = requestPackageId;
        uint256 ordinary = _ordinary(historical);
        require(!evidenceRegistry.isCorrectionEvidence(ordinary), "ordinary evidence marked");
        _assertCorrectionUsable(ordinary, historical);
        uint256 admission = _upgrade(bytes32(0), address(0));
        for (uint256 i; i < 2; ++i) {
            uint256 id = _admit(_input(historical), admission);
            _lifecycle(
                id, i == 0 ? AVACoreTypes.EvidenceLifecycleKind.Revoke : AVACoreTypes.EvidenceLifecycleKind.Expire, 0
            );
            require(evidenceRegistry.isCorrectionEvidence(id), "terminal lifecycle erased marker");
            requestVm.expectRevert();
            evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(id, historical);
            require(evidenceRegistry.getEvidenceReference(id).packageId == historical, "lifecycle rewrote package");
        }
        requestVm.expectRevert();
        evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(ordinary, admission);
    }

    function testReplacementPointersDoNotFollowOrLaunderCorrectionMarkers() public {
        uint256 historical = requestPackageId;
        uint256 filing = _ordinary(historical);
        uint256 ordinaryReplacement = _ordinary(historical);
        uint256 admission = _upgrade(bytes32(0), address(0));
        uint256 marked = _admit(_input(historical), admission);
        uint256 markedReplacement = _admit(_input(historical), admission);

        // Cross-purpose superseding (ordinary -> correction and correction -> ordinary) is rejected.
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, marked));
        _lifecycle(filing, AVACoreTypes.EvidenceLifecycleKind.Supersede, marked);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, ordinaryReplacement));
        _lifecycle(marked, AVACoreTypes.EvidenceLifecycleKind.Supersede, ordinaryReplacement);
        require(evidenceRegistry.getEvidence(filing).status == AVACoreTypes.EvidenceStatus.Active, "filing mutated");
        require(evidenceRegistry.getEvidence(marked).status == AVACoreTypes.EvidenceStatus.Active, "marked mutated");

        // Same-purpose superseding succeeds and preserves purpose isolation and admission metadata.
        _lifecycle(filing, AVACoreTypes.EvidenceLifecycleKind.Supersede, ordinaryReplacement);
        require(evidenceRegistry.getEvidence(filing).replacementEvidenceId == ordinaryReplacement, "ordinary replacement not retained");
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(ordinaryReplacement, historical);

        _lifecycle(marked, AVACoreTypes.EvidenceLifecycleKind.Supersede, markedReplacement);
        require(evidenceRegistry.getEvidence(marked).replacementEvidenceId == markedReplacement, "correction replacement not retained");
        require(evidenceRegistry.isCorrectionEvidence(marked), "supersession erased marker");
        require(evidenceRegistry.isCorrectionEvidence(markedReplacement), "replacement missing marker");
        requestVm.expectRevert();
        evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(marked, historical);
        requestVm.expectRevert();
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(marked, historical);
        requestVm.expectRevert();
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(markedReplacement, historical);
        _assertCorrectionUsable(markedReplacement, historical);
        (uint256 retainedAdmission, bytes32 retainedReason,) = evidenceRegistry.correctionEvidenceAdmissions(marked);
        require(retainedAdmission == admission && retainedReason == REASON, "supersession erased admission");
    }

    function testOrdinaryAllocationCannotConsumeCorrectionOnlyEvidence() public {
        uint256 stateId = _createStateForCommitment(keccak256("ordinary.allocation.source"));
        uint256 historical = requestPackageId;
        uint256 filing = kernel.getRecognisedStateReference(stateId).evidenceReceiptId;
        AVAAllocationRecordExtension allocations = new AVAAllocationRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );
        AVAAllocationRecordExtension.AllocationInput memory input = AVAAllocationRecordExtension.AllocationInput({
            recognisedStateId: stateId,
            roleKey: ROLE_ALLOCATOR,
            authorityId: _authority(ROLE_ALLOCATOR),
            subjectId: _authority(ROLE_SOURCE),
            evidenceId: filing,
            allocationKindKey: keccak256("allocation.kind"),
            units: 1,
            reasonHash: REASON,
            uri: "test:allocation"
        });
        uint256 admission = _upgrade(bytes32(0), address(0));
        requestVm.prank(ALLOCATOR_ACTOR);
        require(allocations.recordAllocation(input) == 1, "ordinary historical allocation failed");
        input.evidenceId = _admit(_input(historical), admission);
        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        allocations.recordAllocation(input);
        require(allocations.nextAllocationId() == 2, "correction evidence reached ordinary allocation");
    }

    function testFormationPolicyRejectsCorrectionOnlyOriginalEvidence() public {
        uint256 stateId = _createStateForCommitment(keccak256("ordinary.formation.source"));
        AVAGovernanceKernel.RecognisedStateReference memory state = kernel.getRecognisedStateReference(stateId);
        AVAWorkflowPolicyRouter.FormationPolicyInput memory input = AVAWorkflowPolicyRouter.FormationPolicyInput({
            context: IAVAApplicationModule.RecognisedStateFormationContext({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: state.packageId,
                roleKey: ROLE_VERIFIER,
                governedObjectId: state.governedObjectId,
                objectTypeKey: requestObjectTypeKey,
                subjectId: state.subjectId,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                authorityId: _authority(ROLE_VERIFIER),
                actor: VERIFIER_ACTOR
            }),
            evidenceId: state.evidenceReceiptId,
            disclosurePolicyId: requestPolicyId,
            reasonHash: REASON
        });
        uint256 admission = _upgrade(bytes32(0), address(0));
        AVAWorkflowPolicyRouter router = kernel.POLICY_ROUTER();
        router.validateFormation(input);
        input.evidenceId = _admit(_input(state.packageId), admission);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, input.evidenceId));
        router.validateFormation(input);
    }

    function _input(uint256 historical) private view returns (AVAEvidenceRegistry.EvidenceRegistrationInput memory) {
        return AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: historical,
            roleKey: ROLE_SOURCE,
            subjectId: _authority(ROLE_SOURCE),
            commitment: keccak256(abi.encode("admission.evidence", evidenceRegistry.nextEvidenceId())),
            evidenceTypeHash: keccak256("admission.support"),
            disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SOURCE),
            uri: "test:admission-evidence"
        });
    }

    function _ordinary(uint256 packageId) private returns (uint256) {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(packageId);
        requestVm.prank(SOURCE_ACTOR);
        return evidenceRegistry.registerEvidence(input);
    }

    function _admit(AVAEvidenceRegistry.EvidenceRegistrationInput memory input, uint256 admission)
        private
        returns (uint256)
    {
        requestVm.prank(SOURCE_ACTOR);
        return evidenceRegistry.registerCorrectionEvidence(input, admission, REASON);
    }

    function _expectAdmissionRevert(AVAEvidenceRegistry.EvidenceRegistrationInput memory input, uint256 admission)
        private
    {
        requestVm.prank(SOURCE_ACTOR);
        requestVm.expectRevert();
        evidenceRegistry.registerCorrectionEvidence(input, admission, REASON);
    }

    function _assertCorrectionUsable(uint256 id, uint256 historical) private view {
        (bytes32 appId, bytes32 workflow, uint256 packageId, bytes32 subject, uint256 disclosure) =
            evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(id, historical);
        require(appId == APP && workflow == REQUEST_WORKFLOW && packageId == historical, "reader package context");
        require(subject == _authority(ROLE_SOURCE) && disclosure == requestPolicyId, "reader identity context");
    }

    function _upgrade(bytes32 capability, address policy) private returns (uint256) {
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(application);
        for (uint256 i; i < bindings.length; ++i) {
            if (bindings[i].capabilityKey == capability) bindings[i] = _coreBinding(capability, policy);
        }
        uint64 nextVersion = packageRegistry.getRulePackageById(requestPackageId).version + 1;
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                nextVersion,
                keccak256("request.compatibility"),
                "test:admission-upgrade"
            ),
            requestPackageId,
            bindings
        );
        return requestPackageId;
    }

    function _assertBothPackagePolicyVetoes(bytes32 capability) private {
        uint256 historical = requestPackageId;
        uint256 vetoPackage = _upgrade(capability, address(new CorrectionAdmissionVetoPolicy(capability)));
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input(historical);
        requestVm.prank(SOURCE_ACTOR);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AdmissionPolicyVeto.selector, capability, vetoPackage));
        evidenceRegistry.registerCorrectionEvidence(input, vetoPackage, REASON);
        uint256 active = _upgrade(bytes32(0), address(0));
        input.packageId = vetoPackage;
        requestVm.prank(SOURCE_ACTOR);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AdmissionPolicyVeto.selector, capability, vetoPackage));
        evidenceRegistry.registerCorrectionEvidence(input, active, REASON);
        input.packageId = historical;
        _assertCorrectionUsable(_admit(input, active), historical);
    }

    function testGovernedObjectValidationChecksLocalScopeAndCorrectionBeforeExternalPolicy() public {
        AlwaysVetoEvidenceUsePolicy vetoUsePolicy = new AlwaysVetoEvidenceUsePolicy();
        uint256 activePackage = _upgrade(AVACapabilityKeys.EVIDENCE_POLICY, address(vetoUsePolicy));
        bytes32 sourceAuth = _authority(ROLE_SOURCE);
        bytes32 verifierAuth = _authority(ROLE_VERIFIER);

        requestVm.prank(SOURCE_ACTOR);
        uint256 ordinaryEvId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: activePackage,
                roleKey: ROLE_SOURCE,
                subjectId: sourceAuth,
                commitment: keccak256("local.order.ordinary.ev"),
                evidenceTypeHash: keccak256("local.order.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: sourceAuth,
                uri: "test:local-order-ordinary"
            })
        );

        requestVm.prank(SOURCE_ACTOR);
        uint256 secondDisclosureId = disclosureRegistry.registerPolicy(
            APP, ROLE_SOURCE, sourceAuth, keccak256("local.order.second.disclosure"), "Second", "test:second-disclosure"
        );

        // 1. Mismatched subjectId must revert with Core InvalidState before external evidencePolicy is called.
        AVAGovernanceKernel.GovernedObjectInput memory obj = AVAGovernanceKernel.GovernedObjectInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: activePackage,
            roleKey: ROLE_SOURCE,
            objectTypeKey: keccak256("correction.admission.object"),
            objectCommitment: keccak256("local.order.obj.subject"),
            parentObjectId: 0,
            subjectId: verifierAuth,
            evidenceReceiptId: ordinaryEvId,
            disclosurePolicyId: requestPolicyId,
            metadataHash: keccak256("local.order.meta"),
            authorityId: sourceAuth,
            uri: ""
        });
        requestVm.prank(SOURCE_ACTOR);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, ordinaryEvId));
        kernel.registerGovernedObject(obj);

        // 2. Mismatched disclosurePolicyId must revert with Core InvalidState before external evidencePolicy is called.
        obj.subjectId = sourceAuth;
        obj.objectCommitment = keccak256("local.order.obj.disclosure");
        obj.disclosurePolicyId = secondDisclosureId;
        requestVm.prank(SOURCE_ACTOR);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, ordinaryEvId));
        kernel.registerGovernedObject(obj);

        // 3. Correction-marked receipt on active package must revert with Core InvalidState before external policy.
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);
        ActiveScopeReviewRegistryFixture reviewRegistry =
            new ActiveScopeReviewRegistryFixture(APP, REQUEST_WORKFLOW, activePackage);
        requestVm.prank(SOURCE_ACTOR);
        uint256 reviewEvId = evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: activePackage,
                roleKey: ROLE_SOURCE,
                subjectId: sourceAuth,
                commitment: keccak256("local.order.review.ev"),
                evidenceTypeHash: keccak256("local.order.ev.type"),
                disclosurePolicyId: requestPolicyId,
                authorityId: sourceAuth,
                uri: "test:local-order-review"
            }),
            IAVACorrectionReview(address(reviewRegistry)),
            99
        );
        obj.objectCommitment = keccak256("local.order.obj.correction");
        obj.disclosurePolicyId = requestPolicyId;
        obj.evidenceReceiptId = reviewEvId;
        requestVm.prank(SOURCE_ACTOR);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, reviewEvId));
        kernel.registerGovernedObject(obj);

        // 4. Positive control: matching ordinary receipt passes local checks and invokes external evidencePolicy.
        obj.objectCommitment = keccak256("local.order.obj.valid");
        obj.evidenceReceiptId = ordinaryEvId;
        requestVm.prank(SOURCE_ACTOR);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(EvidenceUsePolicyReached.selector, ordinaryEvId));
        kernel.registerGovernedObject(obj);
    }

    function testReviewEvidenceRevertsInAvailabilityQueriesWithDriftFirstWhileCorrectionRemainsAvailable() public {
        ConfigurableEvidenceUsePolicy cfgPolicy = new ConfigurableEvidenceUsePolicy();
        uint256 targetPkg = _upgrade(AVACapabilityKeys.EVIDENCE_POLICY, address(cfgPolicy));
        uint256 ordId = _ordinary(targetPkg);
        uint256 admissionPkg = _upgrade(bytes32(0), address(0));
        uint256 corrId = _admit(_input(targetPkg), admissionPkg);

        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);
        ActiveScopeReviewRegistryFixture reviewRegistry =
            new ActiveScopeReviewRegistryFixture(APP, REQUEST_WORKFLOW, targetPkg);
        AVAEvidenceRegistry.EvidenceRegistrationInput memory revInput = _input(targetPkg);
        requestVm.prank(SOURCE_ACTOR);
        uint256 revId = evidenceRegistry.registerReviewEvidence(
            revInput, IAVACorrectionReview(address(reviewRegistry)), 101
        );

        // Positive controls: ordinary and ordinary-correction receipts remain available in single, batch, and bitmask.
        require(evidenceRegistry.isEvidenceAvailableForPackage(ordId, targetPkg), "ordinary unavailable");
        require(evidenceRegistry.isEvidenceAvailableForPackage(corrId, targetPkg), "correction unavailable");
        uint256[] memory okIds = new uint256[](2);
        okIds[0] = ordId;
        okIds[1] = corrId;
        uint256[] memory okPkgs = new uint256[](2);
        okPkgs[0] = targetPkg;
        okPkgs[1] = targetPkg;
        bool[] memory okBatch = evidenceRegistry.areEvidenceAvailableForPackages(okIds, okPkgs);
        uint256[] memory okMask = evidenceRegistry.areEvidenceAvailableForPackagesBitmask(okIds, okPkgs);
        require(okBatch.length == 2 && okBatch[0] && okBatch[1], "ordinary/correction batch unavailable");
        require(okMask.length == 1 && (okMask[0] & 3) == 3, "ordinary/correction bitmask unavailable");

        // Review evidence must revert InvalidState(revId) in single, batch, bitmask, and fast-path-warmed mixed batch.
        bytes memory expectedRev = abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revId);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.isEvidenceAvailableForPackage(revId, targetPkg);

        uint256[] memory revOnlyIds = new uint256[](1);
        revOnlyIds[0] = revId;
        uint256[] memory revOnlyPkgs = new uint256[](1);
        revOnlyPkgs[0] = targetPkg;
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.areEvidenceAvailableForPackages(revOnlyIds, revOnlyPkgs);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.areEvidenceAvailableForPackagesBitmask(revOnlyIds, revOnlyPkgs);

        uint256[] memory mixedIds = new uint256[](2);
        mixedIds[0] = ordId;
        mixedIds[1] = revId;
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.areEvidenceAvailableForPackages(mixedIds, okPkgs);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.areEvidenceAvailableForPackagesBitmask(mixedIds, okPkgs);

        // Revoked review evidence still reverts InvalidState(revId) rather than returning false.
        _lifecycle(revId, AVACoreTypes.EvidenceLifecycleKind.Revoke, 0);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.isEvidenceAvailableForPackage(revId, targetPkg);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.areEvidenceAvailableForPackages(mixedIds, okPkgs);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedRev);
        evidenceRegistry.areEvidenceAvailableForPackagesBitmask(mixedIds, okPkgs);

        // Drift-first precedence: drifted package reverts InvalidState(targetPkg) before review isolation.
        cfgPolicy.setDrifted(true);
        bytes memory expectedDrift = abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, targetPkg);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedDrift);
        evidenceRegistry.isEvidenceAvailableForPackage(revId, targetPkg);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedDrift);
        evidenceRegistry.areEvidenceAvailableForPackages(revOnlyIds, revOnlyPkgs);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedDrift);
        evidenceRegistry.areEvidenceAvailableForPackagesBitmask(revOnlyIds, revOnlyPkgs);
    }

    function testSingleAndBatchUsabilityAlignPrecedenceAcrossDriftPurposeSubjectAndPolicy() public {
        ConfigurableEvidenceUsePolicy cfgPolicy = new ConfigurableEvidenceUsePolicy();
        uint256 targetPkg = _upgrade(AVACapabilityKeys.EVIDENCE_POLICY, address(cfgPolicy));

        address subjectActor = address(0x50B1);
        bytes32 subjectRole = keccak256("usability.order.subject.role");
        bytes32 subjectId = keccak256("usability.order.subject");
        identityRegistry.assignSubject(subjectActor, APP, subjectRole, subjectId, "test:usability-subject");
        authorityMatrix.setPermission(APP, subjectRole, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, subjectRole, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        authorityMatrix.setPermission(APP, subjectRole, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);

        AVAEvidenceRegistry.EvidenceRegistrationInput memory subInput = _input(targetPkg);
        subInput.roleKey = subjectRole;
        subInput.subjectId = subjectId;
        subInput.authorityId = subjectId;

        requestVm.prank(subjectActor);
        uint256 ordId = evidenceRegistry.registerEvidence(subInput);
        subInput.commitment = keccak256("usability.order.revoked.ord");
        requestVm.prank(subjectActor);
        uint256 revokedOrdId = evidenceRegistry.registerEvidence(subInput);
        authorityMatrix.setPermission(APP, subjectRole, AVACoreTypes.ACTION_RECORD_EVIDENCE_LIFECYCLE, true);
        requestVm.prank(subjectActor);
        evidenceRegistry.recordEvidenceLifecycle(
            revokedOrdId, subjectRole, subjectId, AVACoreTypes.EvidenceLifecycleKind.Revoke, 0, REASON, "test:revoke"
        );

        uint256 admissionPkg = _upgrade(bytes32(0), address(0));
        subInput.commitment = keccak256("usability.order.corr");
        requestVm.prank(subjectActor);
        uint256 corrId = evidenceRegistry.registerCorrectionEvidence(subInput, admissionPkg, REASON);

        ActiveScopeReviewRegistryFixture reviewRegistry =
            new ActiveScopeReviewRegistryFixture(APP, REQUEST_WORKFLOW, targetPkg);
        subInput.commitment = keccak256("usability.order.rev");
        requestVm.prank(subjectActor);
        uint256 revId = evidenceRegistry.registerReviewEvidence(
            subInput, IAVACorrectionReview(address(reviewRegistry)), 102
        );

        uint256[] memory oneId = new uint256[](1);
        uint256[] memory onePkg = new uint256[](1);
        onePkg[0] = targetPkg;

        // 1. Vetoing external evidencePolicy: correction/review receipts revert InvalidState(id) before policy in both single and batch.
        cfgPolicy.setVetoUse(true);
        oneId[0] = corrId;
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, corrId));
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(corrId, targetPkg);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, corrId));
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(oneId, onePkg);

        oneId[0] = revId;
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revId));
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(revId, targetPkg);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revId));
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(oneId, onePkg);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revId));
        evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(revId, targetPkg);

        // Positive control: ordinary receipt reaches policy in both single and batch.
        oneId[0] = ordId;
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(EvidenceUsePolicyReached.selector, ordId));
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(ordId, targetPkg);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(EvidenceUsePolicyReached.selector, ordId));
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(oneId, onePkg);
        cfgPolicy.setVetoUse(false);

        // 2. Inactive subject on healthy package: purpose check precedes subject check in both single and batch.
        identityRegistry.deactivateSubject(subjectId);
        oneId[0] = corrId;
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, corrId));
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(corrId, targetPkg);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, corrId));
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(oneId, onePkg);

        oneId[0] = revId;
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revId));
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(revId, targetPkg);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revId));
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(oneId, onePkg);
        AdmissionRevertVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revId));
        evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(revId, targetPkg);

        // Ordinary receipt (and correction reader on correction receipt) still reports UnknownReference(subjectId).
        bytes memory expectedSub = abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(subjectId));
        oneId[0] = ordId;
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedSub);
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(ordId, targetPkg);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedSub);
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(oneId, onePkg);
        AdmissionRevertVm(address(requestVm)).expectRevert(expectedSub);
        evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(corrId, targetPkg);

        // 3. Drifted package: package drift precedes status & purpose checks in both single and batch.
        cfgPolicy.setDrifted(true);
        bytes memory expectedDrift = abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, targetPkg);
        uint256[3] memory idsToCheck = [corrId, revId, revokedOrdId];
        for (uint256 i; i < idsToCheck.length; ++i) {
            uint256 evId = idsToCheck[i];
            oneId[0] = evId;
            AdmissionRevertVm(address(requestVm)).expectRevert(expectedDrift);
            evidenceRegistry.requireUsableEvidenceReferenceForPackage(evId, targetPkg);
            AdmissionRevertVm(address(requestVm)).expectRevert(expectedDrift);
            evidenceRegistry.requireUsableEvidenceReferencesForPackages(oneId, onePkg);
            AdmissionRevertVm(address(requestVm)).expectRevert(expectedDrift);
            evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(evId, targetPkg);
        }
    }

    function _lifecycle(uint256 id, AVACoreTypes.EvidenceLifecycleKind kind, uint256 replacement) private {
        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            id, ROLE_SOURCE, _authority(ROLE_SOURCE), kind, replacement, REASON, "test:admission-lifecycle"
        );
    }

    function _foreignPackageAndDisclosure() private returns (uint256 packageId, uint256 disclosureId) {
        applicationRegistry.registerApplication(
            OTHER_APP, keccak256("other.app"), keccak256("other.authority"), address(this), "test:other"
        );
        bytes32 registrar = keccak256(abi.encode(OTHER_APP, ROLE_PACKAGE));
        bytes32 source = keccak256(abi.encode(OTHER_APP, ROLE_SOURCE));
        identityRegistry.assignSubject(address(this), OTHER_APP, ROLE_PACKAGE, registrar, "test:other-package");
        identityRegistry.assignSubject(SOURCE_ACTOR, OTHER_APP, ROLE_SOURCE, source, "test:other-source");
        authorityMatrix.setPermission(OTHER_APP, ROLE_PACKAGE, AVACoreTypes.ACTION_REGISTER_RULE_PACKAGE, true);
        authorityMatrix.setPermission(OTHER_APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_DISCLOSURE_POLICY, true);
        packageId = packageRegistry.registerRulePackage(
            _corePackageInput(
                OTHER_APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                registrar,
                1,
                keccak256("request.compatibility"),
                "test:other-package"
            ),
            _coreBindings(new PermissiveApplicationModule(OTHER_APP))
        );
        requestVm.prank(SOURCE_ACTOR);
        disclosureId = disclosureRegistry.registerPolicy(
            OTHER_APP, ROLE_SOURCE, source, keccak256("other.disclosure"), "Other", "test:other-disclosure"
        );
    }
}
