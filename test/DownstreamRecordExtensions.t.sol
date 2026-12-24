// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {IAVAEvidencePolicyModule} from "../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVAApplicationModule} from "../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {
    AVAStandingRecordExtension,
    AVAAllocationRecordExtension,
    AVAConsequenceRecordExtension
} from "../src/extensions/downstream/AVADownstreamRecordExtensions.sol";
import {IAVADownstreamRecordSource} from "../src/extensions/downstream/IAVADownstreamRecordSource.sol";
import {IAVAStandingRevision} from "../src/extensions/standing/IAVAStandingRevision.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

interface DownstreamRevertVm {
    function expectRevert(bytes calldata data) external;
}

contract DownstreamTransitionRequester is RuleModuleIdentity {
    function change(AVAGovernanceKernel kernel, AVAGovernanceKernel.SourceBoundTransitionInput calldata input)
        external
    {
        kernel.requestSourceBoundTransition(input);
    }
}

contract CallerSensitiveDownstreamEvidencePolicy is IAVAEvidencePolicyModule, RuleModuleIdentity {
    error UnexpectedEvidenceCaller(address caller);

    address public immutable EVIDENCE_REGISTRY;
    address public immutable KERNEL;
    address public immutable POLICY_ROUTER;
    bytes32 public immutable STRICT_REGISTRY_ONLY_TYPE;

    constructor(address evidenceRegistry_, address kernel_, address policyRouter_, bytes32 strictRegistryOnlyType_) {
        EVIDENCE_REGISTRY = evidenceRegistry_;
        KERNEL = kernel_;
        POLICY_ROUTER = policyRouter_;
        STRICT_REGISTRY_ONLY_TYPE = strictRegistryOnlyType_;
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external view override {
        if (msg.sender != EVIDENCE_REGISTRY) revert UnexpectedEvidenceCaller(msg.sender);
    }

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata context) external view override {
        if (context.evidenceTypeHash == STRICT_REGISTRY_ONLY_TYPE) {
            if (msg.sender != EVIDENCE_REGISTRY) revert UnexpectedEvidenceCaller(msg.sender);
            return;
        }
        if (msg.sender != EVIDENCE_REGISTRY && msg.sender != KERNEL && msg.sender != POLICY_ROUTER) {
            revert UnexpectedEvidenceCaller(msg.sender);
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(EVIDENCE_REGISTRY, KERNEL, POLICY_ROUTER, STRICT_REGISTRY_ONLY_TYPE));
    }
}

contract DownstreamRecordExtensionsTest is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("downstream.stage.app");
    bytes32 private constant OBJECT_TYPE = keccak256("downstream.stage.object");
    bytes32 private constant DIMENSION = keccak256("downstream.standing.dimension");
    bytes32 private constant ALLOCATION_KIND = keccak256("downstream.allocation.kind");
    bytes32 private constant CONSEQUENCE_KIND = keccak256("downstream.consequence.kind");
    bytes32 private constant REASON = keccak256("downstream.record.reason");

    AVAStandingRecordExtension private standing;
    AVAAllocationRecordExtension private allocations;
    AVAConsequenceRecordExtension private consequences;
    DownstreamTransitionRequester private transitionRequester;

    function setUp() public {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), OBJECT_TYPE);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_STANDING_UPDATE, true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_ALLOCATION, true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, AVACoreTypes.ACTION_RECORD_CONSEQUENCE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RESOLVE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_APPLY_RESTORATION, true);

        transitionRequester = new DownstreamTransitionRequester();
        kernel.bindSourceBoundTransitionRequester(requestPackageId, address(transitionRequester));

        standing = new AVAStandingRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry, IAVAStandingRevision(address(0))
        );
        allocations = new AVAAllocationRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );
        consequences = new AVAConsequenceRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );
    }

    function testVestedAttributionStateRejectedAcrossAllDownstreamExtensions() public {
        uint256 attributionStateId = _createVestedState(AVACoreTypes.Stage.Attribution, keccak256("attr.state"));
        AVAGovernanceKernel.RecognisedStateReference memory state =
            kernel.getRecognisedStateReference(attributionStateId);
        require(state.stage == AVACoreTypes.Stage.Attribution, "fixture must be attribution stage");
        require(state.status == AVACoreTypes.RecognisedStateStatus.Vested, "fixture must be vested");

        bytes memory expectedError = abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, attributionStateId);

        DownstreamRevertVm(address(requestVm)).expectRevert(expectedError);
        requestVm.prank(ALLOCATOR_ACTOR);
        standing.recordStandingUpdate(
            _standingInput(attributionStateId, state.evidenceReceiptId, 10, "test:standing-attr")
        );

        DownstreamRevertVm(address(requestVm)).expectRevert(expectedError);
        requestVm.prank(ALLOCATOR_ACTOR);
        allocations.recordAllocation(
            _allocationInput(attributionStateId, state.evidenceReceiptId, 5, "test:allocation-attr")
        );

        DownstreamRevertVm(address(requestVm)).expectRevert(expectedError);
        requestVm.prank(ALLOCATOR_ACTOR);
        consequences.recordConsequence(
            _consequenceInput(attributionStateId, state.evidenceReceiptId, "test:consequence-attr")
        );

        require(standing.nextStandingUpdateId() == 1, "attribution standing leaked");
        require(allocations.nextAllocationId() == 1, "attribution allocation leaked");
        require(consequences.nextConsequenceId() == 1, "attribution consequence leaked");
    }

    function testVerificationVestedAndRestoredStatesSucceedAcrossAllDownstreamExtensions() public {
        uint256 vestedStateId = _createVestedState(AVACoreTypes.Stage.Verification, keccak256("verif.vested"));
        uint256 restoredStateId = _createVestedState(AVACoreTypes.Stage.Verification, keccak256("verif.restored"));
        _transitionState(restoredStateId, AVACoreTypes.RecognisedStateStatus.Downgraded, false);
        _transitionState(restoredStateId, AVACoreTypes.RecognisedStateStatus.Restored, true);

        _assertVerificationRecordingSucceeds(vestedStateId, 1, 1, 1);
        _assertVerificationRecordingSucceeds(restoredStateId, 2, 2, 2);
    }

    function testRecordAllocationSucceedsWithCallerSensitiveEvidencePolicy() public {
        bytes32 strictType = keccak256("downstream.strict.evidence");
        CallerSensitiveDownstreamEvidencePolicy strictPolicy = new CallerSensitiveDownstreamEvidencePolicy(
            address(evidenceRegistry), address(kernel), address(kernel.POLICY_ROUTER()), strictType
        );
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(new PermissiveApplicationModule(APP));
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(strictPolicy));
        uint256 strictPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "test:downstream-caller-sensitive"
            ),
            requestPackageId,
            bindings
        );
        requestPackageId = strictPackageId;

        uint256 stateId = _createVestedState(AVACoreTypes.Stage.Verification, keccak256("downstream.strict.state"));
        requestVm.prank(SOURCE_ACTOR);
        uint256 strictEvidenceId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: strictPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256("downstream.strict.evidence.commit"),
                evidenceTypeHash: strictType,
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "test:downstream-strict-ev"
            })
        );

        IAVAApplicationModule.EvidenceUseContext memory directCtx = IAVAApplicationModule.EvidenceUseContext({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: strictPackageId,
            actionKey: evidenceRegistry.ACTION_REQUIRE_USABLE_EVIDENCE(),
            roleKey: bytes32(0),
            stage: AVACoreTypes.Stage.None,
            targetId: 0,
            objectTypeKey: bytes32(0),
            subjectId: _authority(ROLE_SOURCE),
            evidenceId: strictEvidenceId,
            evidenceTypeHash: strictType,
            disclosurePolicyId: requestPolicyId,
            evidenceStatus: AVACoreTypes.EvidenceStatus.Active,
            authorityId: bytes32(0),
            actor: address(0)
        });
        DownstreamRevertVm(address(requestVm)).expectRevert(
            abi.encodeWithSelector(
                CallerSensitiveDownstreamEvidencePolicy.UnexpectedEvidenceCaller.selector, address(standing)
            )
        );
        requestVm.prank(address(standing));
        strictPolicy.validateEvidenceUse(directCtx);

        DownstreamRevertVm(address(requestVm)).expectRevert(
            abi.encodeWithSelector(
                CallerSensitiveDownstreamEvidencePolicy.UnexpectedEvidenceCaller.selector, address(allocations)
            )
        );
        requestVm.prank(address(allocations));
        strictPolicy.validateEvidenceUse(directCtx);

        DownstreamRevertVm(address(requestVm)).expectRevert(
            abi.encodeWithSelector(
                CallerSensitiveDownstreamEvidencePolicy.UnexpectedEvidenceCaller.selector, address(consequences)
            )
        );
        requestVm.prank(address(consequences));
        strictPolicy.validateEvidenceUse(directCtx);

        requestVm.startPrank(ALLOCATOR_ACTOR);
        uint256 standingId =
            standing.recordStandingUpdate(_standingInput(stateId, strictEvidenceId, 15, "test:standing-strict"));
        uint256 allocationId =
            allocations.recordAllocation(_allocationInput(stateId, strictEvidenceId, 42, "test:allocation-strict"));
        uint256 consequenceId =
            consequences.recordConsequence(_consequenceInput(stateId, strictEvidenceId, "test:consequence-strict"));
        requestVm.stopPrank();

        AVAStandingRecordExtension.StandingUpdateRecord memory sRec = standing.getStandingUpdate(standingId);
        require(
            sRec.recognisedStateId == stateId && sRec.evidenceId == strictEvidenceId && sRec.delta == 15
                && sRec.packageId == strictPackageId,
            "caller-sensitive standing mismatch"
        );
        AVAAllocationRecordExtension.AllocationRecord memory aRec = allocations.getAllocation(allocationId);
        require(
            aRec.recognisedStateId == stateId && aRec.evidenceId == strictEvidenceId && aRec.units == 42
                && aRec.packageId == strictPackageId,
            "caller-sensitive allocation mismatch"
        );
        AVAConsequenceRecordExtension.ConsequenceRecord memory cRec = consequences.getConsequence(consequenceId);
        require(
            cRec.recognisedStateId == stateId && cRec.evidenceId == strictEvidenceId
                && cRec.consequenceKindKey == CONSEQUENCE_KIND && cRec.packageId == strictPackageId,
            "caller-sensitive consequence mismatch"
        );
    }

    function _assertVerificationRecordingSucceeds(
        uint256 stateId,
        uint256 expectedStandingId,
        uint256 expectedAllocationId,
        uint256 expectedConsequenceId
    ) private {
        AVAGovernanceKernel.RecognisedStateReference memory state = kernel.getRecognisedStateReference(stateId);
        require(state.stage == AVACoreTypes.Stage.Verification, "fixture must be verification stage");

        requestVm.startPrank(ALLOCATOR_ACTOR);
        uint256 standingId =
            standing.recordStandingUpdate(_standingInput(stateId, state.evidenceReceiptId, 15, "test:standing-verif"));
        uint256 allocationId =
            allocations.recordAllocation(_allocationInput(stateId, state.evidenceReceiptId, 25, "test:allocation-verif"));
        uint256 consequenceId =
            consequences.recordConsequence(_consequenceInput(stateId, state.evidenceReceiptId, "test:consequence-verif"));
        requestVm.stopPrank();

        require(standingId == expectedStandingId, "standing id mismatch");
        require(allocationId == expectedAllocationId, "allocation id mismatch");
        require(consequenceId == expectedConsequenceId, "consequence id mismatch");
        require(standing.getStandingUpdate(standingId).recognisedStateId == stateId, "standing state mismatch");
        require(allocations.getAllocation(allocationId).recognisedStateId == stateId, "allocation state mismatch");
        require(consequences.getConsequence(consequenceId).recognisedStateId == stateId, "consequence state mismatch");
    }

    function _standingInput(uint256 stateId, uint256 evidenceId, int256 delta, string memory uri)
        private
        view
        returns (AVAStandingRecordExtension.StandingInput memory)
    {
        return AVAStandingRecordExtension.StandingInput({
            recognisedStateId: stateId,
            roleKey: ROLE_ALLOCATOR,
            authorityId: _authority(ROLE_ALLOCATOR),
            subjectId: _authority(ROLE_SOURCE),
            evidenceId: evidenceId,
            dimensionKey: DIMENSION,
            delta: delta,
            reasonHash: REASON,
            uri: uri
        });
    }

    function _allocationInput(uint256 stateId, uint256 evidenceId, uint256 units, string memory uri)
        private
        view
        returns (AVAAllocationRecordExtension.AllocationInput memory)
    {
        return AVAAllocationRecordExtension.AllocationInput({
            recognisedStateId: stateId,
            roleKey: ROLE_ALLOCATOR,
            authorityId: _authority(ROLE_ALLOCATOR),
            subjectId: _authority(ROLE_SOURCE),
            evidenceId: evidenceId,
            allocationKindKey: ALLOCATION_KIND,
            units: units,
            reasonHash: REASON,
            uri: uri
        });
    }

    function _consequenceInput(uint256 stateId, uint256 evidenceId, string memory uri)
        private
        view
        returns (AVAConsequenceRecordExtension.ConsequenceInput memory)
    {
        return AVAConsequenceRecordExtension.ConsequenceInput({
            recognisedStateId: stateId,
            roleKey: ROLE_ALLOCATOR,
            authorityId: _authority(ROLE_ALLOCATOR),
            subjectId: _authority(ROLE_SOURCE),
            evidenceId: evidenceId,
            consequenceKindKey: CONSEQUENCE_KIND,
            reasonHash: REASON,
            uri: uri
        });
    }

    function _createVestedState(AVACoreTypes.Stage stage, bytes32 tag) private returns (uint256 stateId) {
        requestVm.startPrank(SOURCE_ACTOR);
        uint256 evidenceId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256(abi.encode(tag, "evidence")),
                evidenceTypeHash: keccak256("downstream.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "test:downstream-ev"
            })
        );
        uint256 objectId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: tag,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evidenceId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: tag,
                authorityId: _authority(ROLE_SOURCE),
                uri: "test:downstream-obj"
            })
        );
        requestVm.stopPrank();

        requestVm.startPrank(VERIFIER_ACTOR);
        stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: stage,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode(tag, "form")),
                reasonURI: "test:form"
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        requestVm.stopPrank();
    }

    function testEvidenceVoidedStateAllowsConsequenceAndStandingWithFreshEvidenceAndInterfaceInheritance() public {
        uint256 vestedStateId = _createVestedState(AVACoreTypes.Stage.Verification, keccak256("downstream.voided.ev"));
        AVAGovernanceKernel.RecognisedStateReference memory state = kernel.getRecognisedStateReference(vestedStateId);

        // Verify compile-time IAVADownstreamRecordSource inheritance on allocation and consequence extensions.
        IAVADownstreamRecordSource allocSource = allocations;
        IAVADownstreamRecordSource conseqSource = consequences;
        require(allocSource.GOVERNANCE_KERNEL() == kernel && conseqSource.GOVERNANCE_KERNEL() == kernel, "kernel");

        // Register fresh usable evidence in the same scope before revoking the state's original evidence.
        requestVm.prank(SOURCE_ACTOR);
        uint256 freshEv = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                subjectId: _authority(ROLE_SOURCE),
                commitment: keccak256("downstream.fresh.ev"),
                evidenceTypeHash: keccak256("downstream.evidence"),
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SOURCE),
                uri: "test:downstream-fresh-ev"
            })
        );

        // Transition state to Voided, then revoke its original evidence.
        _transitionState(vestedStateId, AVACoreTypes.RecognisedStateStatus.Voided, false);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_RECORD_EVIDENCE_LIFECYCLE, true);
        requestVm.prank(VERIFIER_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            state.evidenceReceiptId,
            ROLE_VERIFIER,
            _authority(ROLE_VERIFIER),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("downstream.revoke.orig"),
            "test:revoke-orig"
        );

        // Reusing the revoked evidence itself must still revert.
        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        consequences.recordConsequence(_consequenceInput(vestedStateId, state.evidenceReceiptId, "test:bad-conseq"));

        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        standing.recordStandingUpdate(_standingInput(vestedStateId, state.evidenceReceiptId, -50, "test:bad-standing"));

        // Allocations on Voided states remain disallowed even with fresh evidence.
        requestVm.prank(ALLOCATOR_ACTOR);
        DownstreamRevertVm(address(requestVm)).expectRevert(
            abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(AVACoreTypes.RecognisedStateStatus.Voided))
        );
        allocations.recordAllocation(_allocationInput(vestedStateId, freshEv, 10, "test:bad-alloc"));

        // Consequence and negative standing succeed on the evidence-voided state with fresh usable evidence.
        requestVm.startPrank(ALLOCATOR_ACTOR);
        uint256 conseqId = consequences.recordConsequence(_consequenceInput(vestedStateId, freshEv, "test:ok-conseq"));
        uint256 standId = standing.recordStandingUpdate(_standingInput(vestedStateId, freshEv, -50, "test:ok-standing"));
        requestVm.stopPrank();
        require(conseqSource.getDownstreamSource(conseqId).evidenceId == freshEv, "consequence source mismatch");
        require(standing.getStandingUpdate(standId).delta == -50, "negative standing delta mismatch");

        // Vested states with revoked original evidence remain strict even when fresh evidence is supplied.
        uint256 strictVestedId = _createVestedState(AVACoreTypes.Stage.Verification, keccak256("downstream.strict.vested"));
        uint256 strictOrigEv = kernel.getRecognisedStateReference(strictVestedId).evidenceReceiptId;
        requestVm.prank(VERIFIER_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            strictOrigEv,
            ROLE_VERIFIER,
            _authority(ROLE_VERIFIER),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("downstream.revoke.strict"),
            "test:revoke-strict"
        );
        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        allocations.recordAllocation(_allocationInput(strictVestedId, freshEv, 10, "test:strict-alloc"));
        requestVm.prank(ALLOCATOR_ACTOR);
        requestVm.expectRevert();
        consequences.recordConsequence(_consequenceInput(strictVestedId, freshEv, "test:strict-conseq"));
    }

    function _transitionState(uint256 stateId, AVACoreTypes.RecognisedStateStatus toStatus, bool restoration) private {
        AVAGovernanceKernel.RecognisedStateReference memory state = kernel.getRecognisedStateReference(stateId);
        transitionRequester.change(
            kernel,
            AVAGovernanceKernel.SourceBoundTransitionInput({
                recognisedStateId: stateId,
                expectedTransitionId: state.lastTransitionId,
                decisionPackageId: state.packageId,
                sourceRecordId: 1,
                decisionEvidenceReceiptId: state.evidenceReceiptId,
                disclosureTargetId: state.governedObjectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                actionKey: restoration ? AVACoreTypes.ACTION_APPLY_RESTORATION : AVACoreTypes.ACTION_RESOLVE_CHALLENGE,
                decisionHash: keccak256(abi.encode(stateId, toStatus)),
                toStatus: toStatus,
                kind: restoration
                    ? AVACoreTypes.TransitionKind.Restoration
                    : AVACoreTypes.TransitionKind.ChallengeCorrection,
                reasonHash: keccak256(abi.encode(stateId, toStatus, "reason")),
                reasonURI: "test:source-transition"
            })
        );
    }
}
