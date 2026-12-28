// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAEvidenceContinuation} from "../src/core/AVAEvidenceContinuation.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {IAVAEvidencePolicyModule} from "../src/core/interfaces/IAVACoreRuleModules.sol";
import {IAVAApplicationModule} from "../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";

interface EvidenceContinuationVm {
    function expectRevert(bytes calldata revertData) external;
}

contract ContinuationEvidenceUsePolicy is IAVAEvidencePolicyModule, RuleModuleIdentity {
    bool private immutable knownUnavailable;

    constructor(bool knownUnavailable_) {
        knownUnavailable = knownUnavailable_;
    }

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external pure {}

    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata context) external view {
        if (knownUnavailable) revert AVACoreTypes.EvidenceUnavailable(context.evidenceId);
        revert AVACoreTypes.InvalidState(context.evidenceId);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(knownUnavailable));
    }
}

contract AVAEvidenceContinuationTest is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("ava.test.evidence-continuation.app");
    bytes32 private constant EVIDENCE_TYPE = keccak256("ava.test.evidence-continuation.type");
    bytes32 private constant COMMITMENT = keccak256("original statement");
    bytes32 private constant REASON = keccak256("evidence lifecycle decision");
    PermissiveApplicationModule private application;

    function setUp() public {
        application = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, application, keccak256("continuation.object"));
    }

    function testReturnsTheAdmittedOriginalWhileActive() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        uint256 originalId = _register(input, SOURCE_ACTOR);

        AVAEvidenceContinuation.Resolution memory resolved =
            AVAEvidenceContinuation.resolve(evidenceRegistry, originalId, _scope(input), _availability());

        require(resolved.original.id == originalId, "original reference missing");
        require(resolved.current.id == originalId, "active original unavailable");
    }

    function testFollowsExactReissuesWithoutRewritingOriginalHistory() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        requestVm.warp(100);
        uint256 originalId = _register(input, SOURCE_ACTOR);
        requestVm.warp(200);
        uint256 terminalId = _register(input, SOURCE_ACTOR);
        requestVm.warp(300);
        uint256 firstId = _register(input, SOURCE_ACTOR);
        _lifecycle(originalId, AVACoreTypes.EvidenceLifecycleKind.Supersede, firstId);
        _lifecycle(firstId, AVACoreTypes.EvidenceLifecycleKind.Supersede, terminalId);

        AVAEvidenceContinuation.Resolution memory resolved =
            AVAEvidenceContinuation.resolve(evidenceRegistry, originalId, _scope(input), _availability());

        require(resolved.current.id == terminalId, "exact terminal evidence unavailable");
        require(resolved.original.id == originalId, "original id rewritten");
        require(resolved.original.replacementEvidenceId == firstId, "original lifecycle link rewritten");
        require(resolved.original.status == AVACoreTypes.EvidenceStatus.Superseded, "original status rewritten");
        require(evidenceRegistry.getEvidence(originalId).registeredAt == 100, "original time rewritten");
        require(evidenceRegistry.getEvidence(terminalId).registeredAt == 200, "terminal time rewritten");
    }

    function testRejectsChangedIntermediateEvenWhenTheLastCommitmentMatches() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        uint256 originalId = _register(input, SOURCE_ACTOR);
        uint256 lastId = _register(input, SOURCE_ACTOR);
        AVAEvidenceContinuation.Scope memory expected = _scope(input);
        input.commitment = keccak256("different statement");
        uint256 changedId = _register(input, SOURCE_ACTOR);
        _lifecycle(originalId, AVACoreTypes.EvidenceLifecycleKind.Supersede, changedId);
        _lifecycle(changedId, AVACoreTypes.EvidenceLifecycleKind.Supersede, lastId);

        _assertNoCurrent(originalId, expected, _availability());
    }

    function testRejectsEachScopeMismatchAtTheAdmittedOriginal() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        uint256 originalId = _register(input, SOURCE_ACTOR);

        for (uint256 i; i < 7; ++i) {
            AVAEvidenceContinuation.Scope memory expected = _scope(input);
            if (i == 0) expected.appId = bytes32("different app");
            if (i == 1) expected.workflowKey = bytes32("different workflow");
            if (i == 2) expected.packageId += 1;
            if (i == 3) expected.evidenceTypeHash = bytes32("different evidence type");
            if (i == 4) expected.subjectId = bytes32("different subject");
            if (i == 5) expected.disclosurePolicyId += 1;
            if (i == 6) expected.commitment = bytes32("different commitment");
            _assertNoCurrent(originalId, expected, _availability());
        }
    }

    function testRejectsRevokedAndExpiredTerminalEvidence() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        AVAEvidenceContinuation.Scope memory expected = _scope(input);

        for (uint256 i; i < 2; ++i) {
            uint256 originalId = _register(input, SOURCE_ACTOR);
            uint256 lastId = _register(input, SOURCE_ACTOR);
            _lifecycle(originalId, AVACoreTypes.EvidenceLifecycleKind.Supersede, lastId);
            _lifecycle(
                lastId,
                i == 0 ? AVACoreTypes.EvidenceLifecycleKind.Revoke : AVACoreTypes.EvidenceLifecycleKind.Expire,
                0
            );
            _assertNoCurrent(originalId, expected, _availability());
        }
    }

    function testRejectsCorrectionOnlyOriginalTerminalAndIntermediateReferences() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        AVAEvidenceContinuation.Scope memory expected = _scope(input);
        uint256 originalId = _register(input, SOURCE_ACTOR);
        uint256 ordinaryId = _register(input, SOURCE_ACTOR);
        uint256 admissionPackageId = _registerRequestPackage(application, 2);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        requestVm.prank(SOURCE_ACTOR);
        uint256 correctionId = evidenceRegistry.registerCorrectionEvidence(input, admissionPackageId, REASON);
        requestVm.prank(SOURCE_ACTOR);
        uint256 secondCorrectionId = evidenceRegistry.registerCorrectionEvidence(input, admissionPackageId, REASON);

        // Cross-purpose superseding (ordinary -> correction and correction -> ordinary) is blocked at registry level.
        requestVm.expectRevert();
        _lifecycle(originalId, AVACoreTypes.EvidenceLifecycleKind.Supersede, correctionId);
        requestVm.expectRevert();
        _lifecycle(correctionId, AVACoreTypes.EvidenceLifecycleKind.Supersede, ordinaryId);

        // Correction-only originals and correction -> correction chains never resolve as ordinary continuation.
        _assertNoCurrent(correctionId, expected, _availability());
        _lifecycle(correctionId, AVACoreTypes.EvidenceLifecycleKind.Supersede, secondCorrectionId);
        _assertNoCurrent(correctionId, expected, _availability());
        _assertNoCurrent(secondCorrectionId, expected, _availability());
    }

    function testCanContinueAcrossIndependentlyAuthorisedRegistrars() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        uint256 originalId = _register(input, SOURCE_ACTOR);
        bytes32 replacementAuthority = keccak256("independently authorised second source");
        address replacementRegistrar = address(0x7421);
        identityRegistry.assignSubject(
            replacementRegistrar, APP, ROLE_SOURCE, replacementAuthority, "test:second-source"
        );
        input.authorityId = replacementAuthority;
        uint256 replacementId = _register(input, replacementRegistrar);
        _lifecycle(originalId, AVACoreTypes.EvidenceLifecycleKind.Supersede, replacementId);

        AVAEvidenceContinuation.Scope memory expected = _scope(input);
        AVAEvidenceContinuation.Options memory options = _availability();
        AVAEvidenceContinuation.Resolution memory resolved =
            AVAEvidenceContinuation.resolve(evidenceRegistry, originalId, expected, options);
        require(resolved.current.id == replacementId, "registrar change refused despite explicit permission");
        require(resolved.original.authorityId != resolved.current.authorityId, "test did not change authority");

        options.requireSameRegistrar = true;
        _assertNoCurrent(originalId, expected, options);
    }

    function testAuthorityContinuityCanBeRequiredWithoutChangingTheRegistrarRequirement() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        uint256 originalId = _register(input, SOURCE_ACTOR);
        bytes32 replacementAuthority = keccak256("original registrar in a second role");
        identityRegistry.assignSubject(SOURCE_ACTOR, APP, ROLE_VERIFIER, replacementAuthority, "test:second-role");
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        input.roleKey = ROLE_VERIFIER;
        input.authorityId = replacementAuthority;
        uint256 replacementId = _register(input, SOURCE_ACTOR);
        _lifecycle(originalId, AVACoreTypes.EvidenceLifecycleKind.Supersede, replacementId);

        AVAEvidenceContinuation.Scope memory expected = _scope(input);
        AVAEvidenceContinuation.Options memory options = _availability();
        options.requireSameRegistrar = true;
        AVAEvidenceContinuation.Resolution memory resolved =
            AVAEvidenceContinuation.resolve(evidenceRegistry, originalId, expected, options);
        require(resolved.current.id == replacementId, "same registrar refused after role change");

        options.requireSameRegistrar = false;
        options.requireSameAuthority = true;
        _assertNoCurrent(originalId, expected, options);
    }

    function testTerminalPoliciesPreserveAvailabilityAndStrictReverts() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        AVAEvidenceContinuation.Options memory available = _availability();
        AVAEvidenceContinuation.Options memory strict = _availability();
        strict.terminalPolicy = AVAEvidenceContinuation.TerminalPolicy.RequireUsable;

        for (uint256 i; i < 2; ++i) {
            bool knownUnavailable = i == 0;
            input.packageId = _packageWithEvidencePolicy(new ContinuationEvidenceUsePolicy(knownUnavailable));
            AVAEvidenceContinuation.Scope memory expected = _scope(input);
            uint256 originalId = _register(input, SOURCE_ACTOR);
            uint256 lastId = _register(input, SOURCE_ACTOR);
            _lifecycle(originalId, AVACoreTypes.EvidenceLifecycleKind.Supersede, lastId);

            if (knownUnavailable) {
                _assertNoCurrent(originalId, expected, available);
            } else {
                _expectResolveRevert(AVACoreTypes.InvalidState.selector, lastId, originalId, expected, available);
            }

            _expectResolveRevert(
                knownUnavailable ? AVACoreTypes.EvidenceUnavailable.selector : AVACoreTypes.InvalidState.selector,
                lastId,
                originalId,
                expected,
                strict
            );
        }
    }

    function testUnknownOriginalReferencePropagatesRegistryError() public {
        uint256 unknownId = evidenceRegistry.nextEvidenceId();
        _expectResolveRevert(
            AVACoreTypes.UnknownReference.selector, unknownId, unknownId, _scope(_input()), _availability()
        );
    }

    function testAllowsUpToMaxContinuationHopsAndFailsClosedAboveBound() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        AVAEvidenceContinuation.Scope memory expected = _scope(input);
        uint256 originalId = _register(input, SOURCE_ACTOR);
        uint256 currentId = originalId;
        for (uint256 i; i < AVAEvidenceContinuation.MAX_CONTINUATION_HOPS; ++i) {
            uint256 nextId = _register(input, SOURCE_ACTOR);
            _lifecycle(currentId, AVACoreTypes.EvidenceLifecycleKind.Supersede, nextId);
            currentId = nextId;
        }
        AVAEvidenceContinuation.Resolution memory atBound =
            AVAEvidenceContinuation.resolve(evidenceRegistry, originalId, expected, _availability());
        require(atBound.original.id == originalId, "original reference missing at bound");
        require(atBound.current.id == currentId, "max hop continuation unexpectedly rejected");

        // One more replacement exceeds MAX_CONTINUATION_HOPS. Expect a bounded rejection before gas runs out.
        uint256 beyondBoundId = _register(input, SOURCE_ACTOR);
        _lifecycle(currentId, AVACoreTypes.EvidenceLifecycleKind.Supersede, beyondBoundId);
        _assertNoCurrent(originalId, expected, _availability());
    }

    function testCyclicRegistryTerminatesWithZeroCurrentWithoutOog() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        AVAEvidenceContinuation.Scope memory expected = _scope(input);
        CyclicEvidenceRegistryMock cyclic = new CyclicEvidenceRegistryMock(expected, _authority(ROLE_SOURCE));
        AVAEvidenceContinuation.Resolution memory resolved = AVAEvidenceContinuation.resolve(
            AVAEvidenceRegistry(address(cyclic)), 1, expected, _availability()
        );
        require(resolved.original.id == 1, "cyclic original reference missing");
        require(resolved.current.id == 0, "cyclic registry must fail closed");
    }

    function testDeactivatedSubjectRejectedAcrossUsableChecksAndContinuation() public {
        bytes32 subject = keccak256("ava.test.evidence-continuation.deactivated-subject");
        identityRegistry.assignSubject(
            address(0xD3AC), APP, keccak256("ava.test.evidence-continuation.subject-role"), subject, "test:subject"
        );
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        uint256 healthyId = _register(input, SOURCE_ACTOR);
        input.subjectId = subject;
        uint256 ordinaryId = _register(input, SOURCE_ACTOR);
        uint256 admissionPackageId = _registerRequestPackage(application, 2);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        requestVm.prank(SOURCE_ACTOR);
        uint256 correctionId = evidenceRegistry.registerCorrectionEvidence(input, admissionPackageId, REASON);

        AVAEvidenceContinuation.Scope memory expected = _scope(input);
        AVAEvidenceContinuation.Options memory strict = _availability();
        strict.terminalPolicy = AVAEvidenceContinuation.TerminalPolicy.RequireUsable;

        require(evidenceRegistry.isEvidenceAvailableForPackage(ordinaryId, input.packageId), "initially unavailable");
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(ordinaryId, input.packageId);
        evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(correctionId, input.packageId);
        uint256[] memory mixedIds = new uint256[](2);
        mixedIds[0] = healthyId;
        mixedIds[1] = ordinaryId;
        uint256[] memory pkgIds = new uint256[](2);
        pkgIds[0] = input.packageId;
        pkgIds[1] = input.packageId;
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(mixedIds, pkgIds);
        require(
            AVAEvidenceContinuation.resolve(evidenceRegistry, ordinaryId, expected, _availability()).current.id
                == ordinaryId,
            "availability resolve failed before deactivation"
        );
        require(
            AVAEvidenceContinuation.resolve(evidenceRegistry, ordinaryId, expected, strict).current.id == ordinaryId,
            "strict resolve failed before deactivation"
        );

        identityRegistry.deactivateSubject(subject);

        require(!evidenceRegistry.isEvidenceAvailableForPackage(ordinaryId, input.packageId), "still available");
        _assertNoCurrent(ordinaryId, expected, _availability());

        bytes memory expectedRevert = abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(subject));
        EvidenceContinuationVm(address(requestVm)).expectRevert(expectedRevert);
        evidenceRegistry.requireUsableEvidenceReferenceForPackage(ordinaryId, input.packageId);

        EvidenceContinuationVm(address(requestVm)).expectRevert(expectedRevert);
        evidenceRegistry.requireUsableCorrectionEvidenceReferenceForPackage(correctionId, input.packageId);

        EvidenceContinuationVm(address(requestVm)).expectRevert(expectedRevert);
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(mixedIds, pkgIds);

        uint256[] memory repeatedIds = new uint256[](2);
        repeatedIds[0] = ordinaryId;
        repeatedIds[1] = ordinaryId;
        EvidenceContinuationVm(address(requestVm)).expectRevert(expectedRevert);
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(repeatedIds, pkgIds);

        _expectResolveRevert(AVACoreTypes.UnknownReference.selector, uint256(subject), ordinaryId, expected, strict);
    }

    function testIsEvidenceAvailableReturnsFalseWhenInactiveYetStillRevertsOnPackageDrift() public {
        DriftingContinuationEvidencePolicy driftingPolicy = new DriftingContinuationEvidencePolicy();
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(application);
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(driftingPolicy));
        uint64 version = packageRegistry.getRulePackageById(requestPackageId).version + 1;
        uint256 driftingPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                version,
                keccak256("request.compatibility"),
                "test:drifting-availability-policy"
            ),
            requestPackageId,
            bindings
        );
        requestPackageId = driftingPackageId;

        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = _input();
        uint256 evidenceId = _register(input, SOURCE_ACTOR);
        require(evidenceRegistry.isEvidenceAvailableForPackage(evidenceId, driftingPackageId), "active unavailable");

        _lifecycle(evidenceId, AVACoreTypes.EvidenceLifecycleKind.Revoke, 0);
        require(!evidenceRegistry.isEvidenceAvailableForPackage(evidenceId, driftingPackageId), "revoked available");

        // Package drift must still revert even when evidence is already non-Active.
        driftingPolicy.setDrifted(true);
        EvidenceContinuationVm(address(requestVm))
            .expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, driftingPackageId));
        evidenceRegistry.isEvidenceAvailableForPackage(evidenceId, driftingPackageId);
    }

    function resolve(
        uint256 originalId,
        AVAEvidenceContinuation.Scope calldata expected,
        AVAEvidenceContinuation.Options calldata options
    ) external view returns (AVAEvidenceContinuation.Resolution memory) {
        return AVAEvidenceContinuation.resolve(evidenceRegistry, originalId, expected, options);
    }

    function _assertNoCurrent(
        uint256 originalId,
        AVAEvidenceContinuation.Scope memory expected,
        AVAEvidenceContinuation.Options memory options
    ) private view {
        AVAEvidenceContinuation.Resolution memory resolved =
            AVAEvidenceContinuation.resolve(evidenceRegistry, originalId, expected, options);
        require(resolved.original.id == originalId, "original reference missing");
        require(resolved.current.id == 0, "incompatible evidence continued");
    }

    function _expectResolveRevert(
        bytes4 selector,
        uint256 errorId,
        uint256 originalId,
        AVAEvidenceContinuation.Scope memory expected,
        AVAEvidenceContinuation.Options memory options
    ) private {
        EvidenceContinuationVm(address(requestVm)).expectRevert(abi.encodeWithSelector(selector, errorId));
        this.resolve(originalId, expected, options);
    }

    function _packageWithEvidencePolicy(ContinuationEvidenceUsePolicy policy) private returns (uint256) {
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(application);
        bindings[4] = _coreBinding(AVACapabilityKeys.EVIDENCE_POLICY, address(policy));
        uint64 version = packageRegistry.getRulePackageById(requestPackageId).version + 1;
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                version,
                keccak256("request.compatibility"),
                "test:continuation-use-policy"
            ),
            requestPackageId,
            bindings
        );
        return requestPackageId;
    }

    function _register(AVAEvidenceRegistry.EvidenceRegistrationInput memory input, address registrar)
        private
        returns (uint256)
    {
        requestVm.prank(registrar);
        return evidenceRegistry.registerEvidence(input);
    }

    function _lifecycle(uint256 id, AVACoreTypes.EvidenceLifecycleKind kind, uint256 replacementId) private {
        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            id, ROLE_SOURCE, _authority(ROLE_SOURCE), kind, replacementId, REASON, "test:continuation-lifecycle"
        );
    }

    function _input() private view returns (AVAEvidenceRegistry.EvidenceRegistrationInput memory) {
        return AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: _authority(ROLE_SOURCE),
            commitment: COMMITMENT,
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SOURCE),
            uri: "test:evidence-continuation"
        });
    }

    function _scope(AVAEvidenceRegistry.EvidenceRegistrationInput memory input)
        private
        pure
        returns (AVAEvidenceContinuation.Scope memory)
    {
        return AVAEvidenceContinuation.Scope({
            appId: input.appId,
            workflowKey: input.workflowKey,
            packageId: input.packageId,
            evidenceTypeHash: input.evidenceTypeHash,
            subjectId: input.subjectId,
            disclosurePolicyId: input.disclosurePolicyId,
            commitment: input.commitment
        });
    }

    function _availability() private pure returns (AVAEvidenceContinuation.Options memory) {
        return AVAEvidenceContinuation.Options({
            requireSameAuthority: false,
            requireSameRegistrar: false,
            terminalPolicy: AVAEvidenceContinuation.TerminalPolicy.Availability
        });
    }
}

contract DriftingContinuationEvidencePolicy is IAVAEvidencePolicyModule, RuleModuleIdentity {
    bool private drifted;

    function validateEvidence(IAVAApplicationModule.EvidenceContext calldata) external pure {}
    function validateEvidenceUse(IAVAApplicationModule.EvidenceUseContext calldata) external pure {}

    function setDrifted(bool next) external {
        drifted = next;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return drifted ? keccak256("drifted") : bytes32(0);
    }
}

contract CyclicEvidenceRegistryMock {
    AVAEvidenceContinuation.Scope private scope;
    bytes32 private authority;

    constructor(AVAEvidenceContinuation.Scope memory scope_, bytes32 authority_) {
        scope = scope_;
        authority = authority_;
    }

    function isCorrectionEvidence(uint256) external pure returns (bool) {
        return false;
    }

    function getEvidenceReference(uint256 evidenceId)
        external
        view
        returns (AVAEvidenceRegistry.EvidenceReference memory)
    {
        return AVAEvidenceRegistry.EvidenceReference({
            id: evidenceId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: scope.packageId,
            commitment: scope.commitment,
            evidenceTypeHash: scope.evidenceTypeHash,
            subjectId: scope.subjectId,
            disclosurePolicyId: scope.disclosurePolicyId,
            authorityId: authority,
            status: AVACoreTypes.EvidenceStatus.Superseded,
            lastLifecycleRecordId: 1,
            replacementEvidenceId: evidenceId == 1 ? 2 : 1
        });
    }
}
