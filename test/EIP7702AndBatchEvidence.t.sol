// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../src/AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../src/core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVACorrectionRegistry} from "../src/core/AVACorrectionRegistry.sol";
import {AVADisclosurePolicyRegistry} from "../src/core/AVADisclosurePolicyRegistry.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../src/core/AVAIdentityRegistry.sol";
import {AVAWorkflowPolicyRouter} from "../src/core/AVAWorkflowPolicyRouter.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {AVADecisionRegistry} from "../src/extensions/decisions/AVADecisionRegistry.sol";
import {AVAProcedureAdjudication} from "../src/extensions/decisions/AVAProcedureAdjudication.sol";
import {AVARecognisedDecisionPolicy} from "../src/extensions/decisions/AVARecognisedDecisionPolicy.sol";
import {IAVADecisionRegistry} from "../src/extensions/decisions/IAVADecisionRegistry.sol";
import {AVARecognisedRuleGovernance} from "../src/extensions/governance/AVARecognisedRuleGovernance.sol";
import {AVALocalRuleRevisionPolicy} from "../src/extensions/governance/AVALocalRuleRevisionPolicy.sol";
import {
    AVAStandingRecordExtension,
    AVAAllocationRecordExtension,
    AVAConsequenceRecordExtension
} from "../src/extensions/downstream/AVADownstreamRecordExtensions.sol";
import {IAVAStandingRevision} from "../src/extensions/standing/IAVAStandingRevision.sol";
import {AVAOffchainAnchorExtension} from "../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {AVAChallengeExtension} from "../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVAPrivacyRegistry} from "../src/extensions/privacy/AVAPrivacyRegistry.sol";
import {AVAEvidenceResourceBinding} from "../src/extensions/privacy/AVAEvidenceResourceBinding.sol";
import {AVABoundConfidentialEvidencePolicy} from "../src/extensions/privacy/AVABoundConfidentialEvidencePolicy.sol";
import {AVAGovernedDisclosure} from "../src/extensions/privacy/AVAGovernedDisclosure.sol";
import {IAVADecisionPolicy} from "../src/core/interfaces/IAVADecisionPolicy.sol";
import {IAVAProcedurePolicy} from "../src/core/interfaces/IAVAProcedurePolicy.sol";
import {IAVARequestPolicy} from "../src/core/interfaces/IAVARequestPolicy.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

interface ExactRevertVm {
    function expectRevert(bytes calldata data) external;
}

contract DelegatedAllocationRegistryStub {
    address public immutable REQUEST_ALLOCATION;

    constructor(address requestAllocation_) {
        REQUEST_ALLOCATION = requestAllocation_;
    }
}

contract SupportAddressStub {
    address public immutable SUPPORT;

    constructor(address support_) {
        SUPPORT = support_;
    }
}

contract ZeroIdentityProcedurePolicy {
    function moduleIdentityHash() external pure returns (bytes32) {
        return bytes32(0);
    }
}

contract EIP7702AndBatchEvidenceTest is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("eip7702.batch.evidence.app");
    bytes32 private constant RESPONSE = keccak256("eip7702.response");
    bytes32 private constant PARAMETERS = keccak256("eip7702.parameters");
    bytes32 private constant BURDEN = keccak256("eip7702.burden");
    bytes32 private constant EVIDENCE_TYPE = keccak256("eip7702.evidence.type");
    address private constant DELEGATED_EOA = address(0x7702);
    address private constant NON_DELEGATED_23B = address(0x7703);

    AVADecisionRegistry private decisions;

    function setUp() public {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("eip7702.object"));
        decisions = new AVADecisionRegistry(kernel, requestAllocation);
    }

    function testHasContractCodeRejectsEip7702DelegationDesignatorAndAcceptsRegularContracts() public {
        require(!AVACoreTypes.hasContractCode(DELEGATED_EOA), "empty EOA must return false");

        // EIP-7702 delegation designator: 0xef0100 || 20-byte implementation address (23 bytes total).
        bytes memory designator = _etchDelegatedEoa();
        require(designator.length == 23, "designator must be 23 bytes");
        require(!AVACoreTypes.hasContractCode(DELEGATED_EOA), "EIP-7702 delegated EOA must be rejected");

        // A 23-byte contract without the delegation prefix is ordinary code.
        bytes memory regular23 = abi.encodePacked(bytes3(0x600060), bytes20(uint160(0x1234)));
        require(regular23.length == 23, "fixture must be 23 bytes");
        requestVm.etch(NON_DELEGATED_23B, regular23);
        require(AVACoreTypes.hasContractCode(NON_DELEGATED_23B), "regular 23-byte contract must be accepted");
        require(AVACoreTypes.hasContractCode(address(requestAllocation)), "normal contract must be accepted");
    }

    function testRequestAllocationDecisionAndCorrectionRejectEip7702DelegatedEoa() public {
        _etchDelegatedEoa();
        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 commitment = requestAllocation.commitmentFor(APP, DELEGATED_EOA, RESPONSE, PARAMETERS, BURDEN, expiry);
        uint256 stateId = _createStateForCommitment(commitment);

        requestVm.prank(SOURCE_ACTOR);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        requestAllocation.createRequest(
            AVARequestAllocation.RequestInput(stateId, DELEGATED_EOA, RESPONSE, PARAMETERS, BURDEN, expiry),
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );

        IAVARequestPolicy.WitnessInput[] memory pool = new IAVARequestPolicy.WitnessInput[](0);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        decisions.openRequest(
            IAVADecisionPolicy.Request({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                requestHash: keccak256("eip7702.decision.request"),
                executor: DELEGATED_EOA,
                responseClass: RESPONSE,
                burdenHash: BURDEN,
                validUntil: expiry
            }),
            pool,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );

        AVACorrectionRegistry corrections = kernel.CORRECTIONS();
        requestVm.expectRevert();
        corrections.bindRequestOrigin(APP, DELEGATED_EOA);
    }

    function testPrivacyExtensionConstructorsRejectEip7702DelegatedEoa() public {
        _etchDelegatedEoa();
        AVAPrivacyRegistry privacy = new AVAPrivacyRegistry(authorityMatrix);
        AVAEvidenceResourceBinding bindings = new AVAEvidenceResourceBinding(privacy, evidenceRegistry);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVABoundConfidentialEvidencePolicy(
            APP, REQUEST_WORKFLOW, requestPolicyId, AVAEvidenceResourceBinding(DELEGATED_EOA), 1
        );

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAEvidenceResourceBinding(AVAPrivacyRegistry(DELEGATED_EOA), evidenceRegistry);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAEvidenceResourceBinding(privacy, AVAEvidenceRegistry(DELEGATED_EOA));

        _expectGovernedDisclosureRejects(AVAPrivacyRegistry(DELEGATED_EOA), requestAllocation, bindings);
        _expectGovernedDisclosureRejects(privacy, AVARequestAllocation(DELEGATED_EOA), bindings);
        _expectGovernedDisclosureRejects(privacy, requestAllocation, AVAEvidenceResourceBinding(DELEGATED_EOA));
    }

    function testExtensionConstructorsRejectEip7702DelegatedEoaAndAllowOptionalStandingRevision() public {
        _etchDelegatedEoa();

        // Identity registry constructor rejects EIP-7702 delegated EOA
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAIdentityRegistry(AVAApplicationRegistry(DELEGATED_EOA));

        // Decision and procedure contracts
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAProcedureAdjudication(AVADecisionRegistry(DELEGATED_EOA), IAVAProcedurePolicy(address(decisions)));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAProcedureAdjudication(decisions, IAVAProcedurePolicy(DELEGATED_EOA));

        requestVm.expectRevert(AVARecognisedDecisionPolicy.InvalidDecisionBinding.selector);
        new AVARecognisedDecisionPolicy(IAVADecisionRegistry(DELEGATED_EOA));

        DelegatedAllocationRegistryStub stub = new DelegatedAllocationRegistryStub(DELEGATED_EOA);
        requestVm.expectRevert(AVARecognisedDecisionPolicy.InvalidDecisionBinding.selector);
        new AVARecognisedDecisionPolicy(IAVADecisionRegistry(address(stub)));

        SupportAddressStub zeroSupport = new SupportAddressStub(address(0));
        DelegatedAllocationRegistryStub zeroSupportRegistry = new DelegatedAllocationRegistryStub(address(zeroSupport));
        requestVm.expectRevert(AVARecognisedDecisionPolicy.InvalidDecisionBinding.selector);
        new AVARecognisedDecisionPolicy(IAVADecisionRegistry(address(zeroSupportRegistry)));

        SupportAddressStub eoaSupport = new SupportAddressStub(address(0xBEEF));
        DelegatedAllocationRegistryStub eoaSupportRegistry = new DelegatedAllocationRegistryStub(address(eoaSupport));
        requestVm.expectRevert(AVARecognisedDecisionPolicy.InvalidDecisionBinding.selector);
        new AVARecognisedDecisionPolicy(IAVADecisionRegistry(address(eoaSupportRegistry)));

        SupportAddressStub delegatedSupport = new SupportAddressStub(DELEGATED_EOA);
        DelegatedAllocationRegistryStub delegatedSupportRegistry =
            new DelegatedAllocationRegistryStub(address(delegatedSupport));
        requestVm.expectRevert(AVARecognisedDecisionPolicy.InvalidDecisionBinding.selector);
        new AVARecognisedDecisionPolicy(IAVADecisionRegistry(address(delegatedSupportRegistry)));

        ZeroIdentityProcedurePolicy zeroIdentityPolicy = new ZeroIdentityProcedurePolicy();
        ExactRevertVm(address(requestVm)).expectRevert(
            abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0)
        );
        new AVAProcedureAdjudication(decisions, IAVAProcedurePolicy(address(zeroIdentityPolicy)));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVADecisionRegistry(AVAGovernanceKernel(DELEGATED_EOA), requestAllocation);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVADecisionRegistry(kernel, AVARequestAllocation(DELEGATED_EOA));

        // Allocation, governance and local revision policies
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVARequestAllocation(AVAGovernanceKernel(DELEGATED_EOA));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVARecognisedRuleGovernance(AVAGovernanceKernel(DELEGATED_EOA), REQUEST_WORKFLOW);

        bytes32[] memory allowed = new bytes32[](1);
        allowed[0] = _authority(ROLE_ALLOCATOR);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVALocalRuleRevisionPolicy(
            AVAIdentityRegistry(DELEGATED_EOA), APP, REQUEST_WORKFLOW, 1, true, true, allowed
        );

        // Downstream records use five required addresses and an optional revision registry.
        _expectStandingRejects(
            AVAGovernanceKernel(DELEGATED_EOA),
            authorityMatrix,
            identityRegistry,
            packageRegistry,
            evidenceRegistry,
            IAVAStandingRevision(address(0))
        );
        _expectStandingRejects(
            kernel,
            AVAAuthorityMatrix(DELEGATED_EOA),
            identityRegistry,
            packageRegistry,
            evidenceRegistry,
            IAVAStandingRevision(address(0))
        );
        _expectStandingRejects(
            kernel,
            authorityMatrix,
            AVAIdentityRegistry(DELEGATED_EOA),
            packageRegistry,
            evidenceRegistry,
            IAVAStandingRevision(address(0))
        );
        _expectStandingRejects(
            kernel,
            authorityMatrix,
            identityRegistry,
            AVACoreRulePackageRegistry(DELEGATED_EOA),
            evidenceRegistry,
            IAVAStandingRevision(address(0))
        );
        _expectStandingRejects(
            kernel,
            authorityMatrix,
            identityRegistry,
            packageRegistry,
            AVAEvidenceRegistry(DELEGATED_EOA),
            IAVAStandingRevision(address(0))
        );
        _expectStandingRejects(
            kernel,
            authorityMatrix,
            identityRegistry,
            packageRegistry,
            evidenceRegistry,
            IAVAStandingRevision(DELEGATED_EOA)
        );
        // A zero address omits the optional revision registry.
        AVAStandingRecordExtension standingWithNoRevision = new AVAStandingRecordExtension(
            kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry, IAVAStandingRevision(address(0))
        );
        require(address(standingWithNoRevision.REVISION_REGISTRY()) == address(0), "optional revision registry broken");

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAAllocationRecordExtension(
            AVAGovernanceKernel(DELEGATED_EOA), authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAConsequenceRecordExtension(
            AVAGovernanceKernel(DELEGATED_EOA), authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );

        // Off-chain anchors and challenges
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAOffchainAnchorExtension(AVAGovernanceKernel(DELEGATED_EOA));

        _expectChallengeRejects(
            AVAGovernanceKernel(DELEGATED_EOA), authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry
        );
        _expectChallengeRejects(
            kernel, AVAAuthorityMatrix(DELEGATED_EOA), identityRegistry, packageRegistry, evidenceRegistry
        );
        _expectChallengeRejects(
            kernel, authorityMatrix, AVAIdentityRegistry(DELEGATED_EOA), packageRegistry, evidenceRegistry
        );
        _expectChallengeRejects(
            kernel, authorityMatrix, identityRegistry, AVACoreRulePackageRegistry(DELEGATED_EOA), evidenceRegistry
        );
        _expectChallengeRejects(
            kernel, authorityMatrix, identityRegistry, packageRegistry, AVAEvidenceRegistry(DELEGATED_EOA)
        );
    }

    function _etchDelegatedEoa() private returns (bytes memory designator) {
        designator = abi.encodePacked(bytes3(0xef0100), address(requestAllocation));
        requestVm.etch(DELEGATED_EOA, designator);
    }

    function _expectGovernedDisclosureRejects(
        AVAPrivacyRegistry privacy,
        AVARequestAllocation allocation,
        AVAEvidenceResourceBinding bindings
    ) private {
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAGovernedDisclosure(
            privacy, allocation, bindings, APP, REQUEST_WORKFLOW, requestObjectTypeKey, RESPONSE, BURDEN
        );
    }

    function _expectStandingRejects(
        AVAGovernanceKernel kernel_,
        AVAAuthorityMatrix authority_,
        AVAIdentityRegistry identity_,
        AVACoreRulePackageRegistry packages_,
        AVAEvidenceRegistry evidence_,
        IAVAStandingRevision revision_
    ) private {
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAStandingRecordExtension(kernel_, authority_, identity_, packages_, evidence_, revision_);
    }

    function _expectChallengeRejects(
        AVAGovernanceKernel kernel_,
        AVAAuthorityMatrix authority_,
        AVAIdentityRegistry identity_,
        AVACoreRulePackageRegistry packages_,
        AVAEvidenceRegistry evidence_
    ) private {
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAChallengeExtension(kernel_, authority_, identity_, packages_, evidence_);
    }

    function testBatchEvidenceAvailabilityAndUsabilityMatchSingleCallsAndSaveGas() public {
        uint256 count = 16;
        uint256[] memory evidenceIds = new uint256[](count);
        uint256[] memory packageIds = new uint256[](count);
        for (uint256 i; i < count; ++i) {
            requestVm.prank(SOURCE_ACTOR);
            evidenceIds[i] = evidenceRegistry.registerEvidence(
                AVAEvidenceRegistry.EvidenceRegistrationInput({
                    appId: APP,
                    workflowKey: REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    roleKey: ROLE_SOURCE,
                    subjectId: _authority(ROLE_SOURCE),
                    commitment: keccak256(abi.encode("batch.ev", i)),
                    evidenceTypeHash: EVIDENCE_TYPE,
                    disclosurePolicyId: requestPolicyId,
                    authorityId: _authority(ROLE_SOURCE),
                    uri: "ava://batch-evidence"
                })
            );
            packageIds[i] = requestPackageId;
        }

        uint256 g0 = gasleft();
        for (uint256 i; i < count; ++i) {
            require(evidenceRegistry.isEvidenceAvailableForPackage(evidenceIds[i], packageIds[i]), "single available");
        }
        uint256 singleGas = g0 - gasleft();

        uint256 g1 = gasleft();
        bool[] memory batchAvail = evidenceRegistry.areEvidenceAvailableForPackages(evidenceIds, packageIds);
        uint256 batchGas = g1 - gasleft();
        require(batchAvail.length == count, "batch length");
        for (uint256 i; i < count; ++i) {
            require(batchAvail[i], "batch available");
        }
        require(batchGas < singleGas, "batch availability must save gas vs single calls");

        (
            bytes32[] memory appIds,
            bytes32[] memory workflowKeys,
            uint256[] memory receiptPackageIds,
            bytes32[] memory subjectIds,
            uint256[] memory disclosureIds
        ) = evidenceRegistry.requireUsableEvidenceReferencesForPackages(evidenceIds, packageIds);
        for (uint256 i; i < count; ++i) {
            (bytes32 a, bytes32 w, uint256 p, bytes32 s, uint256 d) =
                evidenceRegistry.requireUsableEvidenceReferenceForPackage(evidenceIds[i], packageIds[i]);
            require(
                appIds[i] == a && workflowKeys[i] == w && receiptPackageIds[i] == p && subjectIds[i] == s
                    && disclosureIds[i] == d,
                "batch usability mismatch"
            );
        }

        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            evidenceIds[7],
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("batch.revoke.7"),
            "ava://revoke"
        );
        bool[] memory mixed = evidenceRegistry.areEvidenceAvailableForPackages(evidenceIds, packageIds);
        for (uint256 i; i < count; ++i) {
            bool expected = evidenceRegistry.isEvidenceAvailableForPackage(evidenceIds[i], packageIds[i]);
            require(mixed[i] == expected, "mixed batch availability mismatch");
        }
        require(!mixed[7], "revoked item must be unavailable");

        uint256[] memory shorter = new uint256[](1);
        shorter[0] = requestPackageId;
        requestVm.expectRevert();
        evidenceRegistry.areEvidenceAvailableForPackages(evidenceIds, shorter);
        requestVm.expectRevert();
        evidenceRegistry.requireUsableEvidenceReferencesForPackages(evidenceIds, shorter);
    }

    function testCoreConstructorsRejectEip7702DelegatedEoa() public {
        _etchDelegatedEoa();
        AVAWorkflowPolicyRouter router = kernel.POLICY_ROUTER();

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAAuthorityMatrix(AVAApplicationRegistry(DELEGATED_EOA), identityRegistry);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAAuthorityMatrix(applicationRegistry, AVAIdentityRegistry(DELEGATED_EOA));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVADisclosurePolicyRegistry(AVAApplicationRegistry(DELEGATED_EOA), authorityMatrix);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVADisclosurePolicyRegistry(applicationRegistry, AVAAuthorityMatrix(DELEGATED_EOA));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVACoreRulePackageRegistry(AVAApplicationRegistry(DELEGATED_EOA), authorityMatrix);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVACoreRulePackageRegistry(applicationRegistry, AVAAuthorityMatrix(DELEGATED_EOA));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAEvidenceRegistry(AVAAuthorityMatrix(DELEGATED_EOA), identityRegistry, packageRegistry, disclosureRegistry);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAEvidenceRegistry(authorityMatrix, AVAIdentityRegistry(DELEGATED_EOA), packageRegistry, disclosureRegistry);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAEvidenceRegistry(authorityMatrix, identityRegistry, AVACoreRulePackageRegistry(DELEGATED_EOA), disclosureRegistry);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAEvidenceRegistry(authorityMatrix, identityRegistry, packageRegistry, AVADisclosurePolicyRegistry(DELEGATED_EOA));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAWorkflowPolicyRouter(AVACoreRulePackageRegistry(DELEGATED_EOA), evidenceRegistry, disclosureRegistry);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAWorkflowPolicyRouter(packageRegistry, AVAEvidenceRegistry(DELEGATED_EOA), disclosureRegistry);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAWorkflowPolicyRouter(packageRegistry, evidenceRegistry, AVADisclosurePolicyRegistry(DELEGATED_EOA));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAGovernanceKernel(
            AVAAuthorityMatrix(DELEGATED_EOA), identityRegistry, packageRegistry, evidenceRegistry, disclosureRegistry, router
        );
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAGovernanceKernel(
            authorityMatrix, AVAIdentityRegistry(DELEGATED_EOA), packageRegistry, evidenceRegistry, disclosureRegistry, router
        );
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAGovernanceKernel(
            authorityMatrix, identityRegistry, AVACoreRulePackageRegistry(DELEGATED_EOA), evidenceRegistry, disclosureRegistry, router
        );
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAGovernanceKernel(
            authorityMatrix, identityRegistry, packageRegistry, AVAEvidenceRegistry(DELEGATED_EOA), disclosureRegistry, router
        );
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAGovernanceKernel(
            authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry, AVADisclosurePolicyRegistry(DELEGATED_EOA), router
        );
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAGovernanceKernel(
            authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry, disclosureRegistry, AVAWorkflowPolicyRouter(DELEGATED_EOA)
        );
    }

    function testRegisterEvidencePairCachesSameScopeAndRejectsInvalidSecond() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory first = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: _authority(ROLE_SOURCE),
            commitment: keccak256("pair.first"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SOURCE),
            uri: "ava://pair-1"
        });
        AVAEvidenceRegistry.EvidenceRegistrationInput memory second = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: _authority(ROLE_SOURCE),
            commitment: keccak256("pair.second"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SOURCE),
            uri: "ava://pair-2"
        });

        // Warm package/evidence slots before measuring pair vs two single calls.
        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.registerEvidence(first);

        first.commitment = keccak256("pair.single.a");
        second.commitment = keccak256("pair.single.b");
        uint256 g0 = gasleft();
        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.registerEvidence(first);
        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.registerEvidence(second);
        uint256 twoSingleGas = g0 - gasleft();

        first.commitment = keccak256("pair.batched.a");
        second.commitment = keccak256("pair.batched.b");
        uint256 g1 = gasleft();
        requestVm.prank(SOURCE_ACTOR);
        (uint256 idA, uint256 idB) = evidenceRegistry.registerEvidencePair(first, second);
        uint256 pairGas = g1 - gasleft();

        require(pairGas < twoSingleGas, "registerEvidencePair must save gas vs two single calls");
        require(evidenceRegistry.getEvidenceReference(idA).commitment == first.commitment, "first commitment mismatch");
        require(evidenceRegistry.getEvidenceReference(idB).commitment == second.commitment, "second commitment mismatch");

        // Second item with different subject / invalid disclosure policy must still be validated and roll back both.
        uint256 nextBefore = evidenceRegistry.nextEvidenceId();
        second.subjectId = keccak256("unknown.subject");
        requestVm.prank(SOURCE_ACTOR);
        (bool ok, bytes memory reason) = address(evidenceRegistry).call(
            abi.encodeCall(evidenceRegistry.registerEvidencePair, (first, second))
        );
        require(
            !ok
                && keccak256(reason)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(second.subjectId))),
            "unexpected subject revert"
        );
        require(evidenceRegistry.nextEvidenceId() == nextBefore, "failed pair must roll back first item");

        second.subjectId = _authority(ROLE_SOURCE);
        second.disclosurePolicyId = 999999;
        requestVm.prank(SOURCE_ACTOR);
        (ok, reason) = address(evidenceRegistry).call(
            abi.encodeCall(evidenceRegistry.registerEvidencePair, (first, second))
        );
        require(
            !ok
                && keccak256(reason)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, uint256(999999))),
            "unexpected disclosure revert"
        );
        require(evidenceRegistry.nextEvidenceId() == nextBefore, "failed pair disclosure must roll back first item");

        // Cross-app second item must reset cached subjectId and disclosurePolicyId on appChanged.
        bytes32 appB = keccak256("eip7702.pair.app.b");
        bytes32 subjectB = keccak256("eip7702.pair.subject.b");
        applicationRegistry.registerApplication(appB, keccak256("app.b.id"), keccak256("app.b.auth"), address(this), "ava://app-b");
        identityRegistry.assignSubject(SOURCE_ACTOR, appB, ROLE_SOURCE, subjectB, "ava://subject-b");
        authorityMatrix.setPermission(appB, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);

        AVAEvidenceRegistry.EvidenceRegistrationInput memory crossApp = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: appB,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: _authority(ROLE_SOURCE),
            commitment: keccak256("pair.cross.app.subject"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: subjectB,
            uri: "ava://cross-app-1"
        });
        requestVm.prank(SOURCE_ACTOR);
        (ok, reason) = address(evidenceRegistry).call(
            abi.encodeCall(evidenceRegistry.registerEvidencePair, (first, crossApp))
        );
        require(
            !ok
                && keccak256(reason)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.CrossApplicationReference.selector, appB, APP)),
            "cross-app subject reuse must revert"
        );
        require(evidenceRegistry.nextEvidenceId() == nextBefore, "failed cross-app subject must roll back first item");

        crossApp.subjectId = subjectB;
        crossApp.commitment = keccak256("pair.cross.app.disclosure");
        requestVm.prank(SOURCE_ACTOR);
        (ok, reason) = address(evidenceRegistry).call(
            abi.encodeCall(evidenceRegistry.registerEvidencePair, (first, crossApp))
        );
        require(
            !ok
                && keccak256(reason)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, requestPolicyId)),
            "cross-app disclosure reuse must revert"
        );
        require(evidenceRegistry.nextEvidenceId() == nextBefore, "failed cross-app disclosure must roll back first item");
    }

    function _registerTypedEvidence(
        address actor,
        bytes32 subjectId,
        uint256 packageId,
        bytes32 evidenceTypeHash,
        bytes32 commitment
    ) private returns (uint256) {
        requestVm.prank(actor);
        return evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: packageId,
                roleKey: ROLE_SOURCE,
                subjectId: subjectId,
                commitment: commitment,
                evidenceTypeHash: evidenceTypeHash,
                disclosurePolicyId: requestPolicyId,
                authorityId: subjectId,
                uri: "ava://fast-path-evidence"
            })
        );
    }

    function testEvidenceAvailabilityFastPathExitReentryAndMultiWordBitmaskMatchSingle() public {
        authorityMatrix.setPermission(APP, ROLE_SOURCE, evidenceRegistry.ACTION_REGISTER_CORRECTION_EVIDENCE(), true);
        address activeOtherActor = address(0x50C1);
        bytes32 activeOtherSubject = keccak256("eip7702.fastpath.subject.active");
        address inactiveOtherActor = address(0x50C2);
        bytes32 inactiveOtherSubject = keccak256("eip7702.fastpath.subject.inactive");
        identityRegistry.assignSubject(activeOtherActor, APP, ROLE_SOURCE, activeOtherSubject, "ava://fp-active");
        identityRegistry.assignSubject(inactiveOtherActor, APP, ROLE_SOURCE, inactiveOtherSubject, "ava://fp-inactive");

        uint256 targetPkg = requestPackageId;
        bytes32 sourceSubject = _authority(ROLE_SOURCE);
        bytes32 secondTypeHash = keccak256("eip7702.fastpath.type.second");
        bytes32 customTypeHash = keccak256("eip7702.fastpath.type.custom");

        // Establish defaultTypeSlot=1 (EVIDENCE_TYPE), defaultTypeSlot=2 (secondTypeHash), and typeSlot=0 (customTypeHash).
        uint256 ordDefault =
            _registerTypedEvidence(SOURCE_ACTOR, sourceSubject, targetPkg, EVIDENCE_TYPE, keccak256("fp.ord.1"));
        uint256 secondType =
            _registerTypedEvidence(SOURCE_ACTOR, sourceSubject, targetPkg, secondTypeHash, keccak256("fp.type.2"));
        uint256 customType =
            _registerTypedEvidence(SOURCE_ACTOR, sourceSubject, targetPkg, customTypeHash, keccak256("fp.type.custom"));
        uint256 customSubjectActive = _registerTypedEvidence(
            activeOtherActor, activeOtherSubject, targetPkg, EVIDENCE_TYPE, keccak256("fp.subj.active")
        );
        uint256 customSubjectInactive = _registerTypedEvidence(
            inactiveOtherActor, inactiveOtherSubject, targetPkg, EVIDENCE_TYPE, keccak256("fp.subj.inactive")
        );
        uint256 revoked =
            _registerTypedEvidence(SOURCE_ACTOR, sourceSubject, targetPkg, EVIDENCE_TYPE, keccak256("fp.revoked"));
        uint256 ordDefault2 =
            _registerTypedEvidence(SOURCE_ACTOR, sourceSubject, targetPkg, EVIDENCE_TYPE, keccak256("fp.ord.2"));
        uint256 ordDefault3 =
            _registerTypedEvidence(SOURCE_ACTOR, sourceSubject, targetPkg, EVIDENCE_TYPE, keccak256("fp.ord.3"));

        // Supersede package to admit ordinary correction evidence against targetPkg.
        uint256 admissionPkg = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "ava://fp-admission-v2"
            ),
            targetPkg,
            _coreBindings(new PermissiveApplicationModule(APP))
        );
        requestVm.prank(SOURCE_ACTOR);
        uint256 corrDefault = evidenceRegistry.registerCorrectionEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: targetPkg,
                roleKey: ROLE_SOURCE,
                subjectId: sourceSubject,
                commitment: keccak256("fp.corr.default"),
                evidenceTypeHash: EVIDENCE_TYPE,
                disclosurePolicyId: requestPolicyId,
                authorityId: sourceSubject,
                uri: "ava://fp-corr"
            }),
            admissionPkg,
            keccak256("fp.corr.reason")
        );

        identityRegistry.deactivateSubject(inactiveOtherSubject);
        requestVm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            revoked,
            ROLE_SOURCE,
            sourceSubject,
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("fp.revoke"),
            "ava://fp-revoke"
        );

        // (a) Mixed batch exercising SLOT0_FAST_MASK exit and re-entry across every flag branch.
        uint256[] memory mixedIds = new uint256[](9);
        mixedIds[0] = ordDefault;
        mixedIds[1] = corrDefault;
        mixedIds[2] = secondType;
        mixedIds[3] = customType;
        mixedIds[4] = customSubjectActive;
        mixedIds[5] = customSubjectInactive;
        mixedIds[6] = revoked;
        mixedIds[7] = ordDefault2;
        mixedIds[8] = ordDefault3;
        uint256[] memory mixedPkgs = new uint256[](9);
        for (uint256 i; i < 9; ++i) {
            mixedPkgs[i] = targetPkg;
        }
        bool[9] memory expectedMixed = [true, true, true, true, true, false, false, true, true];
        bool[] memory mixedAvail = evidenceRegistry.areEvidenceAvailableForPackages(mixedIds, mixedPkgs);
        uint256[] memory mixedMask = evidenceRegistry.areEvidenceAvailableForPackagesBitmask(mixedIds, mixedPkgs);
        require(mixedAvail.length == 9 && mixedMask.length == 1, "mixed batch shape mismatch");
        for (uint256 i; i < 9; ++i) {
            bool single = evidenceRegistry.isEvidenceAvailableForPackage(mixedIds[i], mixedPkgs[i]);
            bool bit = ((mixedMask[0] >> i) & 1) == 1;
            require(single == expectedMixed[i], "mixed single expectation mismatch");
            require(mixedAvail[i] == single && bit == single, "mixed differential mismatch");
        }
        require((mixedMask[0] >> 9) == 0, "mixed upper bitmask bits must be zero");

        // (b) Multi-word bitmask batch (260 items > 256) crossing word 0 -> word 1 inside the fast path
        //     and mixing slow-path misses/hits across both words.
        uint256 multiLen = 260;
        uint256[] memory multiIds = new uint256[](multiLen);
        uint256[] memory multiPkgs = new uint256[](multiLen);
        for (uint256 i; i < multiLen; ++i) {
            multiIds[i] = ordDefault;
            multiPkgs[i] = targetPkg;
        }
        multiIds[10] = revoked;
        multiIds[11] = corrDefault;
        multiIds[128] = customSubjectInactive;
        multiIds[129] = ordDefault2;
        // 253 exits fast path (secondType), 254 restores defaultType on slow path,
        // 255 re-enters fast path at word 0, and 256 crosses word 0 -> word 1 inside the fast path.
        multiIds[253] = secondType;
        multiIds[254] = ordDefault;
        multiIds[255] = ordDefault;
        multiIds[256] = ordDefault;
        multiIds[257] = revoked;
        multiIds[258] = ordDefault2;
        multiIds[259] = ordDefault3;

        bool[] memory multiAvail = evidenceRegistry.areEvidenceAvailableForPackages(multiIds, multiPkgs);
        uint256[] memory multiMask = evidenceRegistry.areEvidenceAvailableForPackagesBitmask(multiIds, multiPkgs);
        require(multiAvail.length == multiLen && multiMask.length == 2, "multi-word batch shape mismatch");
        for (uint256 i; i < multiLen; ++i) {
            bool single = evidenceRegistry.isEvidenceAvailableForPackage(multiIds[i], multiPkgs[i]);
            bool bit = ((multiMask[i >> 8] >> (i & 255)) & 1) == 1;
            require(multiAvail[i] == single && bit == single, "multi-word differential mismatch");
        }
        require((multiMask[0] & 1) == 1 && ((multiMask[0] >> 255) & 1) == 1, "word 0 boundary bits");
        require(((multiMask[0] >> 10) & 1) == 0 && ((multiMask[0] >> 128) & 1) == 0, "word 0 misses");
        require(multiMask[1] == uint256(1 | (1 << 2) | (1 << 3)), "word 1 exact bit pattern");
    }
}
