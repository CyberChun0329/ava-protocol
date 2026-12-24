// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../src/AVAApplicationRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVAIdentityRegistry} from "../src/core/AVAIdentityRegistry.sol";
import {AVAAuthorityMatrix} from "../src/core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVADisclosurePolicyRegistry} from "../src/core/AVADisclosurePolicyRegistry.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {AVAWorkflowPolicyRouter} from "../src/core/AVAWorkflowPolicyRouter.sol";
import {AVABatchCommitmentExtension} from "../src/extensions/commitment/AVABatchCommitmentExtension.sol";
import {AVACommitmentRuleLib} from "../src/extensions/commitment/AVACommitmentRuleLib.sol";
import {AVADispatchTrackGuard} from "../src/extensions/commitment/AVADispatchTrackGuard.sol";
import {AVANoticeObligationExtension} from "../src/extensions/commitment/AVANoticeObligationExtension.sol";
import {AVACrossKernelAnchor} from "../src/extensions/crosskernel/AVACrossKernelAnchor.sol";
import {AVADelegationRegistry} from "../src/extensions/delegation/AVADelegationRegistry.sol";
import {AVADelegatedAccount} from "../src/extensions/delegation/AVADelegatedAccount.sol";
import {AVAHierarchicalDelegation} from "../src/extensions/delegation/AVAHierarchicalDelegation.sol";
import {AVAHierarchicalDelegatedAccount} from "../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol";
import {AVAOffchainAnchorExtension} from "../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

interface CrossChainVm {
    function addr(uint256 privateKey) external returns (address);
    function chainId(uint256 newChainId) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
    function revertToState(uint256 snapshotId) external returns (bool);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function snapshotState() external returns (uint256);
    function warp(uint256 newTimestamp) external;
}

/// @notice Verifies identical runtime bytecode (`extcodehash`) across distinct chain IDs and live
///         EIP-712 domain separation / cross-chain replay rejection across all six EIP-712 contracts.
contract CrossChainBytecodeDeterminismTest is RequestAllocationFixture {
    CrossChainVm private constant xvm = CrossChainVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant CHAIN_A = 313371;
    uint256 private constant CHAIN_B = 313372;
    uint256 private constant FOREIGN_CHAIN = 999001;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 private constant APP = keccak256("ava.xchain.determinism.app.v1");
    bytes32 private constant WORKFLOW = keccak256("ava.xchain.determinism.workflow.v1");
    bytes32 private constant ROLE_ACTOR = keccak256("ava.xchain.role.actor");
    bytes32 private constant ROLE_BRIDGE = keccak256("ava.xchain.role.bridge");
    bytes32 private constant ROLE_RESOLVER = keccak256("ava.xchain.role.resolver");
    bytes32 private constant ACTION_STAY = keccak256("ava.xchain.action.stay");
    bytes32 private constant ACTION_AUTHORISE = keccak256("ava.xchain.action.authorise");
    bytes32 private constant EVIDENCE_TYPE = keccak256("ava.xchain.evidence.v1");
    bytes32 private constant FINALITY_RULE = keccak256("ava.xchain.finality.v1");
    address private constant FOREIGN_KERNEL = address(0xF00D);

    uint256 private constant SIGNER_PK = 0x51A1;
    uint256 private constant DELEGATE_PK = 0x51A2;
    uint256 private constant ANCHORER_PK = 0x51A3;
    uint256 private constant AUTHORISER_PK = 0x51A4;
    address private constant RELAYER = address(0xBEEF01);

    struct ContractSnapshot {
        address addr;
        uint256 size;
        bytes32 codeHash;
        bytes32 domainSep;
    }

    function setUp() public {
        xvm.warp(1_700_000_000);
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("ava.xchain.object.v1"));
    }

    function testAllSixContractsHaveIdenticalRuntimeBytecodeAcrossChainIds() public {
        uint256 snap = xvm.snapshotState();

        xvm.chainId(CHAIN_A);
        ContractSnapshot[6] memory a = _deployDeterministicSix();
        _assertExpectedDomains(a, CHAIN_A);

        require(xvm.revertToState(snap), "snapshot revert failed");

        xvm.chainId(CHAIN_B);
        ContractSnapshot[6] memory b = _deployDeterministicSix();
        _assertExpectedDomains(b, CHAIN_B);

        for (uint256 i; i < 6; ++i) {
            require(a[i].addr == b[i].addr, "deterministic address mismatch across chains");
            require(a[i].size == b[i].size && a[i].size > 0, "runtime bytecode size mismatch across chains");
            require(a[i].codeHash == b[i].codeHash, "runtime extcodehash mismatch across chains");
            require(a[i].domainSep != b[i].domainSep, "domainSeparator must differ across chainIds");
        }
    }

    function testEvidenceRegistryAndOffchainAnchorRejectCrossChainReplay() public {
        xvm.chainId(CHAIN_A);
        address signer = xvm.addr(SIGNER_PK);
        bytes32 subjectId = keccak256("ava.xchain.subj.signer");
        identityRegistry.assignSubject(signer, APP, ROLE_ACTOR, subjectId, "urn:ava:xchain:signer");
        AVAOffchainAnchorExtension anchor = new AVAOffchainAnchorExtension(kernel);
        authorityMatrix.setPermission(APP, ROLE_ACTOR, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_ACTOR, anchor.ACTION_ANCHOR_OFFCHAIN_BATCH(), true);

        // 1. AVAEvidenceRegistry: sign on CHAIN_A, fork to CHAIN_B -> chain-A sig rejected, chain-B sig accepted.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory evInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_ACTOR,
            subjectId: subjectId,
            commitment: keccak256("ava.xchain.ev.commit"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: subjectId,
            uri: "urn:ava:xchain:ev"
        });
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 evNonce = keccak256("ava.xchain.ev.nonce");
        bytes32 evSepA = evidenceRegistry.domainSeparator();
        bytes32 evDigestA = evidenceRegistry.signedEvidenceDigest(evInput, signer, deadline, evNonce);
        bytes memory evSigA = _signCompact(SIGNER_PK, evDigestA);

        // 2. AVAOffchainAnchorExtension: sign receipt on CHAIN_A.
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_ACTOR,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            authorityId: subjectId,
            signer: signer,
            subjectId: subjectId,
            commitment: keccak256("ava.xchain.receipt.commit"),
            scopeHash: bytes32(0),
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 2 hours),
            nonce: keccak256("ava.xchain.receipt.nonce"),
            uri: "urn:ava:xchain:receipt"
        });
        bytes32 offSepA = anchor.domainSeparator();
        bytes32 receiptDigestA = anchor.receiptDigest(receipt);
        bytes memory receiptSigA = _signCompact(SIGNER_PK, receiptDigestA);

        // Dynamic chainId fork to CHAIN_B.
        xvm.chainId(CHAIN_B);

        _assertForkedDomain(address(evidenceRegistry), "AVA Evidence Registry", evSepA, CHAIN_B, true);

        xvm.prank(RELAYER);
        xvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, signer, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        evidenceRegistry.registerSignedEvidence(evInput, signer, deadline, evNonce, evSigA);

        bytes32 evDigestB = evidenceRegistry.signedEvidenceDigest(evInput, signer, deadline, evNonce);
        require(evDigestB != evDigestA, "evidence digest must change across chains");
        xvm.prank(RELAYER);
        uint256 evId = evidenceRegistry.registerSignedEvidence(
            evInput, signer, deadline, evNonce, _signCompact(SIGNER_PK, evDigestB)
        );
        require(evId != 0, "chain-B evidence signature must succeed");

        _assertForkedDomain(address(anchor), "AVA Offchain Receipt", offSepA, CHAIN_B, true);

        // Anchor the chain-B digest as a single-leaf batch (leaf hash = keccak256(0x01 || digest)),
        // then attempt to replay chain-A's signature.
        bytes32 receiptDigestB = anchor.receiptDigest(receipt);
        require(receiptDigestB != receiptDigestA, "offchain receipt digest must change across chains");
        bytes32 singleLeafRootB = keccak256(abi.encodePacked(bytes1(0x01), receiptDigestB));
        xvm.prank(signer);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ACTOR,
                authorityId: subjectId,
                batchRoot: singleLeafRootB,
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 1 hours),
                batchURI: "urn:ava:xchain:batch"
            })
        );
        bytes32[] memory emptyProof = new bytes32[](0);
        xvm.prank(RELAYER);
        xvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, signer, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        anchor.materializeAnchoredReceipt(batchId, receipt, emptyProof, receiptSigA);

        xvm.prank(RELAYER);
        uint256 matId = anchor.materializeAnchoredReceipt(
            batchId, receipt, emptyProof, _signCompact(SIGNER_PK, receiptDigestB)
        );
        require(matId != 0, "chain-B offchain receipt signature must succeed");
    }

    function testBatchCommitmentAndCrossKernelAnchorRejectCrossChainReplay() public {
        xvm.chainId(CHAIN_A);

        // 1. AVABatchCommitmentExtension setup.
        address authoriser = xvm.addr(AUTHORISER_PK);
        bytes32 authSubject = keccak256("ava.xchain.subj.authoriser");
        identityRegistry.assignSubject(authoriser, APP, ROLE_ACTOR, authSubject, "urn:ava:xchain:authoriser");
        authorityMatrix.setPermission(APP, ROLE_ACTOR, ACTION_AUTHORISE, true);
        authorityMatrix.setPermission(APP, ROLE_ACTOR, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);

        AVADispatchTrackGuard guard = new AVADispatchTrackGuard(authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);
        AVABatchCommitmentExtension batchExt = new AVABatchCommitmentExtension(
            kernel,
            guard,
            AVANoticeObligationExtension(address(0)),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE
        );
        guard.setTrackContract(address(batchExt), guard.TRACK_BATCH_COMMITMENT());
        batchExt.bindCoreConfig(requestPackageId, requestPolicyId);
        batchExt.setActiveRule(
            AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false
        );

        // 1-item enabled AVAB v1 payload bound to authoriser's active subject/role/action.
        bytes memory daPayload = _encodeSingleEnabledAvabPayload(
            authoriser, authSubject, uint40(block.timestamp), uint40(block.timestamp + 1 hours)
        );
        uint64[] memory epochs = new uint64[](1);
        AVABatchCommitmentExtension.BatchAuth memory batchAuth = AVABatchCommitmentExtension.BatchAuth({
            authoriser: authoriser,
            authoriserRoleKey: ROLE_ACTOR,
            authoriserAuthorityId: authSubject,
            authDeadline: uint64(block.timestamp + 1 hours)
        });
        (bytes32 formRoot, uint16 itemCount, bytes32 daHash) = batchExt.computeFormationRoot(1, daPayload);
        bytes32 epochsHash = keccak256(abi.encode(epochs));
        bytes32 batchSepA = batchExt.domainSeparator();
        bytes32 batchDigestA = batchExt.batchFormationAuthDigest(1, formRoot, itemCount, daHash, epochsHash, batchAuth);
        bytes memory batchSigA = _signCompact(AUTHORISER_PK, batchDigestA);

        // 2. AVACrossKernelAnchor setup.
        address anchorer = xvm.addr(ANCHORER_PK);
        AVACrossKernelAnchor ckAnchor = new AVACrossKernelAnchor(kernel);
        ckAnchor.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP,
                sourceChainId: FOREIGN_CHAIN,
                sourceKernel: FOREIGN_KERNEL,
                finalityRuleHash: FINALITY_RULE,
                maxFreshnessWindowSeconds: 3_600,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 1
            })
        );
        ckAnchor.setAnchorer(APP, FOREIGN_CHAIN, FOREIGN_KERNEL, anchorer, true);
        AVACrossKernelAnchor.AnchorInput memory ckInput = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP,
            sourceChainId: FOREIGN_CHAIN,
            sourceKernel: FOREIGN_KERNEL,
            sourceBlockNumber: 10,
            sourceBlockHash: keccak256("ava.xchain.src.block10"),
            stateRoot: keccak256("ava.xchain.src.root10"),
            finalityRuleHash: FINALITY_RULE,
            sourceTimestamp: uint64(block.timestamp - 10),
            anchorSequence: 1
        });
        bytes32 ckSepA = ckAnchor.domainSeparator();
        bytes32 ckDigestA = ckAnchor.anchorDigest(ckInput);
        address[] memory signers = new address[](1);
        signers[0] = anchorer;
        bytes[] memory ckSigsA = new bytes[](1);
        ckSigsA[0] = _signCompact(ANCHORER_PK, ckDigestA);

        // Dynamic chainId fork to CHAIN_B.
        xvm.chainId(CHAIN_B);

        _assertForkedDomain(address(batchExt), "AVA Batch Commitment Extension", batchSepA, CHAIN_B, false);
        require(
            batchExt.batchFormationAuthDigest(1, formRoot, itemCount, daHash, epochsHash, batchAuth) != batchDigestA,
            "batch digest must track domainSeparator independently of formRoot"
        );
        xvm.expectRevert(
            abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidAuthoriserSignature.selector, authoriser)
        );
        batchExt.settleBatch(1, daPayload, epochs, batchAuth, batchSigA);

        (bytes32 formRootB, uint16 itemCountB, bytes32 daHashB) = batchExt.computeFormationRoot(1, daPayload);
        require(formRootB != formRoot, "batch formation root must change across chains");
        bytes32 batchDigestB = batchExt.batchFormationAuthDigest(1, formRootB, itemCountB, daHashB, epochsHash, batchAuth);
        require(batchDigestB != batchDigestA, "batch digest must change across chains");
        batchExt.settleBatch(1, daPayload, epochs, batchAuth, _signCompact(AUTHORISER_PK, batchDigestB));

        _assertForkedDomain(address(ckAnchor), "AVA Cross-Kernel Anchor", ckSepA, CHAIN_B, true);

        xvm.expectRevert(abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorerSignature.selector, anchorer));
        ckAnchor.submitAnchor(ckInput, signers, ckSigsA);

        bytes32 ckDigestB = ckAnchor.anchorDigest(ckInput);
        require(ckDigestB != ckDigestA, "cross-kernel anchor digest must change across chains");
        bytes[] memory ckSigsB = new bytes[](1);
        ckSigsB[0] = _signCompact(ANCHORER_PK, ckDigestB);
        uint256 anchorId = ckAnchor.submitAnchor(ckInput, signers, ckSigsB);
        require(anchorId == 1, "chain-B cross-kernel anchor must succeed");
    }

    function testDelegationRegistriesRejectCrossChainReplay() public {
        xvm.chainId(CHAIN_A);
        address delegate = xvm.addr(DELEGATE_PK);

        AVADelegationRegistry regV1 = new AVADelegationRegistry(kernel);
        AVADelegatedAccount accV1 = new AVADelegatedAccount(address(this), regV1);
        AVAHierarchicalDelegation regV2 = new AVAHierarchicalDelegation(kernel, address(regV1), address(0));
        AVAHierarchicalDelegatedAccount accV2 = new AVAHierarchicalDelegatedAccount(address(this), regV2);

        bytes32 subjV1 = keccak256("ava.xchain.subj.v1");
        bytes32 subjV2 = keccak256("ava.xchain.subj.v2");
        identityRegistry.assignSubject(address(accV1), APP, ROLE_ACTOR, subjV1, "urn:ava:xchain:v1");
        identityRegistry.assignSubject(address(accV2), APP, ROLE_ACTOR, subjV2, "urn:ava:xchain:v2");
        authorityMatrix.setPermission(APP, ROLE_ACTOR, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);

        regV1.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_ACTOR,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                enabled: true,
                allowL1: false,
                allowL2: true,
                maxDuration: 1 days,
                maxUsesCap: 10
            })
        );
        regV2.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_ACTOR,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                enabled: true,
                allowL1: false,
                allowL2: true,
                maxDuration: 1 days,
                maxUsesCap: 10,
                maxDepthCap: 2
            })
        );

        uint64 nowTs = uint64(block.timestamp);
        uint256 mV1 = accV1.grantMandate(
            AVADelegationRegistry.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_ACTOR,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: subjV1,
                delegate: delegate,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                scopeHash: bytes32(0),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 2,
                allowOffchainReceipts: false
            })
        );
        uint256 mV2 = accV2.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_ACTOR,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: subjV2,
                delegate: delegate,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                scopeHash: bytes32(0),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 2,
                allowOffchainReceipts: false,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );

        bytes memory callV1 = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence,
            (
                AVAEvidenceRegistry.EvidenceRegistrationInput({
                    appId: APP,
                    workflowKey: REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    roleKey: ROLE_ACTOR,
                    subjectId: subjV1,
                    commitment: keccak256("ava.xchain.del.v1"),
                    evidenceTypeHash: EVIDENCE_TYPE,
                    disclosurePolicyId: requestPolicyId,
                    authorityId: subjV1,
                    uri: "urn:ava:xchain:del:v1"
                })
            )
        );
        bytes memory callV2 = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence,
            (
                AVAEvidenceRegistry.EvidenceRegistrationInput({
                    appId: APP,
                    workflowKey: REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    roleKey: ROLE_ACTOR,
                    subjectId: subjV2,
                    commitment: keccak256("ava.xchain.del.v2"),
                    evidenceTypeHash: EVIDENCE_TYPE,
                    disclosurePolicyId: requestPolicyId,
                    authorityId: subjV2,
                    uri: "urn:ava:xchain:del:v2"
                })
            )
        );
        uint64 deadline = nowTs + 1 hours;
        bytes32 nonceV1 = keccak256("ava.xchain.del.nonce.v1");
        bytes32 nonceV2 = keccak256("ava.xchain.del.nonce.v2");

        bytes32 sepV1A = regV1.domainSeparator();
        bytes32 sepV2A = regV2.domainSeparator();
        bytes32 digV1A =
            regV1.delegatedExecutionDigest(address(accV1), mV1, address(evidenceRegistry), keccak256(callV1), deadline, nonceV1);
        bytes32 digV2A = regV2.hierarchicalExecutionDigest(
            address(accV2), mV2, 0, address(evidenceRegistry), keccak256(callV2), deadline, nonceV2
        );
        bytes memory sigV1A = _signCompact(DELEGATE_PK, digV1A);
        bytes memory sigV2A = _signCompact(DELEGATE_PK, digV2A);

        // Dynamic chainId fork to CHAIN_B.
        xvm.chainId(CHAIN_B);

        _assertForkedDomain(address(regV1), "AVA Agent Delegation", sepV1A, CHAIN_B, true);
        _assertForkedDomain(address(regV2), "AVA Hierarchical Delegation", sepV2A, CHAIN_B, true);

        xvm.prank(RELAYER);
        xvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, delegate, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        accV1.executeDelegatedWithSignature(mV1, address(evidenceRegistry), callV1, deadline, nonceV1, sigV1A);

        xvm.prank(RELAYER);
        xvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, delegate, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        accV2.executeDelegatedWithSignature(mV2, address(evidenceRegistry), callV2, deadline, nonceV2, sigV2A);

        bytes32 digV1B =
            regV1.delegatedExecutionDigest(address(accV1), mV1, address(evidenceRegistry), keccak256(callV1), deadline, nonceV1);
        bytes32 digV2B = regV2.hierarchicalExecutionDigest(
            address(accV2), mV2, 0, address(evidenceRegistry), keccak256(callV2), deadline, nonceV2
        );
        require(digV1B != digV1A && digV2B != digV2A, "delegation digests must change across chains");

        xvm.prank(RELAYER);
        uint256 evId1 = abi.decode(
            accV1.executeDelegatedWithSignature(
                mV1, address(evidenceRegistry), callV1, deadline, nonceV1, _signCompact(DELEGATE_PK, digV1B)
            ),
            (uint256)
        );
        xvm.prank(RELAYER);
        uint256 evId2 = abi.decode(
            accV2.executeDelegatedWithSignature(
                mV2, address(evidenceRegistry), callV2, deadline, nonceV2, _signCompact(DELEGATE_PK, digV2B)
            ),
            (uint256)
        );
        require(evId1 != 0 && evId2 != 0, "chain-B delegation signatures must succeed");
    }

    function _deployDeterministicSix() private returns (ContractSnapshot[6] memory out) {
        AVAApplicationRegistry apps = new AVAApplicationRegistry{salt: keccak256("xchain.apps")}(address(this));
        AVAIdentityRegistry ids = new AVAIdentityRegistry{salt: keccak256("xchain.ids")}(apps);
        AVAAuthorityMatrix auth = new AVAAuthorityMatrix{salt: keccak256("xchain.auth")}(apps, ids);
        AVACoreRulePackageRegistry pkgs = new AVACoreRulePackageRegistry{salt: keccak256("xchain.pkgs")}(apps, auth);
        AVADisclosurePolicyRegistry disc = new AVADisclosurePolicyRegistry{salt: keccak256("xchain.disc")}(apps, auth);
        AVAEvidenceRegistry ev = new AVAEvidenceRegistry{salt: keccak256("xchain.ev")}(auth, ids, pkgs, disc);
        AVAWorkflowPolicyRouter router = new AVAWorkflowPolicyRouter{salt: keccak256("xchain.router")}(pkgs, ev, disc);
        AVAGovernanceKernel kern = new AVAGovernanceKernel{salt: keccak256("xchain.kern")}(
            auth, ids, pkgs, ev, disc, router
        );
        AVADispatchTrackGuard guard = new AVADispatchTrackGuard{salt: keccak256("xchain.guard")}(
            auth, APP, ROLE_RESOLVER, ACTION_STAY
        );
        AVANoticeObligationExtension notice = new AVANoticeObligationExtension{salt: keccak256("xchain.notice")}(
            kern, auth, APP, ROLE_RESOLVER, ACTION_STAY
        );
        AVABatchCommitmentExtension batch = new AVABatchCommitmentExtension{salt: keccak256("xchain.batch")}(
            kern, guard, notice, APP, WORKFLOW, ROLE_BRIDGE, ROLE_RESOLVER, ACTION_STAY, ACTION_AUTHORISE
        );
        AVACrossKernelAnchor ck = new AVACrossKernelAnchor{salt: keccak256("xchain.ck")}(kern);
        AVADelegationRegistry delV1 = new AVADelegationRegistry{salt: keccak256("xchain.delV1")}(kern);
        AVAHierarchicalDelegation delV2 = new AVAHierarchicalDelegation{salt: keccak256("xchain.delV2")}(
            kern, address(delV1), address(0)
        );
        AVAOffchainAnchorExtension offchain = new AVAOffchainAnchorExtension{salt: keccak256("xchain.offchain")}(kern);

        address[6] memory addrs =
            [address(ev), address(batch), address(ck), address(delV1), address(delV2), address(offchain)];
        for (uint256 i; i < 6; ++i) {
            address target = addrs[i];
            out[i] = ContractSnapshot({
                addr: target,
                size: target.code.length,
                codeHash: target.codehash,
                domainSep: AVAEvidenceRegistry(target).domainSeparator()
            });
        }
    }

    function _assertExpectedDomains(ContractSnapshot[6] memory d, uint256 expectedChainId) private view {
        string[6] memory names = [
            "AVA Evidence Registry",
            "AVA Batch Commitment Extension",
            "AVA Cross-Kernel Anchor",
            "AVA Agent Delegation",
            "AVA Hierarchical Delegation",
            "AVA Offchain Receipt"
        ];
        for (uint256 i; i < 6; ++i) {
            require(
                d[i].domainSep == _expectedDomainSeparator(names[i], expectedChainId, d[i].addr),
                "domainSeparator mismatch"
            );
            if (i != 1) {
                _assertEip5267(d[i].addr, names[i], expectedChainId);
            }
        }
    }

    function _assertForkedDomain(
        address target,
        string memory expectedName,
        bytes32 prevSep,
        uint256 newChainId,
        bool hasEip5267
    ) private view {
        bytes32 sep = AVAEvidenceRegistry(target).domainSeparator();
        require(sep != prevSep, "domainSeparator must update on chainId change");
        require(
            sep == _expectedDomainSeparator(expectedName, newChainId, target),
            "forked domainSeparator mismatch"
        );
        if (hasEip5267) {
            _assertEip5267(target, expectedName, newChainId);
        }
    }

    function _assertEip5267(address target, string memory expectedName, uint256 expectedChainId) private view {
        (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        ) = AVAEvidenceRegistry(target).eip712Domain();
        require(fields == hex"0f", "eip712Domain fields mismatch");
        require(keccak256(bytes(name)) == keccak256(bytes(expectedName)), "eip712Domain name mismatch");
        require(keccak256(bytes(version)) == keccak256("1"), "eip712Domain version mismatch");
        require(chainId == expectedChainId, "eip712Domain chainId mismatch");
        require(verifyingContract == target, "eip712Domain verifyingContract mismatch");
        require(salt == bytes32(0) && extensions.length == 0, "eip712Domain salt/ext mismatch");
    }

    function _expectedDomainSeparator(string memory name, uint256 chainId, address verifyingContract)
        private
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256("1"), chainId, verifyingContract)
        );
    }

    function _signCompact(uint256 pk, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = xvm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _encodeSingleEnabledAvabPayload(
        address actor,
        bytes32 expectedSubjectId,
        uint40 selectedAt,
        uint40 dueTick
    ) private pure returns (bytes memory) {
        bytes memory headAndIds = abi.encodePacked(
            uint48(0x415641420101),
            uint16(1),
            keccak256("ava.xchain.batch.ob.1"),
            keccak256("ava.xchain.batch.terms.1"),
            keccak256("ava.xchain.batch.effect.1"),
            bytes32(0),
            bytes32(0)
        );
        bytes memory actorAndMeta = abi.encodePacked(
            actor,
            ROLE_ACTOR,
            ACTION_AUTHORISE,
            expectedSubjectId,
            uint64(1),
            uint64(1),
            uint64(0),
            selectedAt,
            dueTick,
            uint8(1),
            uint8(0x0f)
        );
        return abi.encodePacked(headAndIds, actorAndMeta);
    }
}
