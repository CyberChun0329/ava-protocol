// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAOffchainAnchorExtension} from "../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {DeployAVACore} from "../script/DeployAVACore.s.sol";
import {IERC1271} from "../src/vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";

interface SignVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function expectRevert(bytes calldata revertData) external;
}

contract MockERC1271Signer is IERC1271 {
    mapping(bytes32 => bool) public approved;

    function approve(bytes32 digest) external {
        approved[digest] = true;
    }

    function isValidSignature(bytes32 hash, bytes memory) external view returns (bytes4) {
        return approved[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

contract OffchainAnchorAndSignedEvidenceTest is RequestAllocationFixture {
    SignVm private constant signVm = SignVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 private constant APP = keccak256("offchain.anchor.test.app");
    bytes32 private constant ROLE_ANCHOR = keccak256("offchain.role.anchor");
    bytes32 private constant ROLE_REVOKER = keccak256("offchain.role.revoker");
    bytes32 private constant ROLE_SIGNER = keccak256("offchain.role.signer");
    bytes32 private constant ACTION_ATTEST = keccak256("offchain.action.attest");
    bytes32 private constant EVIDENCE_TYPE = keccak256("offchain.evidence.type");
    uint256 private constant SIGNER_PK = 0xA11CE;
    address private constant RELAYER = address(0x9999);
    address private constant ANCHOR_ACTOR = address(0x8881);
    address private constant REVOKER_ACTOR = address(0x8882);

    AVAOffchainAnchorExtension private anchor;
    address private signerAddr;
    MockERC1271Signer private smartSigner;

    function setUp() public {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("offchain.object"));
        anchor = new AVAOffchainAnchorExtension(kernel);
        signerAddr = signVm.addr(SIGNER_PK);
        smartSigner = new MockERC1271Signer();

        identityRegistry.assignSubject(ANCHOR_ACTOR, APP, ROLE_ANCHOR, _authority(ROLE_ANCHOR), "test:anchor");
        identityRegistry.assignSubject(REVOKER_ACTOR, APP, ROLE_REVOKER, _authority(ROLE_REVOKER), "test:revoker");
        identityRegistry.assignSubject(signerAddr, APP, ROLE_SIGNER, _authority(ROLE_SIGNER), "test:eoa-signer");
        identityRegistry.assignSubject(
            address(smartSigner), APP, ROLE_VERIFIER, keccak256("smart.signer.auth"), "test:smart-signer"
        );

        authorityMatrix.setPermission(APP, ROLE_ANCHOR, anchor.ACTION_ANCHOR_OFFCHAIN_BATCH(), true);
        authorityMatrix.setPermission(APP, ROLE_REVOKER, anchor.ACTION_REVOKE_OFFCHAIN_RECEIPT(), true);
        authorityMatrix.setPermission(APP, ROLE_SIGNER, ACTION_ATTEST, true);
        authorityMatrix.setPermission(APP, ROLE_SIGNER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, ACTION_ATTEST, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
    }

    function _leaf(bytes32 digest) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), digest));
    }

    function _node(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a <= b
            ? keccak256(abi.encodePacked(bytes1(0x02), a, b))
            : keccak256(abi.encodePacked(bytes1(0x02), b, a));
    }

    function _signEoa(uint256 pk, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = signVm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _sampleReceipt(address signer, bytes32 roleKey, bytes32 authorityId, bytes32 nonce, uint64 expiresAt)
        private
        view
        returns (AVAOffchainAnchorExtension.OffchainReceiptData memory)
    {
        return AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: roleKey,
            actionKey: ACTION_ATTEST,
            authorityId: authorityId,
            signer: signer,
            subjectId: authorityId,
            commitment: keccak256(abi.encode("commitment", nonce)),
            scopeHash: keccak256(abi.encode("scope", nonce)),
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: expiresAt,
            nonce: nonce,
            uri: "ava://offchain/1"
        });
    }

    function testAnchorVerifyAndPermissionlessMaterializeForEoaAndErc1271() public {
        AVAOffchainAnchorExtension.OffchainReceiptData memory r0 =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("n0"), uint64(block.timestamp + 1 days));
        AVAOffchainAnchorExtension.OffchainReceiptData memory r1 = _sampleReceipt(
            address(smartSigner), ROLE_VERIFIER, keccak256("smart.signer.auth"), keccak256("n1"), 0
        );
        AVAOffchainAnchorExtension.OffchainReceiptData memory r2 =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("n2"), 0);

        bytes32 d0 = anchor.receiptDigest(r0);
        bytes32 d1 = anchor.receiptDigest(r1);
        bytes32 d2 = anchor.receiptDigest(r2);

        bytes memory sig0 = _signEoa(SIGNER_PK, d0);
        smartSigner.approve(d1);
        bytes memory sig1 = hex"01";

        // Carry the third leaf to the next level. The root joins node(leaf0, leaf1) with leaf2.
        bytes32 l0 = _leaf(d0);
        bytes32 l1 = _leaf(d1);
        bytes32 l2 = _leaf(d2);
        bytes32 n01 = _node(l0, l1);
        bytes32 root = _node(n01, l2);

        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: root,
                leafCount: 3,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/1"
            })
        );
        require(batchId == 1, "first batchId");

        // A root is unique within an application and workflow.
        requestVm.prank(ANCHOR_ACTOR);
        requestVm.expectRevert();
        anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: root,
                leafCount: 3,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/dup"
            })
        );

        // An unrelated relayer can present the signed EOA receipt.
        bytes32[] memory proof0 = new bytes32[](2);
        proof0[0] = l1;
        proof0[1] = l2;
        requestVm.prank(RELAYER);
        uint256 mat0 = anchor.materializeAnchoredReceipt(batchId, r0, proof0, sig0);
        AVAOffchainAnchorExtension.MaterializedReceipt memory rec0 = anchor.getMaterializedReceipt(mat0);
        require(rec0.receiptDigest == d0 && rec0.signer == signerAddr && rec0.materializedBy == RELAYER, "mat0 fields");

        // The same digest cannot produce a second record.
        requestVm.prank(RELAYER);
        requestVm.expectRevert();
        anchor.materializeAnchoredReceipt(batchId, r0, proof0, sig0);

        // After registration, neither the signer nor the application revoker can revoke this digest.
        requestVm.prank(signerAddr);
        requestVm.expectRevert();
        anchor.revokeOwnOffchainReceipt(d0, keccak256("too-late"));
        requestVm.prank(REVOKER_ACTOR);
        requestVm.expectRevert();
        anchor.revokeOffchainReceipt(APP, ROLE_REVOKER, _authority(ROLE_REVOKER), d0, keccak256("too-late-gov"));

        // The same relayer can present a smart wallet receipt through ERC-1271.
        bytes32[] memory proof1 = new bytes32[](2);
        proof1[0] = l0;
        proof1[1] = l2;
        requestVm.prank(RELAYER);
        uint256 mat1 = anchor.materializeAnchoredReceipt(batchId, r1, proof1, sig1);
        require(anchor.getMaterializedReceipt(mat1).signer == address(smartSigner), "mat1 smart signer");
    }

    function testRevocationExpiryAndCurrentAuthorityEnforcement() public {
        uint64 expiry = uint64(block.timestamp + 100);
        AVAOffchainAnchorExtension.OffchainReceiptData memory r0 =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("rev0"), expiry);
        AVAOffchainAnchorExtension.OffchainReceiptData memory r1 =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("rev1"), expiry);
        bytes32 d0 = anchor.receiptDigest(r0);
        bytes32 d1 = anchor.receiptDigest(r1);
        bytes memory sig0 = _signEoa(SIGNER_PK, d0);
        bytes memory sig1 = _signEoa(SIGNER_PK, d1);

        bytes32 l0 = _leaf(d0);
        bytes32 l1 = _leaf(d1);
        bytes32 root = _node(l0, l1);

        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: root,
                leafCount: 2,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp),
                batchURI: "ava://batch/rev"
            })
        );

        bytes32[] memory proof0 = new bytes32[](1);
        proof0[0] = l1;
        bytes32[] memory proof1 = new bytes32[](1);
        proof1[0] = l0;

        // The signer can prevent registration by revoking the receipt first.
        requestVm.prank(signerAddr);
        anchor.revokeOwnOffchainReceipt(d0, keccak256("compromised"));
        require(anchor.isReceiptRevoked(APP, signerAddr, d0), "self-revoked");
        requestVm.expectRevert();
        anchor.materializeAnchoredReceipt(batchId, r0, proof0, sig0);

        // Revocation under another application leaves this receipt usable.
        bytes32 otherApp = keccak256("offchain.other.app");
        applicationRegistry.registerApplication(
            otherApp, keccak256("other.app"), keccak256("other.authority"), address(this), "test:other-app"
        );
        identityRegistry.assignSubject(REVOKER_ACTOR, otherApp, ROLE_REVOKER, keccak256("other.revoker"), "test:other-rev");
        authorityMatrix.setPermission(otherApp, ROLE_REVOKER, anchor.ACTION_REVOKE_OFFCHAIN_RECEIPT(), true);
        requestVm.prank(REVOKER_ACTOR);
        anchor.revokeOffchainReceipt(otherApp, ROLE_REVOKER, keccak256("other.revoker"), d1, keccak256("cross-app"));
        require(!anchor.isReceiptRevoked(APP, signerAddr, d1), "other app cannot revoke APP receipt");
        require(anchor.verifyAnchoredReceipt(batchId, r1, proof1, sig1) == d1, "APP receipt unaffected by other app");

        // The signer still needs permission when the receipt becomes a Core record.
        authorityMatrix.setPermission(APP, ROLE_SIGNER, ACTION_ATTEST, false);
        requestVm.expectRevert();
        anchor.materializeAnchoredReceipt(batchId, r1, proof1, sig1);

        // Restoring permission works only until the receipt expires.
        authorityMatrix.setPermission(APP, ROLE_SIGNER, ACTION_ATTEST, true);
        require(anchor.verifyAnchoredReceipt(batchId, r1, proof1, sig1) == d1, "restored authority verifies");
        requestVm.warp(expiry + 1);
        requestVm.expectRevert();
        anchor.verifyAnchoredReceipt(batchId, r1, proof1, sig1);
    }

    function testRegisterSignedEvidenceEnablesThirdPartyMaterializationAndEnforcesNonceAndAuthority() public {
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SIGNER,
            subjectId: _authority(ROLE_SIGNER),
            commitment: keccak256("signed.ev.commitment"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SIGNER),
            uri: "ava://signed-evidence/1"
        });
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 nonce = keccak256("signed.ev.nonce.1");
        bytes32 digest = evidenceRegistry.signedEvidenceDigest(input, signerAddr, deadline, nonce);
        bytes memory sig = _signEoa(SIGNER_PK, digest);

        // The relayer submits the signed evidence. Core assigns the evidence ID.
        requestVm.prank(RELAYER);
        uint256 evidenceId = evidenceRegistry.registerSignedEvidence(input, signerAddr, deadline, nonce, sig);
        AVACoreTypes.EvidenceRecord memory record = evidenceRegistry.getEvidence(evidenceId);
        require(record.registeredBy == signerAddr && record.commitment == input.commitment, "registeredBy must be signer");
        require(evidenceRegistry.isEvidenceAvailableForPackage(evidenceId, requestPackageId), "official evidence usable");

        // The first registration consumed the nonce.
        requestVm.prank(RELAYER);
        requestVm.expectRevert();
        evidenceRegistry.registerSignedEvidence(input, signerAddr, deadline, nonce, sig);

        // A cancelled nonce also prevents relay.
        bytes32 nonce2 = keccak256("signed.ev.nonce.2");
        bytes32 digest2 = evidenceRegistry.signedEvidenceDigest(input, signerAddr, deadline, nonce2);
        bytes memory sig2 = _signEoa(SIGNER_PK, digest2);
        requestVm.prank(signerAddr);
        evidenceRegistry.cancelSignedEvidenceNonce(nonce2);
        requestVm.prank(RELAYER);
        requestVm.expectRevert();
        evidenceRegistry.registerSignedEvidence(input, signerAddr, deadline, nonce2, sig2);

        // Even an unexpired signature needs current authority at relay time.
        bytes32 nonce3 = keccak256("signed.ev.nonce.3");
        bytes32 digest3 = evidenceRegistry.signedEvidenceDigest(input, signerAddr, deadline, nonce3);
        bytes memory sig3 = _signEoa(SIGNER_PK, digest3);
        authorityMatrix.setPermission(APP, ROLE_SIGNER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, false);
        requestVm.prank(RELAYER);
        requestVm.expectRevert();
        evidenceRegistry.registerSignedEvidence(input, signerAddr, deadline, nonce3, sig3);
        authorityMatrix.setPermission(APP, ROLE_SIGNER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);

        // An ERC-1271 wallet can sign through the same entry point.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory smartInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_VERIFIER,
            subjectId: keccak256("smart.signer.auth"),
            commitment: keccak256("signed.ev.smart.commitment"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: keccak256("smart.signer.auth"),
            uri: "ava://signed-evidence/smart"
        });
        bytes32 smartNonce = keccak256("signed.ev.smart.nonce");
        bytes32 smartDigest =
            evidenceRegistry.signedEvidenceDigest(smartInput, address(smartSigner), deadline, smartNonce);
        smartSigner.approve(smartDigest);
        requestVm.prank(RELAYER);
        uint256 smartEvId =
            evidenceRegistry.registerSignedEvidence(smartInput, address(smartSigner), deadline, smartNonce, hex"01");
        require(evidenceRegistry.getEvidence(smartEvId).registeredBy == address(smartSigner), "smart wallet signer");
    }

    function testGasSavingsBatchAnchorOf20ReceiptsVs20DirectOnchainEvidenceWrites() public {
        uint256 count = 20;
        uint256 g0 = gasleft();
        for (uint256 i; i < count; ++i) {
            requestVm.prank(signerAddr);
            evidenceRegistry.registerEvidence(
                AVAEvidenceRegistry.EvidenceRegistrationInput({
                    appId: APP,
                    workflowKey: REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    roleKey: ROLE_SIGNER,
                    subjectId: _authority(ROLE_SIGNER),
                    commitment: keccak256(abi.encode("direct.ev", i)),
                    evidenceTypeHash: EVIDENCE_TYPE,
                    disclosurePolicyId: requestPolicyId,
                    authorityId: _authority(ROLE_SIGNER),
                    uri: "ava://direct-ev"
                })
            );
        }
        uint256 directGas = g0 - gasleft();

        uint256 g1 = gasleft();
        requestVm.prank(ANCHOR_ACTOR);
        anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: keccak256("merkle.root.20.receipts"),
                leafCount: uint32(count),
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 300),
                batchURI: "ava://batch/20"
            })
        );
        uint256 anchorGas = g1 - gasleft();
        // The budget for anchoring twenty receipts is one tenth of the gas for registering them individually.
        require(anchorGas * 10 < directGas, "batch anchor must achieve >90% gas savings vs 20 direct writes");
    }

    function testRegisterSignedEvidenceBatchAndRuntimeHeadroom() public {
        require(address(evidenceRegistry).code.length <= 24_576 - 1_024, "evidenceRegistry runtime lacks 1 KiB");
        // Recompute both domain separators from their ERC-5267 fields.
        {
            (
                bytes1 fields,
                string memory name,
                string memory version,
                uint256 chainId,
                address verifyingContract,
                bytes32 salt,
                uint256[] memory exts
            ) = evidenceRegistry.eip712Domain();
            require(
                fields == hex"0f" && keccak256(bytes(name)) == keccak256("AVA Evidence Registry")
                    && keccak256(bytes(version)) == keccak256("1") && chainId == block.chainid
                    && verifyingContract == address(evidenceRegistry) && salt == bytes32(0) && exts.length == 0,
                "evidence eip712Domain"
            );
            bytes32 recomputed = keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                    keccak256(bytes(name)),
                    keccak256(bytes(version)),
                    chainId,
                    verifyingContract
                )
            );
            require(recomputed == evidenceRegistry.domainSeparator(), "evidence domainSeparator parity");
        }
        {
            (
                bytes1 fields,
                string memory name,
                string memory version,
                uint256 chainId,
                address verifyingContract,
                bytes32 salt,
                uint256[] memory exts
            ) = anchor.eip712Domain();
            require(
                fields == hex"0f" && keccak256(bytes(name)) == keccak256("AVA Offchain Receipt")
                    && keccak256(bytes(version)) == keccak256("1") && chainId == block.chainid
                    && verifyingContract == address(anchor) && salt == bytes32(0) && exts.length == 0,
                "anchor eip712Domain"
            );
            bytes32 recomputed = keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                    keccak256(bytes(name)),
                    keccak256(bytes(version)),
                    chainId,
                    verifyingContract
                )
            );
            require(recomputed == anchor.domainSeparator(), "anchor domainSeparator parity");
        }
        uint64 deadline = uint64(block.timestamp + 1 hours);
        AVAEvidenceRegistry.SignedEvidenceRegistrationItem[] memory items =
            new AVAEvidenceRegistry.SignedEvidenceRegistrationItem[](3);
        for (uint256 i; i < 3; ++i) {
            AVAEvidenceRegistry.EvidenceRegistrationInput memory input = AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SIGNER,
                subjectId: _authority(ROLE_SIGNER),
                commitment: keccak256(abi.encode("batch.signed.ev", i)),
                evidenceTypeHash: EVIDENCE_TYPE,
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_SIGNER),
                uri: "ava://batch-signed-evidence"
            });
            bytes32 nonce = keccak256(abi.encode("batch.signed.nonce", i));
            bytes32 digest = evidenceRegistry.signedEvidenceDigest(input, signerAddr, deadline, nonce);
            items[i] = AVAEvidenceRegistry.SignedEvidenceRegistrationItem({
                input: input, signer: signerAddr, deadline: deadline, nonce: nonce, signature: _signEoa(SIGNER_PK, digest)
            });
        }

        requestVm.prank(RELAYER);
        uint256[] memory ids = evidenceRegistry.registerSignedEvidenceBatch(items);
        require(ids.length == 3 && ids[0] > 0 && ids[1] == ids[0] + 1 && ids[2] == ids[1] + 1, "batch ids");
        for (uint256 i; i < 3; ++i) {
            require(evidenceRegistry.getEvidence(ids[i]).registeredBy == signerAddr, "batch signer");
        }

        // Replaying the batch would reuse a nonce.
        requestVm.prank(RELAYER);
        requestVm.expectRevert();
        evidenceRegistry.registerSignedEvidenceBatch(items);

        AVAEvidenceRegistry.SignedEvidenceRegistrationItem[] memory emptyItems =
            new AVAEvidenceRegistry.SignedEvidenceRegistrationItem[](0);
        requestVm.expectRevert();
        evidenceRegistry.registerSignedEvidenceBatch(emptyItems);
    }

    function testDeployAVACoreMultiChainAndDeterministicGuardrails() public {
        DeployAVACore deployer = new DeployAVACore();
        // Reject a deployment for another chain.
        requestVm.expectRevert();
        deployer.runOnChain(address(this), 84532);

        // Deterministic deployment needs a nonzero salt.
        requestVm.expectRevert();
        deployer.runDeterministic(address(this), address(0xBEEF), bytes32(0), block.chainid);

        // The bootstrap administrator transfers control to the target administrator after CREATE2 deployment.
        address bootstrapAdmin = address(0xB007);
        address targetAdmin = address(0xBEEF);
        DeployAVACore.DeterministicDeployment memory det =
            deployer.runDeterministic(bootstrapAdmin, targetAdmin, keccak256("ava.v1.det.test"), block.chainid);
        require(address(det.core.applications) != address(0), "applications deployed");
        require(address(det.offchainAnchor) != address(0), "offchainAnchor deployed");
        require(det.core.applications.ADMIN() == bootstrapAdmin, "bootstrap admin set");
        require(det.core.applications.pendingAdmin() == targetAdmin, "target admin proposed");
    }

    function testUnauthorizedContractSignerDoesNotInvokeErc1271Staticcall() public {
        MockERC1271Signer unauthAnchorSigner = new MockERC1271Signer();
        MockERC1271Signer unauthEvidenceSigner = new MockERC1271Signer();

        // Check permission before asking an ERC-1271 wallet to verify an anchored receipt.
        AVAOffchainAnchorExtension.OffchainReceiptData memory rUnauth = _sampleReceipt(
            address(unauthAnchorSigner), ROLE_VERIFIER, keccak256("unauth.contract.auth"), keccak256("n-unauth"), 0
        );
        bytes32 dUnauth = anchor.receiptDigest(rUnauth);
        bytes32 root = _leaf(dUnauth);
        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: root,
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/unauth"
            })
        );
        bytes32[] memory emptyProof = new bytes32[](0);
        signVm.expectCall(address(unauthAnchorSigner), abi.encodeWithSelector(IERC1271.isValidSignature.selector), 0);
        requestVm.expectRevert();
        anchor.verifyAnchoredReceipt(batchId, rUnauth, emptyProof, hex"01");

        // Signed evidence registration checks permission before the wallet call as well.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_VERIFIER,
            subjectId: keccak256("unauth.contract.auth"),
            commitment: keccak256("unauth.ev"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: keccak256("unauth.contract.auth"),
            uri: "ava://unauth-ev"
        });
        signVm.expectCall(address(unauthEvidenceSigner), abi.encodeWithSelector(IERC1271.isValidSignature.selector), 0);
        requestVm.prank(RELAYER);
        requestVm.expectRevert();
        evidenceRegistry.registerSignedEvidence(
            evIn, address(unauthEvidenceSigner), uint64(block.timestamp + 1 hours), keccak256("unauth.nonce"), hex"01"
        );
    }

    function testPackageModuleIdentityDriftBlocksVerifyAndMaterialize() public {
        AVAOffchainAnchorExtension.OffchainReceiptData memory r0 = _sampleReceipt(
            signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("drift-n0"), uint64(block.timestamp + 1 days)
        );
        bytes32 d0 = anchor.receiptDigest(r0);
        bytes memory sig0 = _signEoa(SIGNER_PK, d0);
        bytes32 root = _leaf(d0);

        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: root,
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/drift"
            })
        );

        bytes32[] memory emptyProof = new bytes32[](0);
        require(anchor.verifyAnchoredReceipt(batchId, r0, emptyProof, sig0) == d0, "valid before drift");

        address appModule = packageRegistry.getModule(requestPackageId, AVACapabilityKeys.APPLICATION);
        PermissiveApplicationModule drifted = new PermissiveApplicationModule(keccak256("offchain.drifted.app"));
        requestVm.etch(appModule, address(drifted).code);

        requestVm.expectRevert();
        anchor.verifyAnchoredReceipt(batchId, r0, emptyProof, sig0);

        requestVm.prank(RELAYER);
        requestVm.expectRevert();
        anchor.materializeAnchoredReceipt(batchId, r0, emptyProof, sig0);
        require(anchor.materializedIdByDigest(d0) == 0, "drifted package materialized receipt");
    }

    function testVerifyAnchoredReceiptEnforcesMerkleProofDepthBoundsAndSelfMaterialization() public {
        uint64 expiry = uint64(block.timestamp + 1 days);
        AVAOffchainAnchorExtension.OffchainReceiptData memory r0 =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("depth-0"), expiry);
        AVAOffchainAnchorExtension.OffchainReceiptData memory r1 =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("depth-1"), expiry);
        AVAOffchainAnchorExtension.OffchainReceiptData memory r2 =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("depth-2"), expiry);
        bytes32 d0 = anchor.receiptDigest(r0);
        bytes32 d1 = anchor.receiptDigest(r1);
        bytes32 d2 = anchor.receiptDigest(r2);
        bytes memory sig0 = _signEoa(SIGNER_PK, d0);
        bytes memory sig2 = _signEoa(SIGNER_PK, d2);

        bytes32 l0 = _leaf(d0);
        bytes32 l1 = _leaf(d1);
        bytes32 l2 = _leaf(d2);

        // 1-leaf batch: crafted 1-element proof must be rejected even if root matches _node(l0, l1).
        bytes32 forgedDepth1Root = _node(l0, l1);
        requestVm.prank(ANCHOR_ACTOR);
        uint256 singleLeafBatch = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: forgedDepth1Root,
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/single-leaf-forged"
            })
        );
        bytes32[] memory oneElem = new bytes32[](1);
        oneElem[0] = l1;
        requestVm.expectRevert();
        anchor.verifyAnchoredReceipt(singleLeafBatch, r0, oneElem, sig0);

        // 3-leaf batch (max depth ceil(log2(3)) == 2): rejects empty proof and 3-element proof, accepts 1 and 2.
        bytes32 extraSibling = keccak256("extra.sibling");
        bytes32 forgedDepth3Root = _node(_node(_node(l0, l1), l2), extraSibling);
        requestVm.prank(ANCHOR_ACTOR);
        uint256 forgedThreeBatch = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: forgedDepth3Root,
                leafCount: 3,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/three-leaf-forged"
            })
        );
        bytes32[] memory threeElems = new bytes32[](3);
        threeElems[0] = l1;
        threeElems[1] = l2;
        threeElems[2] = extraSibling;
        requestVm.expectRevert();
        anchor.verifyAnchoredReceipt(forgedThreeBatch, r0, threeElems, sig0);

        bytes32[] memory emptyProof = new bytes32[](0);
        requestVm.prank(ANCHOR_ACTOR);
        uint256 validThreeBatch = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: _node(_node(l0, l1), l2),
                leafCount: 3,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/three-leaf-valid"
            })
        );
        requestVm.expectRevert();
        anchor.verifyAnchoredReceipt(validThreeBatch, r0, emptyProof, sig0);

        // Leaf 2 (depth 1) and leaf 0 (depth 2) verify; self-materialization preserves packed slot readback.
        bytes32[] memory depth1Proof = new bytes32[](1);
        depth1Proof[0] = _node(l0, l1);
        requestVm.prank(signerAddr);
        uint256 matId = anchor.materializeAnchoredReceipt(validThreeBatch, r2, depth1Proof, sig2);
        AVAOffchainAnchorExtension.MaterializedReceipt memory rec = anchor.getMaterializedReceipt(matId);
        require(
            rec.batchId == validThreeBatch && rec.expiresAt == expiry && rec.materializedAt == block.timestamp
                && rec.materializedBy == signerAddr && rec.receiptDigest == d2,
            "self-materialized receipt fields mismatch"
        );
    }

    function testVerifyAnchoredReceiptEnforcesBatchTimeWindowBounds() public {
        requestVm.warp(2_000);
        uint64 winStart = 1_000;
        uint64 winEnd = 1_060;

        AVAOffchainAnchorExtension.OffchainReceiptData memory rEarly =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("win-early"), 0);
        rEarly.issuedAt = winStart - 1;

        AVAOffchainAnchorExtension.OffchainReceiptData memory rStart =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("win-start"), 0);
        rStart.issuedAt = winStart;

        AVAOffchainAnchorExtension.OffchainReceiptData memory rEnd =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("win-end"), 0);
        rEnd.issuedAt = winEnd;

        AVAOffchainAnchorExtension.OffchainReceiptData memory rLate =
            _sampleReceipt(signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("win-late"), 0);
        rLate.issuedAt = winEnd + 1;

        bytes32 dEarly = anchor.receiptDigest(rEarly);
        bytes32 dStart = anchor.receiptDigest(rStart);
        bytes32 dEnd = anchor.receiptDigest(rEnd);
        bytes32 dLate = anchor.receiptDigest(rLate);

        bytes32 l0 = _leaf(dEarly);
        bytes32 l1 = _leaf(dStart);
        bytes32 l2 = _leaf(dEnd);
        bytes32 l3 = _leaf(dLate);
        bytes32 n01 = _node(l0, l1);
        bytes32 n23 = _node(l2, l3);
        bytes32 root = _node(n01, n23);

        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: root,
                leafCount: 4,
                windowStart: winStart,
                windowEnd: winEnd,
                batchURI: "ava://batch/window-bounds"
            })
        );

        bytes32[] memory proofEarly = new bytes32[](2);
        proofEarly[0] = l1;
        proofEarly[1] = n23;
        signVm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, batchId));
        anchor.verifyAnchoredReceipt(batchId, rEarly, proofEarly, _signEoa(SIGNER_PK, dEarly));

        bytes32[] memory proofStart = new bytes32[](2);
        proofStart[0] = l0;
        proofStart[1] = n23;
        require(
            anchor.verifyAnchoredReceipt(batchId, rStart, proofStart, _signEoa(SIGNER_PK, dStart)) == dStart,
            "issuedAt == windowStart must verify"
        );

        bytes32[] memory proofEnd = new bytes32[](2);
        proofEnd[0] = l3;
        proofEnd[1] = n01;
        require(
            anchor.verifyAnchoredReceipt(batchId, rEnd, proofEnd, _signEoa(SIGNER_PK, dEnd)) == dEnd,
            "issuedAt == windowEnd must verify"
        );

        bytes32[] memory proofLate = new bytes32[](2);
        proofLate[0] = l2;
        proofLate[1] = n01;
        signVm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, batchId));
        anchor.verifyAnchoredReceipt(batchId, rLate, proofLate, _signEoa(SIGNER_PK, dLate));
    }

    function testSignedEvidenceSupportsCompact2098RejectsMalleableSAndHandlesErc1271Fallback() public {
        uint64 deadline = uint64(block.timestamp + 1 hours);
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SIGNER,
            subjectId: _authority(ROLE_SIGNER),
            commitment: keccak256("signed.ev.compact.commitment"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SIGNER),
            uri: "ava://signed-evidence/compact"
        });

        // 1. 64-byte EIP-2098 compact signature succeeds.
        bytes32 nonceCompact = keccak256("signed.ev.nonce.compact");
        bytes32 digestCompact = evidenceRegistry.signedEvidenceDigest(input, signerAddr, deadline, nonceCompact);
        (uint8 v, bytes32 r, bytes32 s) = signVm.sign(SIGNER_PK, digestCompact);
        bytes32 vs = bytes32((uint256(v - 27) << 255) | uint256(s));
        bytes memory compactSig = abi.encodePacked(r, vs);
        require(compactSig.length == 64, "expected 64-byte EIP-2098 sig");
        requestVm.prank(RELAYER);
        uint256 compactId =
            evidenceRegistry.registerSignedEvidence(input, signerAddr, deadline, nonceCompact, compactSig);
        require(evidenceRegistry.getEvidence(compactId).registeredBy == signerAddr, "compact sig registeredBy");

        // 2. Malleable high-s 65-byte signature is rejected.
        bytes32 nonceHighS = keccak256("signed.ev.nonce.high-s");
        bytes32 digestHighS = evidenceRegistry.signedEvidenceDigest(input, signerAddr, deadline, nonceHighS);
        (uint8 v2, bytes32 r2, bytes32 s2) = signVm.sign(SIGNER_PK, digestHighS);
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 malleableS = bytes32(secp256k1n - uint256(s2));
        uint8 flippedV = v2 == 27 ? 28 : 27;
        bytes memory highSSig = abi.encodePacked(r2, malleableS, flippedV);
        requestVm.prank(RELAYER);
        signVm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, signerAddr, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        evidenceRegistry.registerSignedEvidence(input, signerAddr, deadline, nonceHighS, highSSig);

        // 3. Invalid v (0/1) is rejected.
        bytes memory badVSig = abi.encodePacked(r2, s2, uint8(v2 - 27));
        requestVm.prank(RELAYER);
        signVm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, signerAddr, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        evidenceRegistry.registerSignedEvidence(input, signerAddr, deadline, nonceHighS, badVSig);

        // 4. ERC-1271 wallet with 65-byte EOA-shaped signature falls through to ERC-1271 and succeeds when approved.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory smartInput = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_VERIFIER,
            subjectId: keccak256("smart.signer.auth"),
            commitment: keccak256("signed.ev.smart.65.commitment"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: keccak256("smart.signer.auth"),
            uri: "ava://signed-evidence/smart-65"
        });
        bytes32 smartNonce = keccak256("signed.ev.smart.65.nonce");
        bytes32 smartDigest =
            evidenceRegistry.signedEvidenceDigest(smartInput, address(smartSigner), deadline, smartNonce);
        bytes memory eoaShaped = _signEoa(SIGNER_PK, smartDigest);
        // Unapproved -> rejected.
        requestVm.prank(RELAYER);
        signVm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, address(smartSigner), AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );
        evidenceRegistry.registerSignedEvidence(smartInput, address(smartSigner), deadline, smartNonce, eoaShaped);
        // Approved -> succeeds even with 65-byte signature.
        smartSigner.approve(smartDigest);
        requestVm.prank(RELAYER);
        uint256 smartEvId =
            evidenceRegistry.registerSignedEvidence(smartInput, address(smartSigner), deadline, smartNonce, eoaShaped);
        require(evidenceRegistry.getEvidence(smartEvId).registeredBy == address(smartSigner), "smart 65-byte sig");
    }

    function testCompactEip2098AndMalleabilityParityForOffchainAnchor() public {
        AVAOffchainAnchorExtension.OffchainReceiptData memory r = _sampleReceipt(
            signerAddr, ROLE_SIGNER, _authority(ROLE_SIGNER), keccak256("anchor.compact.1"), uint64(block.timestamp + 1 days)
        );
        bytes32 d = anchor.receiptDigest(r);
        bytes32 root = _leaf(d);

        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: root,
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "ava://batch/compact"
            })
        );

        (uint8 v, bytes32 rv, bytes32 s) = signVm.sign(SIGNER_PK, d);
        bytes memory compactSig = abi.encodePacked(rv, bytes32((uint256(v - 27) << 255) | uint256(s)));
        bytes32[] memory emptyProof = new bytes32[](0);

        require(anchor.verifyAnchoredReceipt(batchId, r, emptyProof, compactSig) == d, "compact anchor verify");

        // High-s malleable 65-byte signature must fail.
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory highSSig = abi.encodePacked(rv, bytes32(secp256k1n - uint256(s)), uint8(v == 27 ? 28 : 27));
        signVm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, signerAddr, ACTION_ATTEST));
        anchor.verifyAnchoredReceipt(batchId, r, emptyProof, highSSig);

        // Bad v (0/1) 65-byte signature must fail.
        bytes memory badVSig = abi.encodePacked(rv, s, uint8(v - 27));
        signVm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, signerAddr, ACTION_ATTEST));
        anchor.verifyAnchoredReceipt(batchId, r, emptyProof, badVSig);

        requestVm.prank(RELAYER);
        uint256 matId = anchor.materializeAnchoredReceipt(batchId, r, emptyProof, compactSig);
        require(anchor.getMaterializedReceipt(matId).signer == signerAddr, "compact anchor materialize");
    }
}
