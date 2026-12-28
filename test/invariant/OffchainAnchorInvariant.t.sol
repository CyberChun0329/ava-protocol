// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVAOffchainAnchorExtension} from "../../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";

interface InvariantSignVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
}

contract OffchainAnchorHandler is RequestAllocationFixture {
    InvariantSignVm private constant signVm =
        InvariantSignVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 private constant APP = keccak256("offchain.invariant.app");
    bytes32 private constant ROLE_ANCHOR = keccak256("offchain.invariant.anchor");
    bytes32 private constant ROLE_REVOKER = keccak256("offchain.invariant.revoker");
    bytes32 private constant ROLE_SIGNER = keccak256("offchain.invariant.signer");
    bytes32 private constant ACTION_ATTEST = keccak256("offchain.invariant.attest");
    bytes32 private constant EVIDENCE_TYPE = keccak256("offchain.invariant.evidence.type");
    uint256 private constant SIGNER_PK = 0xB0B1;
    address private constant ANCHOR_ACTOR = address(0x8801);
    address private constant REVOKER_ACTOR = address(0x8802);
    address private constant RELAYER = address(0x8803);
    uint256 private constant MAX_BATCHES = 6;

    AVAOffchainAnchorExtension private anchor;
    address private signerAddr;

    struct TrackedItem {
        uint256 batchId;
        AVAOffchainAnchorExtension.OffchainReceiptData receipt;
        bytes32 digest;
        bytes32[] proof;
        bytes signature;
        bool revoked;
        uint256 materializedId;
    }

    struct TrackedSignedEvidence {
        AVAEvidenceRegistry.EvidenceRegistrationInput input;
        uint64 deadline;
        bytes32 nonce;
        bytes signature;
        bool usedOrCancelled;
        uint256 evidenceId;
    }

    TrackedItem[] private items;
    TrackedSignedEvidence[] private signedEvidenceItems;
    uint256 private batchCount;
    uint256 private nonce;
    bool private signerPermitted = true;
    bool public invalidSuccess;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("offchain.invariant.obj"));
        anchor = new AVAOffchainAnchorExtension(kernel);
        signerAddr = signVm.addr(SIGNER_PK);
        identityRegistry.assignSubject(ANCHOR_ACTOR, APP, ROLE_ANCHOR, _authority(ROLE_ANCHOR), "test:anchor");
        identityRegistry.assignSubject(REVOKER_ACTOR, APP, ROLE_REVOKER, _authority(ROLE_REVOKER), "test:revoker");
        identityRegistry.assignSubject(signerAddr, APP, ROLE_SIGNER, _authority(ROLE_SIGNER), "test:signer");
        authorityMatrix.setPermission(APP, ROLE_ANCHOR, anchor.ACTION_ANCHOR_OFFCHAIN_BATCH(), true);
        authorityMatrix.setPermission(APP, ROLE_REVOKER, anchor.ACTION_REVOKE_OFFCHAIN_RECEIPT(), true);
        authorityMatrix.setPermission(APP, ROLE_SIGNER, ACTION_ATTEST, true);
        authorityMatrix.setPermission(APP, ROLE_SIGNER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        anchorMultiLeaf(3);
        prepareSignedEvidence();
        prepareSignedEvidence();
    }

    function _leaf(bytes32 d) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), d));
    }

    function _node(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a <= b
            ? keccak256(abi.encodePacked(bytes1(0x02), a, b))
            : keccak256(abi.encodePacked(bytes1(0x02), b, a));
    }

    function _makeReceipt() private returns (AVAOffchainAnchorExtension.OffchainReceiptData memory receipt, bytes32 d, bytes memory sig) {
        bytes32 itemNonce = keccak256(abi.encode("inv.nonce", ++nonce));
        receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SIGNER,
            actionKey: ACTION_ATTEST,
            authorityId: _authority(ROLE_SIGNER),
            signer: signerAddr,
            subjectId: _authority(ROLE_SIGNER),
            commitment: keccak256(abi.encode("inv.commit", nonce)),
            scopeHash: keccak256(abi.encode("inv.scope", nonce)),
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 100 + (nonce % 500)),
            nonce: itemNonce,
            uri: "ava://inv"
        });
        d = anchor.receiptDigest(receipt);
        (uint8 v, bytes32 r, bytes32 s) = signVm.sign(SIGNER_PK, d);
        sig = abi.encodePacked(r, s, v);
    }

    /// @notice Anchors a 2-leaf or 3-leaf Merkle batch (testing real non-empty proofs & odd-leaf promotion).
    function anchorMultiLeaf(uint256 seed) public {
        if (batchCount >= MAX_BATCHES) return;
        bool threeLeaves = (seed % 2) == 1;
        (AVAOffchainAnchorExtension.OffchainReceiptData memory r0, bytes32 d0, bytes memory s0) = _makeReceipt();
        (AVAOffchainAnchorExtension.OffchainReceiptData memory r1, bytes32 d1, bytes memory s1) = _makeReceipt();
        bytes32 l0 = _leaf(d0);
        bytes32 l1 = _leaf(d1);
        bytes32 n01 = _node(l0, l1);

        if (!threeLeaves) {
            requestVm.prank(ANCHOR_ACTOR);
            uint256 batchId = anchor.anchorBatch(
                AVAOffchainAnchorExtension.AnchorBatchInput({
                    appId: APP, workflowKey: REQUEST_WORKFLOW, packageId: requestPackageId,
                    roleKey: ROLE_ANCHOR, authorityId: _authority(ROLE_ANCHOR),
                    batchRoot: n01, leafCount: 2, windowStart: uint64(block.timestamp),
                    windowEnd: uint64(block.timestamp), batchURI: "ava://inv-batch-2"
                })
            );
            ++batchCount;
            bytes32[] memory p0 = new bytes32[](1);
            p0[0] = l1;
            bytes32[] memory p1 = new bytes32[](1);
            p1[0] = l0;
            items.push(TrackedItem(batchId, r0, d0, p0, s0, false, 0));
            items.push(TrackedItem(batchId, r1, d1, p1, s1, false, 0));
        } else {
            (AVAOffchainAnchorExtension.OffchainReceiptData memory r2, bytes32 d2, bytes memory s2) = _makeReceipt();
            bytes32 l2 = _leaf(d2);
            bytes32 root = _node(n01, l2);
            requestVm.prank(ANCHOR_ACTOR);
            uint256 batchId = anchor.anchorBatch(
                AVAOffchainAnchorExtension.AnchorBatchInput({
                    appId: APP, workflowKey: REQUEST_WORKFLOW, packageId: requestPackageId,
                    roleKey: ROLE_ANCHOR, authorityId: _authority(ROLE_ANCHOR),
                    batchRoot: root, leafCount: 3, windowStart: uint64(block.timestamp),
                    windowEnd: uint64(block.timestamp), batchURI: "ava://inv-batch-3"
                })
            );
            ++batchCount;
            bytes32[] memory p0 = new bytes32[](2);
            p0[0] = l1;
            p0[1] = l2;
            bytes32[] memory p1 = new bytes32[](2);
            p1[0] = l0;
            p1[1] = l2;
            bytes32[] memory p2 = new bytes32[](1);
            p2[0] = n01;
            items.push(TrackedItem(batchId, r0, d0, p0, s0, false, 0));
            items.push(TrackedItem(batchId, r1, d1, p1, s1, false, 0));
            items.push(TrackedItem(batchId, r2, d2, p2, s2, false, 0));
        }
    }

    function prepareSignedEvidence() public {
        if (signedEvidenceItems.length >= 12) return;
        bytes32 evNonce = keccak256(abi.encode("inv.ev.nonce", ++nonce));
        uint64 deadline = uint64(block.timestamp + 150 + (nonce % 450));
        AVAEvidenceRegistry.EvidenceRegistrationInput memory input = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP, workflowKey: REQUEST_WORKFLOW, packageId: requestPackageId,
            roleKey: ROLE_SIGNER, subjectId: _authority(ROLE_SIGNER),
            commitment: keccak256(abi.encode("inv.ev.commit", nonce)),
            evidenceTypeHash: EVIDENCE_TYPE, disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SIGNER), uri: "ava://inv-signed-ev"
        });
        bytes32 digest = evidenceRegistry.signedEvidenceDigest(input, signerAddr, deadline, evNonce);
        (uint8 v, bytes32 r, bytes32 s) = signVm.sign(SIGNER_PK, digest);
        signedEvidenceItems.push(
            TrackedSignedEvidence(input, deadline, evNonce, abi.encodePacked(r, s, v), false, 0)
        );
    }

    function materialize(uint256 seed) public {
        if (items.length == 0) return;
        TrackedItem storage item = items[seed % items.length];
        bool wasRevoked = item.revoked;
        bool wasMaterialized = item.materializedId != 0;
        bool wasExpired = item.receipt.expiresAt != 0 && block.timestamp > item.receipt.expiresAt;
        requestVm.prank(RELAYER);
        (bool ok, bytes memory ret) = address(anchor)
            .call(
                abi.encodeCall(
                    AVAOffchainAnchorExtension.materializeAnchoredReceipt,
                    (item.batchId, item.receipt, item.proof, item.signature)
                )
            );
        if (ok) {
            if (wasRevoked || wasMaterialized || !signerPermitted || wasExpired) invalidSuccess = true;
            item.materializedId = abi.decode(ret, (uint256));
        }
    }

    function revoke(uint256 seed, bool byGovernance) public {
        if (items.length == 0) return;
        TrackedItem storage item = items[seed % items.length];
        bool wasMaterialized = item.materializedId != 0;
        bool ok;
        if (byGovernance) {
            requestVm.prank(REVOKER_ACTOR);
            (ok,) = address(anchor)
                .call(
                    abi.encodeCall(
                        AVAOffchainAnchorExtension.revokeOffchainReceipt,
                        (APP, ROLE_REVOKER, _authority(ROLE_REVOKER), item.digest, keccak256(abi.encode("inv.gov.rev", seed)))
                    )
                );
        } else {
            requestVm.prank(signerAddr);
            (ok,) = address(anchor)
                .call(
                    abi.encodeCall(
                        AVAOffchainAnchorExtension.revokeOwnOffchainReceipt,
                        (item.digest, keccak256(abi.encode("inv.self.rev", seed)))
                    )
                );
        }
        if (ok) {
            if (wasMaterialized) invalidSuccess = true;
            item.revoked = true;
        }
    }

    function relaySignedEvidence(uint256 seed) public {
        if (signedEvidenceItems.length == 0) return;
        TrackedSignedEvidence storage ev = signedEvidenceItems[seed % signedEvidenceItems.length];
        bool wasUsed = ev.usedOrCancelled;
        bool wasExpired = block.timestamp > ev.deadline;
        requestVm.prank(RELAYER);
        (bool ok, bytes memory ret) = address(evidenceRegistry)
            .call(
                abi.encodeCall(
                    AVAEvidenceRegistry.registerSignedEvidence,
                    (ev.input, signerAddr, ev.deadline, ev.nonce, ev.signature)
                )
            );
        if (ok) {
            if (wasUsed || !signerPermitted || wasExpired) invalidSuccess = true;
            ev.usedOrCancelled = true;
            ev.evidenceId = abi.decode(ret, (uint256));
        }
    }

    function cancelSignedEvidence(uint256 seed) public {
        if (signedEvidenceItems.length == 0) return;
        TrackedSignedEvidence storage ev = signedEvidenceItems[seed % signedEvidenceItems.length];
        bool wasUsed = ev.usedOrCancelled;
        requestVm.prank(signerAddr);
        (bool ok,) = address(evidenceRegistry)
            .call(abi.encodeCall(AVAEvidenceRegistry.cancelSignedEvidenceNonce, (ev.nonce)));
        if (ok) {
            if (wasUsed) invalidSuccess = true;
            ev.usedOrCancelled = true;
        }
    }

    function togglePermission(bool allowed) public {
        authorityMatrix.setPermission(APP, ROLE_SIGNER, ACTION_ATTEST, allowed);
        authorityMatrix.setPermission(APP, ROLE_SIGNER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, allowed);
        signerPermitted = allowed;
    }

    function warpTime(uint16 delta) public {
        requestVm.warp(block.timestamp + (uint256(delta) % 300) + 1);
    }

    function assertInvariants() external view {
        require(!invalidSuccess, "forbidden offchain or signed-evidence transition succeeded");
        require(anchor.nextBatchId() == batchCount + 1, "batch counter diverged");
        for (uint256 i; i < items.length; ++i) {
            TrackedItem storage item = items[i];
            if (item.materializedId != 0) {
                require(anchor.materializedIdByDigest(item.digest) == item.materializedId, "materialized ID mutated");
                require(!anchor.isReceiptRevoked(APP, signerAddr, item.digest), "materialized receipt became revoked");
                AVAOffchainAnchorExtension.MaterializedReceipt memory rec =
                    anchor.getMaterializedReceipt(item.materializedId);
                require(rec.receiptDigest == item.digest && rec.signer == signerAddr, "materialized fields mutated");
            }
            if (item.revoked) {
                require(anchor.isReceiptRevoked(APP, signerAddr, item.digest), "revocation regressed");
            }
        }
        for (uint256 i; i < signedEvidenceItems.length; ++i) {
            TrackedSignedEvidence storage ev = signedEvidenceItems[i];
            if (ev.usedOrCancelled) {
                require(evidenceRegistry.usedSignedEvidenceNonces(signerAddr, ev.nonce), "nonce usage regressed");
            }
            if (ev.evidenceId != 0) {
                require(evidenceRegistry.getEvidence(ev.evidenceId).registeredBy == signerAddr, "registeredBy mutated");
            }
        }
    }
}

contract OffchainAnchorInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    OffchainAnchorHandler private handler;

    function setUp() public {
        handler = new OffchainAnchorHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](8);
        selectors[0] = OffchainAnchorHandler.anchorMultiLeaf.selector;
        selectors[1] = OffchainAnchorHandler.materialize.selector;
        selectors[2] = OffchainAnchorHandler.revoke.selector;
        selectors[3] = OffchainAnchorHandler.prepareSignedEvidence.selector;
        selectors[4] = OffchainAnchorHandler.relaySignedEvidence.selector;
        selectors[5] = OffchainAnchorHandler.cancelSignedEvidence.selector;
        selectors[6] = OffchainAnchorHandler.togglePermission.selector;
        selectors[7] = OffchainAnchorHandler.warpTime.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantOffchainAnchorRevocationAndImmutability() public view {
        handler.assertInvariants();
    }
}
