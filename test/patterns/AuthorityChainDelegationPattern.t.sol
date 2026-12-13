// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../src/core/AVAEvidenceRegistry.sol";
import {AVADelegatedAccount} from "../../src/extensions/delegation/AVADelegatedAccount.sol";
import {AVADelegationRegistry} from "../../src/extensions/delegation/AVADelegationRegistry.sol";
import {AVAOffchainAnchorExtension} from "../../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {IERC1271} from "../../src/vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";

interface AuthorityChainVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes calldata revertData) external;
}

/// @notice A v1 mandate lets an agent act within a scope. It gives the agent no power to delegate again.
///         This example covers L2 calls, L1 signatures and revocation of both by the principal.
contract AuthorityChainDelegationPatternTest is RequestAllocationFixture {
    AuthorityChainVm private constant vm = AuthorityChainVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.pattern.authority-chain.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.pattern.authority-chain.object.v1");
    bytes32 private constant EVIDENCE_TYPE_ALLOWED = keccak256("ava.pattern.authority-chain.ev.allowed.v1");
    bytes32 private constant EVIDENCE_TYPE_FORBIDDEN = keccak256("ava.pattern.authority-chain.ev.forbidden.v1");
    bytes32 private constant ACTION_ATTEST = keccak256("ava.pattern.authority-chain.action.attest.v1");
    bytes32 private constant ROLE_ANCHOR = keccak256("ava.pattern.authority-chain.role.anchor.v1");

    uint256 private constant PRINCIPAL_OWNER_PK = 0x4101;
    uint256 private constant DELEGATE_A_PK = 0x4202;
    uint256 private constant SUB_DELEGATE_B_PK = 0x4303;
    address private constant ANCHOR_ACTOR = address(0x4401);
    address private constant RELAYER = address(0x4402);

    AVADelegationRegistry private delegation;
    AVADelegatedAccount private principalAccount;
    AVAOffchainAnchorExtension private anchor;

    address private principalOwner;
    address private delegateA;
    address private subDelegateB;
    bytes32 private principalSubjectId;

    function setUp() public {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), OBJECT_TYPE);
        delegation = new AVADelegationRegistry(kernel);
        anchor = new AVAOffchainAnchorExtension(kernel);

        principalOwner = vm.addr(PRINCIPAL_OWNER_PK);
        delegateA = vm.addr(DELEGATE_A_PK);
        subDelegateB = vm.addr(SUB_DELEGATE_B_PK);
        principalAccount = new AVADelegatedAccount(principalOwner, delegation);
        principalSubjectId = keccak256("pattern4.subject.principal");

        identityRegistry.assignSubject(
            address(principalAccount), APP, ROLE_SOURCE, principalSubjectId, "pattern4:principal-account"
        );
        identityRegistry.assignSubject(ANCHOR_ACTOR, APP, ROLE_ANCHOR, _authority(ROLE_ANCHOR), "pattern4:anchor");

        authorityMatrix.setPermission(APP, ROLE_ANCHOR, anchor.ACTION_ANCHOR_OFFCHAIN_BATCH(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, ACTION_ATTEST, true);

        // The application opts into L2 evidence registration and L1 receipt signing.
        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: delegation.SELECTOR_REGISTER_EVIDENCE(),
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 3,
                enabled: true
            })
        );
        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_ATTEST,
                target: address(anchor),
                selector: delegation.SELECTOR_OFFCHAIN_RECEIPT(),
                allowL1: true,
                allowL2: false,
                maxDuration: 4 hours,
                maxUsesCap: 0,
                enabled: true
            })
        );
    }

    function _signEoa(uint256 pk, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _leaf(bytes32 digest) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), digest));
    }

    function _grantL2EvidenceMandate(uint32 maxUses) private returns (uint256) {
        uint64 nowTs = uint64(block.timestamp);
        bytes4 sel = delegation.SELECTOR_REGISTER_EVIDENCE();
        AVADelegationRegistry.MandateInput memory input = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: delegateA,
            target: address(evidenceRegistry),
            selector: sel,
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 2 hours,
            maxUses: maxUses,
            allowOffchainReceipts: false
        });
        requestVm.prank(principalOwner);
        return principalAccount.grantMandate(input);
    }

    function _grantL1ReceiptMandate() private returns (uint256) {
        uint64 nowTs = uint64(block.timestamp);
        bytes4 sel = delegation.SELECTOR_OFFCHAIN_RECEIPT();
        AVADelegationRegistry.MandateInput memory input = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            principalSubjectId: principalSubjectId,
            delegate: delegateA,
            target: address(anchor),
            selector: sel,
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 2 hours,
            maxUses: 0,
            allowOffchainReceipts: true
        });
        requestVm.prank(principalOwner);
        return principalAccount.grantMandate(input);
    }

    function _buildDelegatedL1Envelope(
        uint256 mandateId,
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt
    ) private returns (bytes32 receiptDigest, bytes memory erc1271Sig) {
        receiptDigest = anchor.receiptDigest(receipt);
        bytes32 delegatedDigest = delegation.delegatedL1Digest(address(principalAccount), mandateId, receiptDigest);
        bytes memory delegateSig = _signEoa(DELEGATE_A_PK, delegatedDigest);
        bytes memory payload = abi.encode(
            mandateId,
            address(anchor),
            AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
            abi.encode(receipt),
            delegateSig
        );
        erc1271Sig = abi.encodePacked(delegation.DELEGATED_SIG_MAGIC(), payload);
    }

    function testPrincipalScopedL2DelegationAndL1ERC1271Receipt() public {
        uint256 l2MandateId = _grantL2EvidenceMandate(2);
        uint256 l1MandateId = _grantL1ReceiptMandate();

        // The same L2 mandate accepts one evidence type and rejects another.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: principalSubjectId,
            commitment: keccak256("pattern4.l2.ev.1"),
            evidenceTypeHash: EVIDENCE_TYPE_FORBIDDEN,
            disclosurePolicyId: requestPolicyId,
            authorityId: principalSubjectId,
            uri: "pattern4:l2-ev-forbidden"
        });
        requestVm.prank(delegateA);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, l2MandateId));
        principalAccount.executeDelegated(
            l2MandateId, address(evidenceRegistry), abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn))
        );

        evIn.evidenceTypeHash = EVIDENCE_TYPE_ALLOWED;
        evIn.uri = "pattern4:l2-ev-allowed";
        requestVm.prank(delegateA);
        uint256 evidenceId = abi.decode(
            principalAccount.executeDelegated(
                l2MandateId, address(evidenceRegistry), abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn))
            ),
            (uint256)
        );
        require(evidenceRegistry.getEvidence(evidenceId).registeredBy == address(principalAccount), "attributed to principal");
        require(delegation.getMandate(l2MandateId).usedCount == 1, "quota decremented");

        // Anchor the L1 receipt, then materialise it with the delegated ERC-1271 signature.
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("pattern4.l1.receipt.1"),
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 1 hours),
            nonce: keccak256("pattern4.l1.nonce.1"),
            uri: "pattern4:l1-receipt-1"
        });
        (bytes32 digest, bytes memory erc1271Sig) = _buildDelegatedL1Envelope(l1MandateId, receipt);
        require(
            principalAccount.isValidSignature(digest, erc1271Sig) == IERC1271.isValidSignature.selector,
            "ERC-1271 delegated L1 signature must validate"
        );

        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: _leaf(digest),
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 60),
                batchURI: "pattern4:batch-1"
            })
        );
        requestVm.prank(RELAYER);
        uint256 matId = anchor.materializeAnchoredReceipt(batchId, receipt, new bytes32[](0), erc1271Sig);
        require(anchor.getMaterializedReceipt(matId).signer == address(principalAccount), "materialized under principal");
    }

    function testO1PrincipalEpochRevocationImmediatelyHaltsAllDelegateMandates() public {
        uint256 l2MandateId = _grantL2EvidenceMandate(2);
        uint256 l1MandateId = _grantL1ReceiptMandate();

        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("pattern4.l1.revoked"),
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 1 hours),
            nonce: keccak256("pattern4.l1.nonce.revoked"),
            uri: "pattern4:l1-revoked"
        });
        (bytes32 digest, bytes memory erc1271Sig) = _buildDelegatedL1Envelope(l1MandateId, receipt);
        require(principalAccount.isValidSignature(digest, erc1271Sig) == IERC1271.isValidSignature.selector);

        // One principal epoch change invalidates both mandates.
        requestVm.prank(principalOwner);
        uint64 newEpoch = principalAccount.bumpPrincipalEpoch();
        require(newEpoch == 1, "epoch incremented");
        require(!delegation.isMandateActive(l2MandateId), "L2 mandate must die in O(1)");
        require(!delegation.isMandateActive(l1MandateId), "L1 mandate must die in O(1)");

        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: principalSubjectId,
            commitment: keccak256("pattern4.after-epoch"),
            evidenceTypeHash: EVIDENCE_TYPE_ALLOWED,
            disclosurePolicyId: requestPolicyId,
            authorityId: principalSubjectId,
            uri: "pattern4:after-epoch"
        });
        requestVm.prank(delegateA);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, l2MandateId));
        principalAccount.executeDelegated(
            l2MandateId, address(evidenceRegistry), abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn))
        );

        // ERC-1271 no longer returns the success selector.
        require(
            principalAccount.isValidSignature(digest, erc1271Sig) != IERC1271.isValidSignature.selector,
            "L1 ERC-1271 signature must fail closed after epoch bump"
        );
    }

    /// @notice A narrower scope does not confer authority to issue a child mandate.
    function testSubDelegationBoundaryProvesV1SingleHopLimit() public {
        uint256 parentMandateId = _grantL2EvidenceMandate(3);
        require(delegation.isMandateActive(parentMandateId), "parent mandate must be active");

        uint64 nowTs = uint64(block.timestamp);
        // Keep the scope hash but reduce the lifetime from two hours to 30 minutes and the quota from three to one.
        AVADelegationRegistry.MandateInput memory narrowerChild = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: subDelegateB,
            target: address(evidenceRegistry),
            selector: delegation.SELECTOR_REGISTER_EVIDENCE(),
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 30 minutes,
            maxUses: 1,
            allowOffchainReceipts: false
        });

        // The delegate does not own the principal subject, so it cannot grant a mandate directly.
        requestVm.prank(delegateA);
        requestVm.expectRevert();
        delegation.grantMandate(narrowerChild);

        // The registry excludes itself as a delegation target. Even an administrator cannot allow this route.
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(delegation),
                selector: AVADelegationRegistry.grantMandate.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 1 hours,
                maxUsesCap: 2,
                enabled: true
            })
        );

        // A separate delegated account still does not own the principal subject.
        // A v1 mandate has no parent link from which to derive that authority.
        AVADelegatedAccount delegateAccountA = new AVADelegatedAccount(delegateA, delegation);
        requestVm.prank(delegateA);
        requestVm.expectRevert();
        delegateAccountA.grantMandate(narrowerChild);

        // The proposed second delegate also cannot use the original mandate.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: principalSubjectId,
            commitment: keccak256("pattern4.subdelegate-attempt"),
            evidenceTypeHash: EVIDENCE_TYPE_ALLOWED,
            disclosurePolicyId: requestPolicyId,
            authorityId: principalSubjectId,
            uri: "pattern4:subdelegate-attempt"
        });
        requestVm.prank(subDelegateB);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, subDelegateB, AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );
        principalAccount.executeDelegated(
            parentMandateId, address(evidenceRegistry), abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn))
        );
    }
}
