// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {SignatureChecker} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";

/// @notice Anchor a batch of signed receipts and record individual receipts on demand.
/// @dev Verification and materialisation check current authority and revocation.
contract AVAOffchainAnchorExtension is RuleModuleIdentity {
    enum ReceiptKind {
        None,
        Evidence,
        Recognition,
        Attestation
    }

    struct AnchorBatchInput {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 batchRoot;
        uint32 leafCount;
        uint64 windowStart;
        uint64 windowEnd;
        string batchURI;
    }

    struct AnchoredBatch {
        uint256 id;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 batchRoot;
        bytes32 authorityId;
        address anchoredBy;
        uint32 leafCount;
        uint64 windowStart;
        uint64 windowEnd;
        uint64 anchoredAt;
        string batchURI;
    }

    struct OffchainReceiptData {
        ReceiptKind kind;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 authorityId;
        address signer;
        bytes32 subjectId;
        bytes32 commitment;
        bytes32 scopeHash;
        bytes32 parentReceiptHash;
        uint64 issuedAt;
        uint64 expiresAt;
        bytes32 nonce;
        string uri;
    }

    struct MaterializedReceipt {
        uint256 id;
        uint256 batchId;
        bytes32 receiptDigest;
        ReceiptKind kind;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 authorityId;
        address signer;
        bytes32 subjectId;
        bytes32 commitment;
        bytes32 scopeHash;
        bytes32 parentReceiptHash;
        uint64 issuedAt;
        uint64 expiresAt;
        address materializedBy;
        uint64 materializedAt;
        string uri;
    }

    bytes32 public constant ACTION_ANCHOR_OFFCHAIN_BATCH = keccak256("ava.extension.offchain.anchor-batch.v1");
    bytes32 public constant ACTION_REVOKE_OFFCHAIN_RECEIPT = keccak256("ava.extension.offchain.revoke-receipt.v1");

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("AVA Offchain Receipt");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 private constant OFFCHAIN_RECEIPT_TYPEHASH = keccak256(
        "OffchainReceipt(uint8 kind,bytes32 appId,bytes32 workflowKey,uint256 packageId,bytes32 roleKey,bytes32 actionKey,bytes32 authorityId,address signer,bytes32 subjectId,bytes32 commitment,bytes32 scopeHash,bytes32 parentReceiptHash,uint64 issuedAt,uint64 expiresAt,bytes32 nonce,string uri)"
    );

    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
    }

    struct StoredAnchoredBatch {
        // Packed writes in anchorBatch depend on this slot/bit layout.
        bytes32 batchRoot;
        bytes32 authorityId;
        address anchoredBy;
        uint32 leafCount;
        uint64 windowStart;
        uint64 windowEnd;
        uint64 anchoredAt;
        uint64 packageId;
        string batchURI;
    }

    struct StoredMaterializedReceipt {
        // Packed writes in materializeAnchoredReceipt depend on this slot/bit layout.
        bytes32 receiptDigest;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 authorityId;
        bytes32 subjectId;
        bytes32 commitment;
        bytes32 scopeHash;
        bytes32 parentReceiptHash;
        address signer;
        ReceiptKind kind;
        uint64 issuedAt;
        bool subjectEqualsAuthority;
        bool authorityEqualsBatch;
        bool materializedBySigner;
        uint64 batchId;
        uint64 expiresAt;
        uint64 materializedAt;
        // Omit this address when the signer submitted the receipt.
        address materializedBy;
        string uri;
    }

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAAuthorityMatrix private immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry private immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry private immutable RULE_PACKAGE_REGISTRY;
    bytes32 private immutable MODULE_CONFIG_HASH;
    uint256 private immutable INITIAL_CHAIN_ID;
    bytes32 private immutable INITIAL_DOMAIN_SEPARATOR;

    mapping(uint256 => StoredAnchoredBatch) private batches;
    mapping(uint256 => PackageScope) private packageScopes;
    mapping(bytes32 => uint256) public batchIdByRootKey;
    mapping(uint256 => StoredMaterializedReceipt) private materializedReceipts;
    mapping(bytes32 => uint256) public materializedIdByDigest;
    mapping(bytes32 => mapping(bytes32 => bool)) public revokedByApp;
    mapping(address => mapping(bytes32 => bool)) public revokedBySigner;
    uint256 public nextBatchId = 1;
    uint256 public nextMaterializedId = 1;

    event OffchainBatchAnchored(
        uint256 indexed batchId,
        bytes32 indexed appId,
        bytes32 indexed workflowKey,
        uint256 packageId,
        bytes32 batchRoot,
        uint32 leafCount,
        address anchoredBy
    );
    event OffchainReceiptMaterialized(
        uint256 indexed materializedId,
        uint256 indexed batchId,
        bytes32 indexed appId,
        bytes32 receiptDigest,
        address signer,
        address materializedBy
    );
    event OffchainReceiptRevoked(
        bytes32 indexed appId, bytes32 indexed receiptDigest, address indexed actor, bytes32 reasonHash
    );

    constructor(AVAGovernanceKernel host) {
        if (!AVACoreTypes.hasContractCode(address(host))) revert AVACoreTypes.EmptyValue();
        GOVERNANCE_KERNEL = host;
        AUTHORITY_MATRIX = host.AUTHORITY_MATRIX();
        IDENTITY_REGISTRY = host.IDENTITY_REGISTRY();
        RULE_PACKAGE_REGISTRY = host.RULE_PACKAGE_REGISTRY();
        MODULE_CONFIG_HASH = keccak256(abi.encode(address(host)));
        INITIAL_CHAIN_ID = block.chainid;
        INITIAL_DOMAIN_SEPARATOR =
            AVAExtensionHelpers.buildDomainSeparator(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }

    function domainSeparator() public view returns (bytes32) {
        return block.chainid == INITIAL_CHAIN_ID
            ? INITIAL_DOMAIN_SEPARATOR
            : AVAExtensionHelpers.buildDomainSeparator(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH);
    }

    /// @notice Expose the signing domain to wallets and independent verifiers (ERC-5267).
    function eip712Domain()
        external
        view
        returns (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory extensions
        )
    {
        return (hex"0f", "AVA Offchain Receipt", "1", block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    function receiptDigest(OffchainReceiptData calldata receipt) public view returns (bytes32) {
        bytes32 typehash = OFFCHAIN_RECEIPT_TYPEHASH;
        uint8 kindVal = uint8(receipt.kind);
        bytes32 appId = receipt.appId;
        bytes32 workflowKey = receipt.workflowKey;
        uint256 packageId = receipt.packageId;
        bytes32 roleKey = receipt.roleKey;
        bytes32 actionKey = receipt.actionKey;
        bytes32 authorityId = receipt.authorityId;
        address signer = receipt.signer;
        bytes32 subjectId = receipt.subjectId;
        bytes32 commitment = receipt.commitment;
        bytes32 scopeHash = receipt.scopeHash;
        bytes32 parentReceiptHash = receipt.parentReceiptHash;
        uint64 issuedAt = receipt.issuedAt;
        uint64 expiresAt = receipt.expiresAt;
        bytes32 nonce = receipt.nonce;
        bytes32 uriHash = keccak256(bytes(receipt.uri));
        bytes32 structHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typehash)
            mstore(add(ptr, 0x20), and(kindVal, 0xff))
            mstore(add(ptr, 0x40), appId)
            mstore(add(ptr, 0x60), workflowKey)
            mstore(add(ptr, 0x80), packageId)
            mstore(add(ptr, 0xa0), roleKey)
            mstore(add(ptr, 0xc0), actionKey)
            mstore(add(ptr, 0xe0), authorityId)
            mstore(add(ptr, 0x100), and(signer, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x120), subjectId)
            mstore(add(ptr, 0x140), commitment)
            mstore(add(ptr, 0x160), scopeHash)
            mstore(add(ptr, 0x180), parentReceiptHash)
            mstore(add(ptr, 0x1a0), issuedAt)
            mstore(add(ptr, 0x1c0), expiresAt)
            mstore(add(ptr, 0x1e0), nonce)
            mstore(add(ptr, 0x200), uriHash)
            structHash := keccak256(ptr, 0x220)
        }
        return AVAExtensionHelpers.toTypedDataHash(domainSeparator(), structHash);
    }

    function anchorBatch(AnchorBatchInput calldata input) external returns (uint256 batchId) {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.packageId == 0
                || input.roleKey == bytes32(0) || input.authorityId == bytes32(0) || input.batchRoot == bytes32(0)
                || input.leafCount == 0 || input.windowEnd < input.windowStart
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, input.appId, input.roleKey, ACTION_ANCHOR_OFFCHAIN_BATCH, input.authorityId
        );
        AVACoreRulePackageRegistry.VerifiedPackageContext memory pkg =
            RULE_PACKAGE_REGISTRY.getVerifiedPackageContext(input.packageId);
        if (pkg.appId != input.appId || pkg.workflowKey != input.workflowKey) {
            revert AVACoreTypes.InvalidState(input.packageId);
        }
        bytes32 rootKey;
        bytes32 appId = input.appId;
        bytes32 workflowKey = input.workflowKey;
        bytes32 batchRoot = input.batchRoot;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 32), workflowKey)
            mstore(add(ptr, 64), batchRoot)
            rootKey := keccak256(ptr, 96)
        }
        uint256 existingBatchId = batchIdByRootKey[rootKey];
        if (existingBatchId != 0) revert AVACoreTypes.InvalidState(existingBatchId);

        batchId = nextBatchId++;
        if (batchId > type(uint64).max) revert AVACoreTypes.InvalidState(batchId);
        if (input.packageId > type(uint64).max) revert AVACoreTypes.InvalidState(input.packageId);
        PackageScope storage scope = packageScopes[input.packageId];
        if (scope.appId == bytes32(0)) {
            scope.appId = input.appId;
            scope.workflowKey = input.workflowKey;
        }
        StoredAnchoredBatch storage stored = batches[batchId];
        stored.batchRoot = input.batchRoot;
        stored.authorityId = input.authorityId;
        uint256 bSlot2 = uint256(uint160(msg.sender)) | (uint256(input.leafCount) << 160)
            | (uint256(input.windowStart) << 192);
        uint256 bSlot3 = uint256(input.windowEnd) | (uint256(uint64(block.timestamp)) << 64) | (input.packageId << 128);
        assembly ("memory-safe") {
            let s := stored.slot
            sstore(add(s, 2), bSlot2)
            sstore(add(s, 3), bSlot3)
        }
        if (bytes(input.batchURI).length != 0) {
            stored.batchURI = input.batchURI;
        }
        batchIdByRootKey[rootKey] = batchId;
        emit OffchainBatchAnchored(
            batchId, input.appId, input.workflowKey, input.packageId, input.batchRoot, input.leafCount, msg.sender
        );
    }

    /// @notice Check inclusion, signature, expiry, revocation and current signer authority.
    function verifyAnchoredReceipt(
        uint256 batchId,
        OffchainReceiptData calldata receipt,
        bytes32[] calldata proof,
        bytes calldata signature
    ) public view returns (bytes32 digest) {
        StoredAnchoredBatch storage batch = batches[batchId];
        uint32 leafCount = batch.leafCount;
        if (leafCount == 0) revert AVACoreTypes.UnknownReference(batchId);
        bytes32 appId = receipt.appId;
        uint256 packageId = batch.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 workflowKey = scope.workflowKey;
        address signer = receipt.signer;
        if (
            receipt.kind == ReceiptKind.None || appId != scope.appId || receipt.workflowKey != workflowKey
                || receipt.packageId != packageId || receipt.roleKey == bytes32(0)
                || receipt.actionKey == bytes32(0) || receipt.authorityId == bytes32(0) || signer == address(0)
                || receipt.subjectId == bytes32(0) || receipt.commitment == bytes32(0) || receipt.nonce == bytes32(0)
                || receipt.issuedAt < batch.windowStart || receipt.issuedAt > batch.windowEnd
                || (receipt.expiresAt != 0 && (receipt.expiresAt < receipt.issuedAt || block.timestamp > receipt.expiresAt))
        ) {
            revert AVACoreTypes.InvalidState(batchId);
        }
        RULE_PACKAGE_REGISTRY.getVerifiedPackageContext(packageId);
        digest = receiptDigest(receipt);
        if (revokedByApp[appId][digest] || revokedBySigner[signer][digest]) {
            revert AVACoreTypes.InvalidState(batchId);
        }
        if (leafCount == 1 ? proof.length != 0 : (proof.length == 0 || proof.length > _ceilLog2(leafCount))) {
            revert AVACoreTypes.InvalidState(batchId);
        }
        if (!_verifyMerkleProof(digest, proof, batch.batchRoot)) {
            revert AVACoreTypes.InvalidState(batchId);
        }
        if (!AUTHORITY_MATRIX.isAuthorisedSubject(signer, appId, receipt.roleKey, receipt.actionKey, receipt.authorityId))
        {
            revert AVACoreTypes.NotAuthorised(signer, receipt.actionKey);
        }
        if (receipt.subjectId != receipt.authorityId) {
            IDENTITY_REGISTRY.requireActiveSubjectReference(receipt.subjectId, appId);
        }
        if (!SignatureChecker.isValidSignatureNow(signer, digest, signature)) {
            revert AVACoreTypes.NotAuthorised(signer, receipt.actionKey);
        }
    }

    /// @notice Anyone can submit a valid receipt with its signature and inclusion proof.
    function materializeAnchoredReceipt(
        uint256 batchId,
        OffchainReceiptData calldata receipt,
        bytes32[] calldata proof,
        bytes calldata signature
    ) external returns (uint256 materializedId) {
        bytes32 digest = verifyAnchoredReceipt(batchId, receipt, proof, signature);
        uint256 existingId = materializedIdByDigest[digest];
        if (existingId != 0) {
            revert AVACoreTypes.InvalidState(existingId);
        }
        materializedId = nextMaterializedId++;
        StoredMaterializedReceipt storage stored = materializedReceipts[materializedId];
        bool sameAuthority = receipt.authorityId == batches[batchId].authorityId;
        bool sameSubject = receipt.subjectId == receipt.authorityId;
        bool bySigner = msg.sender == receipt.signer;
        stored.receiptDigest = digest;
        stored.roleKey = receipt.roleKey;
        stored.actionKey = receipt.actionKey;
        if (!sameAuthority) stored.authorityId = receipt.authorityId;
        if (!sameSubject) stored.subjectId = receipt.subjectId;
        stored.commitment = receipt.commitment;
        if (receipt.scopeHash != bytes32(0)) stored.scopeHash = receipt.scopeHash;
        if (receipt.parentReceiptHash != bytes32(0)) stored.parentReceiptHash = receipt.parentReceiptHash;
        uint256 rSlot8 = uint256(uint160(receipt.signer)) | (uint256(uint8(receipt.kind)) << 160)
            | (uint256(receipt.issuedAt) << 168) | (sameSubject ? (uint256(1) << 232) : 0)
            | (sameAuthority ? (uint256(1) << 240) : 0) | (bySigner ? (uint256(1) << 248) : 0);
        uint256 rSlot9 =
            uint256(uint64(batchId)) | (uint256(receipt.expiresAt) << 64) | (uint256(uint64(block.timestamp)) << 128);
        assembly ("memory-safe") {
            let s := stored.slot
            sstore(add(s, 8), rSlot8)
            sstore(add(s, 9), rSlot9)
        }
        if (!bySigner) stored.materializedBy = msg.sender;
        if (bytes(receipt.uri).length != 0) {
            stored.uri = receipt.uri;
        }
        materializedIdByDigest[digest] = materializedId;
        emit OffchainReceiptMaterialized(materializedId, batchId, receipt.appId, digest, receipt.signer, msg.sender);
    }

    /// @notice A signer can revoke its receipt digest before materialisation.
    function revokeOwnOffchainReceipt(bytes32 digest, bytes32 reasonHash) external {
        if (digest == bytes32(0) || reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        uint256 matId = materializedIdByDigest[digest];
        if (matId != 0) revert AVACoreTypes.InvalidState(matId);
        if (revokedBySigner[msg.sender][digest]) revert AVACoreTypes.InvalidState(0);
        revokedBySigner[msg.sender][digest] = true;
        emit OffchainReceiptRevoked(bytes32(0), digest, msg.sender, reasonHash);
    }

    /// @notice An authorised actor can revoke a pending digest for this application.
    function revokeOffchainReceipt(
        bytes32 appId,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 digest,
        bytes32 reasonHash
    ) external {
        if (
            appId == bytes32(0) || roleKey == bytes32(0) || authorityId == bytes32(0) || digest == bytes32(0)
                || reasonHash == bytes32(0)
        ) revert AVACoreTypes.EmptyValue();
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, appId, roleKey, ACTION_REVOKE_OFFCHAIN_RECEIPT, authorityId
        );
        uint256 matId = materializedIdByDigest[digest];
        if (matId != 0 && packageScopes[batches[materializedReceipts[matId].batchId].packageId].appId == appId) {
            revert AVACoreTypes.InvalidState(matId);
        }
        if (revokedByApp[appId][digest]) revert AVACoreTypes.InvalidState(0);
        revokedByApp[appId][digest] = true;
        emit OffchainReceiptRevoked(appId, digest, msg.sender, reasonHash);
    }

    function isReceiptRevoked(bytes32 appId, address signer, bytes32 digest) external view returns (bool) {
        return revokedByApp[appId][digest] || revokedBySigner[signer][digest];
    }

    function getBatch(uint256 batchId) external view returns (AnchoredBatch memory batch) {
        StoredAnchoredBatch storage stored = batches[batchId];
        if (stored.leafCount == 0) revert AVACoreTypes.UnknownReference(batchId);
        uint256 packageId = stored.packageId;
        PackageScope storage scope = packageScopes[packageId];
        batch = AnchoredBatch({
            id: batchId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: packageId,
            batchRoot: stored.batchRoot,
            authorityId: stored.authorityId,
            anchoredBy: stored.anchoredBy,
            leafCount: stored.leafCount,
            windowStart: stored.windowStart,
            windowEnd: stored.windowEnd,
            anchoredAt: stored.anchoredAt,
            batchURI: stored.batchURI
        });
    }

    function getMaterializedReceipt(uint256 materializedId)
        external
        view
        returns (MaterializedReceipt memory record)
    {
        StoredMaterializedReceipt storage stored = materializedReceipts[materializedId];
        uint256 batchId = stored.batchId;
        if (batchId == 0) revert AVACoreTypes.UnknownReference(materializedId);
        StoredAnchoredBatch storage batch = batches[batchId];
        uint256 packageId = batch.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 authorityId = stored.authorityEqualsBatch ? batch.authorityId : stored.authorityId;
        address signer = stored.signer;
        record = MaterializedReceipt({
            id: materializedId,
            batchId: batchId,
            receiptDigest: stored.receiptDigest,
            kind: stored.kind,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: packageId,
            roleKey: stored.roleKey,
            actionKey: stored.actionKey,
            authorityId: authorityId,
            signer: signer,
            subjectId: stored.subjectEqualsAuthority ? authorityId : stored.subjectId,
            commitment: stored.commitment,
            scopeHash: stored.scopeHash,
            parentReceiptHash: stored.parentReceiptHash,
            issuedAt: stored.issuedAt,
            expiresAt: stored.expiresAt,
            materializedBy: stored.materializedBySigner ? signer : stored.materializedBy,
            materializedAt: stored.materializedAt,
            uri: stored.uri
        });
    }

    function _ceilLog2(uint32 n) private pure returns (uint256 r) {
        uint256 x = uint256(n) - 1;
        r = 1;
        if (x >= 1 << 16) {
            x >>= 16;
            r += 16;
        }
        if (x >= 1 << 8) {
            x >>= 8;
            r += 8;
        }
        if (x >= 1 << 4) {
            x >>= 4;
            r += 4;
        }
        if (x >= 1 << 2) {
            x >>= 2;
            r += 2;
        }
        if (x >= 1 << 1) {
            r += 1;
        }
    }

    function _verifyMerkleProof(bytes32 digest, bytes32[] calldata proof, bytes32 root) private pure returns (bool) {
        bytes32 computed;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x01)
            mstore(add(ptr, 1), digest)
            computed := keccak256(ptr, 33)
            mstore8(ptr, 0x02)
            let p1 := add(ptr, 1)
            let p33 := add(ptr, 33)
            let off := proof.offset
            let end := add(off, shl(5, proof.length))
            for {} lt(off, end) { off := add(off, 0x20) } {
                let sibling := calldataload(off)
                switch iszero(gt(computed, sibling))
                case 1 {
                    mstore(p1, computed)
                    mstore(p33, sibling)
                }
                default {
                    mstore(p1, sibling)
                    mstore(p33, computed)
                }
                computed := keccak256(ptr, 65)
            }
        }
        return computed == root;
    }
}
