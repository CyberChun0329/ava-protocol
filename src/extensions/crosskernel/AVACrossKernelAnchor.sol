// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEventTime} from "../../core/AVAEventTime.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {SignatureChecker} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";

/// @notice Records quorum-signed roots and revocations from source kernels and checks foreign proof validity.
/// @dev The configured anchorers attest to source state and finality. Live reliance requires a valid proof
///      within its freshness window and, when configured, a recent anchor for the source.
contract AVACrossKernelAnchor is RuleModuleIdentity {
    enum ProofFailureReason {
        None,
        AnchorNotFound,
        AnchorAppMismatch,
        AnchorInactive,
        SourceDisabled,
        FinalityRuleChanged,
        FreshnessWindowExceeded,
        UpstreamRevoked,
        FreshnessExpired,
        SyncConfirmationExpired
    }

    struct SourceConfigInput {
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        bytes32 finalityRuleHash;
        uint64 maxFreshnessWindowSeconds;
        bool requireSyncConfirmation;
        uint64 syncConfirmationWindowSeconds;
        uint16 anchorQuorum;
    }

    struct SourceConfig {
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        bytes32 finalityRuleHash;
        uint64 maxFreshnessWindowSeconds;
        uint64 syncConfirmationWindowSeconds;
        uint64 latestSourceBlockNumber;
        uint64 latestSourceTimestamp;
        uint64 latestAnchorSequence;
        uint64 latestSyncConfirmedAt;
        uint64 latestRevocationSequence;
        uint256 latestAnchorId;
        uint16 anchorQuorum;
        uint16 activeAnchorerCount;
        bool requireSyncConfirmation;
        bool enabled;
        bool configured;
    }

    struct AnchorInput {
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        uint64 sourceBlockNumber;
        bytes32 sourceBlockHash;
        bytes32 stateRoot;
        bytes32 finalityRuleHash;
        uint64 sourceTimestamp;
        uint64 anchorSequence;
    }

    struct AnchorRecord {
        uint256 id;
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        uint64 sourceBlockNumber;
        bytes32 sourceBlockHash;
        bytes32 stateRoot;
        bytes32 finalityRuleHash;
        uint64 sourceTimestamp;
        uint64 anchorSequence;
        uint64 recordedAt;
        bool active;
    }

    struct ForeignRecognitionLeaf {
        uint256 sourceChainId;
        address sourceKernel;
        bytes32 sourceAppId;
        uint256 sourceRecognisedStateId;
        uint256 sourceTransitionId;
        uint256 sourceObjectId;
        AVACoreTypes.RecognisedStateStatus sourceStatus;
        bytes32 sourceStateCommitment;
        bytes32 sourceRulePackageHash;
    }

    struct RevocationInput {
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        uint256 sourceRecognisedStateId;
        uint256 sourceTransitionId;
        uint64 revokedAtSourceBlock;
        bytes32 revocationReasonHash;
        uint64 revocationSequence;
    }

    struct RevocationRecord {
        uint64 revokedAtSourceBlock;
        bytes32 revocationReasonHash;
        uint64 revocationSequence;
        uint64 recordedAt;
        bool revoked;
    }

    struct CheckpointResetInput {
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        uint64 newLatestSourceBlockNumber;
        uint64 newLatestAnchorSequence;
        uint64 newLatestSourceTimestamp;
        bytes32 newFinalityRuleHash;
        bytes32 reasonHash;
    }

    struct StoredSourceConfig {
        // Packed slot 2 write in submitAnchor depends on this slot/bit layout.
        bytes32 finalityRuleHash;
        // Packed window and status flags.
        uint64 maxFreshnessWindowSeconds;
        uint64 syncConfirmationWindowSeconds;
        uint64 latestSyncConfirmedAt;
        uint32 finalityRuleId;
        bool requireSyncConfirmation;
        bool enabled;
        bool configured;
        bool hasRevocations;
        // Anchor progress slot (32B): 8 + 8 + 8 + 8
        uint64 latestSourceBlockNumber;
        uint64 latestSourceTimestamp;
        uint64 latestAnchorSequence;
        uint64 latestAnchorId;
        // Quorum and sequence metadata.
        uint64 latestRevocationSequence;
        uint64 checkpointEpoch;
        uint32 sourceId;
        uint16 anchorQuorum;
        uint16 activeAnchorerCount;
    }

    struct StoredSourceIdentity {
        bytes32 localAppId;
        uint256 sourceChainId;
        address sourceKernel;
        bytes32 sourceKey;
    }

    struct StoredAnchorRecord {
        // Packed writes in submitAnchor depend on this slot/bit layout.
        bytes32 sourceBlockHash;
        bytes32 stateRoot;
        // Packed anchor metadata and active flag.
        uint64 sourceBlockNumber;
        uint64 sourceTimestamp;
        uint48 recordedAt;
        uint32 sourceId;
        uint32 finalityRuleId;
        bool active;
        // Sequence slot (8B)
        uint64 anchorSequence;
    }

    struct StoredRevocationRecord {
        // Packed write in recordUpstreamRevocation depends on this slot/bit layout.
        // Packed slot (25B): 8 + 8 + 8 + 1
        uint64 revokedAtSourceBlock;
        uint64 revocationSequence;
        uint64 recordedAt;
        bool revoked;
        bytes32 revocationReasonHash;
    }

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("AVA Cross-Kernel Anchor");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");

    bytes32 public constant STATE_ANCHOR_TYPEHASH = keccak256(
        "CrossKernelStateAnchor(bytes32 localAppId,uint256 sourceChainId,address sourceKernel,uint64 sourceBlockNumber,bytes32 sourceBlockHash,bytes32 stateRoot,bytes32 finalityRuleHash,uint64 sourceTimestamp,uint64 anchorSequence)"
    );
    bytes32 public constant UPSTREAM_REVOCATION_TYPEHASH = keccak256(
        "CrossKernelUpstreamRevocation(bytes32 localAppId,uint256 sourceChainId,address sourceKernel,uint256 sourceRecognisedStateId,uint256 sourceTransitionId,uint64 revokedAtSourceBlock,bytes32 revocationReasonHash,uint64 revocationSequence)"
    );

    bytes32 public constant SOURCE_KEY_DOMAIN = keccak256("ava.extension.crosskernel.source-key.v1");
    bytes32 public constant LEAF_DOMAIN = keccak256("ava.extension.crosskernel.recognition-leaf.v1");
    bytes32 public constant REVOCATION_KEY_DOMAIN = keccak256("ava.extension.crosskernel.revocation-key.v1");
    uint256 public constant MAX_QUORUM_SIGNERS = 32;

    error SelfLoopSourceForbidden(uint256 sourceChainId, address sourceKernel);
    error InvalidFreshnessWindow(uint64 windowSeconds);
    error InvalidSyncConfirmationWindow(uint64 syncWindowSeconds, uint64 maxFreshnessWindowSeconds);
    error InvalidAnchorQuorum(uint16 quorum);
    error SourceNotConfigured(bytes32 sourceKey);
    error SourceNotActive(bytes32 sourceKey);
    error FinalityRuleMismatch(bytes32 expected, bytes32 supplied);
    error FinalityRuleRetired(bytes32 sourceKey, bytes32 finalityRuleHash);
    error NonMonotonicSourceBlock(uint64 latestBlock, uint64 suppliedBlock);
    error NonMonotonicAnchorSequence(uint64 latestSequence, uint64 suppliedSequence);
    error NonMonotonicSourceTimestamp(uint64 latestTimestamp, uint64 suppliedTimestamp);
    error FutureSourceTimestamp(uint64 sourceTimestamp, uint256 currentTimestamp);
    error InsufficientAnchorQuorum(uint256 supplied, uint256 required);
    error SignerSignatureLengthMismatch(uint256 signersLength, uint256 signaturesLength);
    error UnauthorizedAnchorer(bytes32 sourceKey, address signer);
    error DuplicateAnchorerSigner(address signer);
    error InvalidAnchorerSignature(address signer);
    error ForeignLeafSourceMismatch(uint256 leafChainId, address leafKernel, uint256 anchorChainId, address anchorKernel);
    error IneligibleForeignStatus(AVACoreTypes.RecognisedStateStatus status);
    error InvalidMerkleProof(uint256 anchorId, bytes32 leafHash);
    error FreshnessWindowOverflow(uint64 sourceTimestamp, uint64 freshnessWindowSeconds);
    error RevocationAlreadyRecorded(bytes32 sourceKey, uint256 sourceRecognisedStateId, uint256 sourceTransitionId);
    error AnchorDigestAlreadyUsed(bytes32 digest);
    error SourceCheckpointResetForbidden(bytes32 sourceKey, uint256 latestAnchorId);
    error InvalidCheckpointReset(bytes32 sourceKey);
    error ForeignProofNotLive(
        uint256 anchorId,
        ProofFailureReason reason,
        AVAEventTime.Relation freshnessRelation,
        AVAEventTime.Relation syncRelation
    );

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    bytes32 private immutable MODULE_CONFIG_HASH;
    uint256 private immutable INITIAL_CHAIN_ID;
    bytes32 private immutable INITIAL_DOMAIN_SEPARATOR;

    mapping(bytes32 => StoredSourceConfig) private sources;
    mapping(bytes32 => uint256) public activeSourceCountByApp;
    mapping(bytes32 => mapping(address => bool)) public isAnchorer;
    mapping(uint256 => StoredAnchorRecord) private anchors;
    mapping(bytes32 => StoredRevocationRecord) private revocations;
    uint256 public nextAnchorId = 1;
    mapping(bytes32 => bool) public usedAnchorDigests;
    mapping(bytes32 => mapping(bytes32 => uint64)) private finalityRuleEpochPlusOne;
    mapping(uint32 => StoredSourceIdentity) private sourceIdentityById;
    mapping(bytes32 => uint32) private finalityRuleIdByHash;
    mapping(uint32 => bytes32) private finalityRuleHashById;
    uint32 private nextSourceId = 1;
    uint32 private nextFinalityRuleId = 1;

    event SourceConfigured(
        bytes32 indexed sourceKey,
        bytes32 indexed localAppId,
        uint256 indexed sourceChainId,
        address sourceKernel,
        bytes32 finalityRuleHash,
        uint64 maxFreshnessWindowSeconds,
        bool requireSyncConfirmation,
        uint64 syncConfirmationWindowSeconds,
        uint16 anchorQuorum
    );
    event SourceEnabledUpdated(bytes32 indexed sourceKey, bytes32 indexed localAppId, bool enabled);
    event AnchorerUpdated(bytes32 indexed sourceKey, bytes32 indexed localAppId, address indexed anchorer, bool allowed);
    event StateAnchorRecorded(
        uint256 indexed anchorId,
        bytes32 indexed sourceKey,
        bytes32 indexed localAppId,
        uint64 sourceBlockNumber,
        bytes32 sourceBlockHash,
        bytes32 stateRoot,
        uint64 sourceTimestamp,
        uint64 anchorSequence
    );
    event AnchorDeactivated(uint256 indexed anchorId, bytes32 indexed localAppId, bytes32 reasonHash, address actor);
    event SourceCheckpointReset(
        bytes32 indexed sourceKey,
        bytes32 indexed localAppId,
        uint64 previousSourceBlockNumber,
        uint64 previousAnchorSequence,
        uint64 previousSourceTimestamp,
        uint64 newLatestSourceBlockNumber,
        uint64 newLatestAnchorSequence,
        uint64 newLatestSourceTimestamp,
        bytes32 oldFinalityRuleHash,
        bytes32 newFinalityRuleHash,
        bytes32 reasonHash,
        address actor
    );
    event UpstreamRevocationRecorded(
        bytes32 indexed sourceKey,
        bytes32 indexed localAppId,
        uint256 indexed sourceRecognisedStateId,
        uint256 sourceTransitionId,
        uint64 revokedAtSourceBlock,
        bytes32 revocationReasonHash,
        uint64 revocationSequence
    );

    constructor(AVAGovernanceKernel kernel_) {
        if (!AVACoreTypes.hasContractCode(address(kernel_))) revert AVACoreTypes.EmptyValue();
        AVAApplicationRegistry appRegistry = kernel_.AUTHORITY_MATRIX().APPLICATION_REGISTRY();
        GOVERNANCE_KERNEL = kernel_;
        APPLICATION_REGISTRY = appRegistry;
        MODULE_CONFIG_HASH = keccak256(abi.encode(address(kernel_), address(appRegistry)));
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

    /// @notice ERC-5267 EIP-712 domain introspection for wallets and external verifiers.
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
        return (hex"0f", "AVA Cross-Kernel Anchor", "1", block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    function computeSourceKey(bytes32 localAppId, uint256 sourceChainId, address sourceKernel)
        public
        pure
        returns (bytes32 key)
    {
        bytes32 domain = SOURCE_KEY_DOMAIN;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), localAppId)
            mstore(add(ptr, 0x40), sourceChainId)
            mstore(add(ptr, 0x60), and(sourceKernel, 0xffffffffffffffffffffffffffffffffffffffff))
            key := keccak256(ptr, 0x80)
        }
    }

    function retiredFinalityRuleHashes(bytes32 sourceKey, bytes32 finalityRuleHash) public view returns (bool) {
        uint64 seen = finalityRuleEpochPlusOne[sourceKey][finalityRuleHash];
        return seen != 0 && seen - 1 < sources[sourceKey].checkpointEpoch;
    }

    function computeLeafHash(ForeignRecognitionLeaf calldata leaf) public pure returns (bytes32 h) {
        bytes32 domain = LEAF_DOMAIN;
        uint256 sourceChainId = leaf.sourceChainId;
        address sourceKernel = leaf.sourceKernel;
        bytes32 sourceAppId = leaf.sourceAppId;
        uint256 sourceRecognisedStateId = leaf.sourceRecognisedStateId;
        uint256 sourceTransitionId = leaf.sourceTransitionId;
        uint256 sourceObjectId = leaf.sourceObjectId;
        uint8 sourceStatus = uint8(leaf.sourceStatus);
        bytes32 sourceStateCommitment = leaf.sourceStateCommitment;
        bytes32 sourceRulePackageHash = leaf.sourceRulePackageHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), sourceChainId)
            mstore(add(ptr, 0x40), and(sourceKernel, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x60), sourceAppId)
            mstore(add(ptr, 0x80), sourceRecognisedStateId)
            mstore(add(ptr, 0xa0), sourceTransitionId)
            mstore(add(ptr, 0xc0), sourceObjectId)
            mstore(add(ptr, 0xe0), and(sourceStatus, 0xff))
            mstore(add(ptr, 0x100), sourceStateCommitment)
            mstore(add(ptr, 0x120), sourceRulePackageHash)
            h := keccak256(ptr, 0x140)
        }
    }

    /// @notice Domain-separated Merkle leaf node (`0x01 || leafHash`) matching verifyMerkleProof.
    function computeMerkleLeafNode(ForeignRecognitionLeaf calldata leaf) external pure returns (bytes32) {
        return _merkleLeafNode(computeLeafHash(leaf));
    }

    /// @notice Verifies a sorted-pair Merkle proof using distinct prefixes for leaves and internal nodes.
    function verifyMerkleProof(bytes32 leafHash, bytes32[] calldata proof, bytes32 root) public pure returns (bool) {
        bytes32 computed = _merkleLeafNode(leafHash);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x02)
            let p := proof.offset
            let end := add(p, shl(5, proof.length))
            for {} lt(p, end) { p := add(p, 0x20) } {
                let sibling := calldataload(p)
                switch iszero(gt(computed, sibling))
                case 1 {
                    mstore(add(ptr, 1), computed)
                    mstore(add(ptr, 33), sibling)
                }
                default {
                    mstore(add(ptr, 1), sibling)
                    mstore(add(ptr, 33), computed)
                }
                computed := keccak256(ptr, 65)
            }
        }
        return computed == root;
    }

    function anchorDigest(AnchorInput calldata input) public view returns (bytes32) {
        bytes32 typeHash = STATE_ANCHOR_TYPEHASH;
        bytes32 localAppId = input.localAppId;
        uint256 sourceChainId = input.sourceChainId;
        address sourceKernel = input.sourceKernel;
        uint64 sourceBlockNumber = input.sourceBlockNumber;
        bytes32 sourceBlockHash = input.sourceBlockHash;
        bytes32 stateRoot = input.stateRoot;
        bytes32 finalityRuleHash = input.finalityRuleHash;
        uint64 sourceTimestamp = input.sourceTimestamp;
        uint64 anchorSequence = input.anchorSequence;
        bytes32 structHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), localAppId)
            mstore(add(ptr, 0x40), sourceChainId)
            mstore(add(ptr, 0x60), and(sourceKernel, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x80), and(sourceBlockNumber, 0xffffffffffffffff))
            mstore(add(ptr, 0xa0), sourceBlockHash)
            mstore(add(ptr, 0xc0), stateRoot)
            mstore(add(ptr, 0xe0), finalityRuleHash)
            mstore(add(ptr, 0x100), and(sourceTimestamp, 0xffffffffffffffff))
            mstore(add(ptr, 0x120), and(anchorSequence, 0xffffffffffffffff))
            structHash := keccak256(ptr, 0x140)
        }
        return AVAExtensionHelpers.toTypedDataHash(domainSeparator(), structHash);
    }

    function revocationDigest(RevocationInput calldata input) public view returns (bytes32) {
        bytes32 typeHash = UPSTREAM_REVOCATION_TYPEHASH;
        bytes32 localAppId = input.localAppId;
        uint256 sourceChainId = input.sourceChainId;
        address sourceKernel = input.sourceKernel;
        uint256 sourceRecognisedStateId = input.sourceRecognisedStateId;
        uint256 sourceTransitionId = input.sourceTransitionId;
        uint64 revokedAtSourceBlock = input.revokedAtSourceBlock;
        bytes32 revocationReasonHash = input.revocationReasonHash;
        uint64 revocationSequence = input.revocationSequence;
        bytes32 structHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), localAppId)
            mstore(add(ptr, 0x40), sourceChainId)
            mstore(add(ptr, 0x60), and(sourceKernel, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x80), sourceRecognisedStateId)
            mstore(add(ptr, 0xa0), sourceTransitionId)
            mstore(add(ptr, 0xc0), and(revokedAtSourceBlock, 0xffffffffffffffff))
            mstore(add(ptr, 0xe0), revocationReasonHash)
            mstore(add(ptr, 0x100), and(revocationSequence, 0xffffffffffffffff))
            structHash := keccak256(ptr, 0x120)
        }
        return AVAExtensionHelpers.toTypedDataHash(domainSeparator(), structHash);
    }

    /// @notice Sets the finality rule, freshness limits and anchorer quorum for a local application's foreign source.
    /// @dev The source must differ from the local chain and kernel pair. The finality rule hash must be nonzero,
    ///      the maximum freshness window must exceed one second, and the quorum must be at least one.
    function configureSource(SourceConfigInput calldata input) external returns (bytes32 sourceKey) {
        if (
            input.localAppId == bytes32(0) || input.sourceChainId == 0 || input.sourceKernel == address(0)
                || input.finalityRuleHash == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, input.localAppId);

        if (input.sourceChainId == block.chainid && input.sourceKernel == address(GOVERNANCE_KERNEL)) {
            revert SelfLoopSourceForbidden(input.sourceChainId, input.sourceKernel);
        }
        if (input.maxFreshnessWindowSeconds <= 1) {
            revert InvalidFreshnessWindow(input.maxFreshnessWindowSeconds);
        }
        if (input.requireSyncConfirmation) {
            if (
                input.syncConfirmationWindowSeconds <= 1
                    || input.syncConfirmationWindowSeconds > input.maxFreshnessWindowSeconds
            ) {
                revert InvalidSyncConfirmationWindow(
                    input.syncConfirmationWindowSeconds, input.maxFreshnessWindowSeconds
                );
            }
        } else if (input.syncConfirmationWindowSeconds != 0) {
            revert InvalidSyncConfirmationWindow(input.syncConfirmationWindowSeconds, input.maxFreshnessWindowSeconds);
        }
        if (input.anchorQuorum == 0 || input.anchorQuorum > MAX_QUORUM_SIGNERS) {
            revert InvalidAnchorQuorum(input.anchorQuorum);
        }

        sourceKey = computeSourceKey(input.localAppId, input.sourceChainId, input.sourceKernel);
        StoredSourceConfig storage cfg = sources[sourceKey];
        {
            uint64 epoch = cfg.checkpointEpoch;
            uint64 seen = finalityRuleEpochPlusOne[sourceKey][input.finalityRuleHash];
            if (seen != 0 && seen - 1 < epoch) {
                revert FinalityRuleRetired(sourceKey, input.finalityRuleHash);
            }
            if (seen == 0) {
                finalityRuleEpochPlusOne[sourceKey][input.finalityRuleHash] = epoch + 1;
            }
        }
        if (!cfg.configured) {
            uint32 sourceId = nextSourceId;
            if (sourceId == type(uint32).max) revert AVACoreTypes.InvalidState(sourceId);
            unchecked {
                nextSourceId = sourceId + 1;
            }
            cfg.configured = true;
            cfg.enabled = true;
            cfg.sourceId = sourceId;
            sourceIdentityById[sourceId] = StoredSourceIdentity({
                localAppId: input.localAppId,
                sourceChainId: input.sourceChainId,
                sourceKernel: input.sourceKernel,
                sourceKey: sourceKey
            });
            unchecked {
                activeSourceCountByApp[input.localAppId] += 1;
            }
        }
        if (cfg.finalityRuleHash != input.finalityRuleHash) {
            cfg.finalityRuleHash = input.finalityRuleHash;
            cfg.finalityRuleId = _internFinalityRuleHash(input.finalityRuleHash);
        }
        cfg.maxFreshnessWindowSeconds = input.maxFreshnessWindowSeconds;
        cfg.requireSyncConfirmation = input.requireSyncConfirmation;
        cfg.syncConfirmationWindowSeconds = input.syncConfirmationWindowSeconds;
        cfg.anchorQuorum = input.anchorQuorum;

        emit SourceConfigured(
            sourceKey,
            input.localAppId,
            input.sourceChainId,
            input.sourceKernel,
            input.finalityRuleHash,
            input.maxFreshnessWindowSeconds,
            input.requireSyncConfirmation,
            input.syncConfirmationWindowSeconds,
            input.anchorQuorum
        );
    }

    function setSourceEnabled(bytes32 localAppId, uint256 sourceChainId, address sourceKernel, bool enabled) external {
        (bytes32 sourceKey, StoredSourceConfig storage cfg) =
            _requireConfiguredSourceAsAdmin(localAppId, sourceChainId, sourceKernel);
        if (cfg.enabled != enabled) {
            cfg.enabled = enabled;
            unchecked {
                if (enabled) {
                    activeSourceCountByApp[localAppId] += 1;
                } else {
                    activeSourceCountByApp[localAppId] -= 1;
                }
            }
            emit SourceEnabledUpdated(sourceKey, localAppId, enabled);
        }
    }

    function setAnchorer(
        bytes32 localAppId,
        uint256 sourceChainId,
        address sourceKernel,
        address anchorer,
        bool allowed
    ) external {
        if (anchorer == address(0)) revert AVACoreTypes.EmptyValue();
        (bytes32 sourceKey, StoredSourceConfig storage cfg) =
            _requireConfiguredSourceAsAdmin(localAppId, sourceChainId, sourceKernel);
        uint16 count = cfg.activeAnchorerCount;
        uint16 updated = _updateAnchorer(isAnchorer[sourceKey], sourceKey, localAppId, anchorer, allowed, count);
        if (updated != count) {
            cfg.activeAnchorerCount = updated;
        }
    }

    function setAnchorers(
        bytes32 localAppId,
        uint256 sourceChainId,
        address sourceKernel,
        address[] calldata anchorers,
        bool allowed
    ) external {
        uint256 len = anchorers.length;
        if (len == 0) revert AVACoreTypes.EmptyValue();
        (bytes32 sourceKey, StoredSourceConfig storage cfg) =
            _requireConfiguredSourceAsAdmin(localAppId, sourceChainId, sourceKernel);
        uint16 count = cfg.activeAnchorerCount;
        uint16 initialCount = count;
        mapping(address => bool) storage anchorerSet = isAnchorer[sourceKey];
        for (uint256 i; i < len;) {
            address anchorer = anchorers[i];
            if (anchorer == address(0)) revert AVACoreTypes.EmptyValue();
            count = _updateAnchorer(anchorerSet, sourceKey, localAppId, anchorer, allowed, count);
            unchecked {
                ++i;
            }
        }
        if (count != initialCount) {
            cfg.activeAnchorerCount = count;
        }
    }

    function deactivateAnchor(uint256 anchorId, bytes32 reasonHash) external {
        if (anchorId == 0 || reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        StoredAnchorRecord storage rec = anchors[anchorId];
        if (rec.recordedAt == 0) revert AVACoreTypes.UnknownReference(anchorId);
        StoredSourceIdentity storage identity = sourceIdentityById[rec.sourceId];
        bytes32 localAppId = identity.localAppId;
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, localAppId);
        if (!rec.active) revert AVACoreTypes.InvalidState(anchorId);
        rec.active = false;
        StoredSourceConfig storage cfg = sources[identity.sourceKey];
        if (cfg.latestAnchorId == anchorId) {
            cfg.latestSyncConfirmedAt = 0;
        }
        emit AnchorDeactivated(anchorId, localAppId, reasonHash, msg.sender);
    }

    /// @notice Rolls back the source checkpoint and replaces its finality rule after the latest anchor is deactivated.
    /// @dev The latest anchor must exist and be inactive even if the source is disabled. None of the block,
    ///      sequence or timestamp values may increase, and at least one must decrease. Supply a nonzero reason
    ///      hash and a nonzero finality rule hash that the source has never used.
    ///      The new epoch retires all previous rules for this source. Earlier anchors lose eligibility,
    ///      submissions under a retired rule fail, and previously submitted digests remain blocked.
    ///      The reset clears source confirmation until another quorum-signed anchor is accepted. Remove
    ///      compromised anchorers before re-enabling the source or accepting anchors under the new rule.
    function resetSourceCheckpoint(CheckpointResetInput calldata input) external {
        if (input.newFinalityRuleHash == bytes32(0) || input.reasonHash == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        (bytes32 sourceKey, StoredSourceConfig storage cfg) =
            _requireConfiguredSourceAsAdmin(input.localAppId, input.sourceChainId, input.sourceKernel);
        {
            uint64 latestAnchorId = cfg.latestAnchorId;
            if (latestAnchorId == 0 || anchors[latestAnchorId].active) {
                revert SourceCheckpointResetForbidden(sourceKey, latestAnchorId);
            }
        }

        bytes32 oldRule = cfg.finalityRuleHash;
        if (input.newFinalityRuleHash == oldRule) revert InvalidCheckpointReset(sourceKey);
        if (finalityRuleEpochPlusOne[sourceKey][input.newFinalityRuleHash] != 0) {
            revert FinalityRuleRetired(sourceKey, input.newFinalityRuleHash);
        }

        uint64 prevBlock = cfg.latestSourceBlockNumber;
        uint64 prevSeq = cfg.latestAnchorSequence;
        uint64 prevTs = cfg.latestSourceTimestamp;
        if (
            input.newLatestSourceBlockNumber > prevBlock || input.newLatestAnchorSequence > prevSeq
                || input.newLatestSourceTimestamp > prevTs
                || (
                    input.newLatestSourceBlockNumber == prevBlock && input.newLatestAnchorSequence == prevSeq
                        && input.newLatestSourceTimestamp == prevTs
                )
        ) {
            revert InvalidCheckpointReset(sourceKey);
        }

        {
            uint64 nextEpoch = cfg.checkpointEpoch + 1;
            cfg.checkpointEpoch = nextEpoch;
            finalityRuleEpochPlusOne[sourceKey][input.newFinalityRuleHash] = nextEpoch + 1;
        }
        cfg.finalityRuleHash = input.newFinalityRuleHash;
        cfg.finalityRuleId = _internFinalityRuleHash(input.newFinalityRuleHash);
        cfg.latestSourceBlockNumber = input.newLatestSourceBlockNumber;
        cfg.latestAnchorSequence = input.newLatestAnchorSequence;
        cfg.latestSourceTimestamp = input.newLatestSourceTimestamp;
        cfg.latestSyncConfirmedAt = 0;

        emit SourceCheckpointReset(
            sourceKey,
            input.localAppId,
            prevBlock,
            prevSeq,
            prevTs,
            input.newLatestSourceBlockNumber,
            input.newLatestAnchorSequence,
            input.newLatestSourceTimestamp,
            oldRule,
            input.newFinalityRuleHash,
            input.reasonHash,
            msg.sender
        );
    }

    /// @notice Records a source state root signed by a quorum of distinct authorised anchorers.
    /// @dev Between checkpoint resets, the source block number and sequence must increase. The source timestamp
    ///      may stay the same or increase up to the receiving block time.
    function submitAnchor(AnchorInput calldata input, address[] calldata signers, bytes[] calldata signatures)
        external
        returns (uint256 anchorId)
    {
        if (
            input.localAppId == bytes32(0) || input.sourceChainId == 0 || input.sourceKernel == address(0)
                || input.sourceBlockNumber == 0 || input.sourceBlockHash == bytes32(0) || input.stateRoot == bytes32(0)
                || input.finalityRuleHash == bytes32(0) || input.sourceTimestamp == 0 || input.anchorSequence == 0
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        bytes32 sourceKey = computeSourceKey(input.localAppId, input.sourceChainId, input.sourceKernel);
        StoredSourceConfig storage cfg = sources[sourceKey];
        if (!cfg.configured || !cfg.enabled) revert SourceNotActive(sourceKey);
        bytes32 expectedRule = cfg.finalityRuleHash;
        if (input.finalityRuleHash != expectedRule) {
            revert FinalityRuleMismatch(expectedRule, input.finalityRuleHash);
        }
        uint64 latestBlock = cfg.latestSourceBlockNumber;
        uint64 latestSeq = cfg.latestAnchorSequence;
        uint64 latestTs = cfg.latestSourceTimestamp;
        if (input.sourceBlockNumber <= latestBlock) {
            revert NonMonotonicSourceBlock(latestBlock, input.sourceBlockNumber);
        }
        if (input.anchorSequence <= latestSeq) {
            revert NonMonotonicAnchorSequence(latestSeq, input.anchorSequence);
        }
        if (input.sourceTimestamp < latestTs) {
            revert NonMonotonicSourceTimestamp(latestTs, input.sourceTimestamp);
        }
        if (input.sourceTimestamp > block.timestamp) {
            revert FutureSourceTimestamp(input.sourceTimestamp, block.timestamp);
        }

        bytes32 digest = anchorDigest(input);
        if (usedAnchorDigests[digest]) revert AnchorDigestAlreadyUsed(digest);
        _verifyAnchorerQuorum(sourceKey, cfg.anchorQuorum, digest, signers, signatures);
        usedAnchorDigests[digest] = true;

        anchorId = nextAnchorId;
        if (anchorId > type(uint64).max || block.timestamp > type(uint48).max) {
            revert AVACoreTypes.InvalidState(anchorId);
        }
        unchecked {
            nextAnchorId = anchorId + 1;
        }
        StoredAnchorRecord storage anchor = anchors[anchorId];
        anchor.sourceBlockHash = input.sourceBlockHash;
        anchor.stateRoot = input.stateRoot;
        uint256 anchorSlot2 = uint256(input.sourceBlockNumber) | (uint256(input.sourceTimestamp) << 64)
            | (uint256(uint48(block.timestamp)) << 128) | (uint256(cfg.sourceId) << 176)
            | (uint256(cfg.finalityRuleId) << 208) | (uint256(1) << 240);
        uint256 anchorSeq = input.anchorSequence;
        uint256 cfgSlot2 = uint256(input.sourceBlockNumber) | (uint256(input.sourceTimestamp) << 64)
            | (anchorSeq << 128) | (anchorId << 192);
        assembly ("memory-safe") {
            let a := anchor.slot
            sstore(add(a, 2), anchorSlot2)
            sstore(add(a, 3), anchorSeq)
            sstore(add(cfg.slot, 2), cfgSlot2)
        }
        if (input.sourceTimestamp > cfg.latestSyncConfirmedAt) {
            cfg.latestSyncConfirmedAt = input.sourceTimestamp;
        }

        emit StateAnchorRecorded(
            anchorId,
            sourceKey,
            input.localAppId,
            input.sourceBlockNumber,
            input.sourceBlockHash,
            input.stateRoot,
            input.sourceTimestamp,
            input.anchorSequence
        );
    }

    /// @notice Records a quorum-signed revocation of a source recognised state or transition.
    /// @dev A zero transition ID covers every transition of the state. A nonzero ID covers the exact occurrence.
    ///      Each revocation key can be recorded once. A new key can arrive out of sequence because the highest
    ///      sequence seen is tracked for reporting only.
    function recordUpstreamRevocation(
        RevocationInput calldata input,
        address[] calldata signers,
        bytes[] calldata signatures
    ) external {
        if (
            input.localAppId == bytes32(0) || input.sourceChainId == 0 || input.sourceKernel == address(0)
                || input.sourceRecognisedStateId == 0 || input.revokedAtSourceBlock == 0
                || input.revocationReasonHash == bytes32(0) || input.revocationSequence == 0
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        bytes32 sourceKey = computeSourceKey(input.localAppId, input.sourceChainId, input.sourceKernel);
        StoredSourceConfig storage cfg = sources[sourceKey];
        if (!cfg.configured) revert SourceNotConfigured(sourceKey);
        bytes32 revKey = _revocationKey(sourceKey, input.sourceRecognisedStateId, input.sourceTransitionId);
        if (revocations[revKey].revoked) {
            revert RevocationAlreadyRecorded(sourceKey, input.sourceRecognisedStateId, input.sourceTransitionId);
        }

        _verifyAnchorerQuorum(sourceKey, cfg.anchorQuorum, revocationDigest(input), signers, signatures);

        if (!cfg.hasRevocations) {
            cfg.hasRevocations = true;
        }
        if (input.revocationSequence > cfg.latestRevocationSequence) {
            cfg.latestRevocationSequence = input.revocationSequence;
        }
        StoredRevocationRecord storage rev = revocations[revKey];
        uint256 revSlot0 = uint256(input.revokedAtSourceBlock) | (uint256(input.revocationSequence) << 64)
            | (uint256(uint64(block.timestamp)) << 128) | (uint256(1) << 192);
        assembly ("memory-safe") {
            sstore(rev.slot, revSlot0)
        }
        rev.revocationReasonHash = input.revocationReasonHash;

        emit UpstreamRevocationRecorded(
            sourceKey,
            input.localAppId,
            input.sourceRecognisedStateId,
            input.sourceTransitionId,
            input.revokedAtSourceBlock,
            input.revocationReasonHash,
            input.revocationSequence
        );
    }

    function isForeignRecognitionRevoked(
        bytes32 localAppId,
        uint256 sourceChainId,
        address sourceKernel,
        uint256 sourceRecognisedStateId,
        uint256 sourceTransitionId
    ) public view returns (bool) {
        bytes32 sourceKey = computeSourceKey(localAppId, sourceChainId, sourceKernel);
        if (!sources[sourceKey].hasRevocations) return false;
        return _isRevoked(sourceKey, sourceRecognisedStateId, sourceTransitionId);
    }

    function getRevocation(
        bytes32 localAppId,
        uint256 sourceChainId,
        address sourceKernel,
        uint256 sourceRecognisedStateId,
        uint256 sourceTransitionId
    ) external view returns (RevocationRecord memory) {
        bytes32 sourceKey = computeSourceKey(localAppId, sourceChainId, sourceKernel);
        StoredRevocationRecord storage rec =
            revocations[_revocationKey(sourceKey, sourceRecognisedStateId, sourceTransitionId)];
        return RevocationRecord({
            revokedAtSourceBlock: rec.revokedAtSourceBlock,
            revocationReasonHash: rec.revocationReasonHash,
            revocationSequence: rec.revocationSequence,
            recordedAt: rec.recordedAt,
            revoked: rec.revoked
        });
    }

    function getSourceConfig(bytes32 localAppId, uint256 sourceChainId, address sourceKernel)
        external
        view
        returns (SourceConfig memory)
    {
        StoredSourceConfig storage cfg = sources[computeSourceKey(localAppId, sourceChainId, sourceKernel)];
        if (!cfg.configured) {
            SourceConfig memory empty;
            return empty;
        }
        return SourceConfig({
            localAppId: localAppId,
            sourceChainId: sourceChainId,
            sourceKernel: sourceKernel,
            finalityRuleHash: cfg.finalityRuleHash,
            maxFreshnessWindowSeconds: cfg.maxFreshnessWindowSeconds,
            syncConfirmationWindowSeconds: cfg.syncConfirmationWindowSeconds,
            latestSourceBlockNumber: cfg.latestSourceBlockNumber,
            latestSourceTimestamp: cfg.latestSourceTimestamp,
            latestAnchorSequence: cfg.latestAnchorSequence,
            latestSyncConfirmedAt: cfg.latestSyncConfirmedAt,
            latestRevocationSequence: cfg.latestRevocationSequence,
            latestAnchorId: cfg.latestAnchorId,
            anchorQuorum: cfg.anchorQuorum,
            activeAnchorerCount: cfg.activeAnchorerCount,
            requireSyncConfirmation: cfg.requireSyncConfirmation,
            enabled: cfg.enabled,
            configured: true
        });
    }

    function getAnchor(uint256 anchorId) external view returns (AnchorRecord memory) {
        StoredAnchorRecord storage rec = anchors[anchorId];
        if (rec.recordedAt == 0) revert AVACoreTypes.UnknownReference(anchorId);
        StoredSourceIdentity storage identity = sourceIdentityById[rec.sourceId];
        return AnchorRecord({
            id: anchorId,
            localAppId: identity.localAppId,
            sourceChainId: identity.sourceChainId,
            sourceKernel: identity.sourceKernel,
            sourceBlockNumber: rec.sourceBlockNumber,
            sourceBlockHash: rec.sourceBlockHash,
            stateRoot: rec.stateRoot,
            finalityRuleHash: finalityRuleHashById[rec.finalityRuleId],
            sourceTimestamp: rec.sourceTimestamp,
            anchorSequence: rec.anchorSequence,
            recordedAt: rec.recordedAt,
            active: rec.active
        });
    }

    function hasActiveSourceForApp(bytes32 localAppId) external view returns (bool) {
        return activeSourceCountByApp[localAppId] != 0;
    }

    /// @notice Checks whether an anchored foreign recognition proof can still be used.
    /// @dev The receiving block time must precede the proof's expiry and any required source confirmation cutoff.
    ///      A newer anchor can restore source confirmation without updating an older proof's inclusion.
    function evaluateForeignProof(
        bytes32 localAppId,
        uint256 anchorId,
        uint256 sourceRecognisedStateId,
        uint256 sourceTransitionId,
        uint64 expiresAt
    )
        public
        view
        returns (
            bool live,
            ProofFailureReason reason,
            AVAEventTime.Relation freshnessRelation,
            AVAEventTime.Relation syncRelation
        )
    {
        StoredAnchorRecord storage anchor = anchors[anchorId];
        if (anchor.recordedAt == 0) {
            reason = ProofFailureReason.AnchorNotFound;
            return (false, reason, AVAEventTime.Relation.Unknown, AVAEventTime.Relation.Unknown);
        }
        StoredSourceIdentity storage identity = sourceIdentityById[anchor.sourceId];
        if (identity.localAppId != localAppId) {
            reason = ProofFailureReason.AnchorAppMismatch;
            return (false, reason, AVAEventTime.Relation.Unknown, AVAEventTime.Relation.Unknown);
        }
        if (!anchor.active) {
            reason = ProofFailureReason.AnchorInactive;
            return (false, reason, AVAEventTime.Relation.Unknown, AVAEventTime.Relation.Unknown);
        }

        bytes32 sourceKey = identity.sourceKey;
        StoredSourceConfig storage cfg = sources[sourceKey];
        if (!cfg.enabled) {
            reason = ProofFailureReason.SourceDisabled;
            return (false, reason, AVAEventTime.Relation.Unknown, AVAEventTime.Relation.Unknown);
        }
        uint32 expectedRuleId = cfg.finalityRuleId;
        if (anchor.finalityRuleId != expectedRuleId) {
            reason = ProofFailureReason.FinalityRuleChanged;
            return (false, reason, AVAEventTime.Relation.Unknown, AVAEventTime.Relation.Unknown);
        }
        uint64 sourceTs = anchor.sourceTimestamp;
        uint64 window;
        unchecked {
            window = expiresAt - sourceTs;
        }
        if (expiresAt <= sourceTs || window <= 1 || window > cfg.maxFreshnessWindowSeconds) {
            reason = ProofFailureReason.FreshnessWindowExceeded;
            return (false, reason, AVAEventTime.Relation.Unknown, AVAEventTime.Relation.Unknown);
        }

        return _evaluateLiveTail(
            sourceKey, cfg, expectedRuleId, anchorId, sourceRecognisedStateId, sourceTransitionId, expiresAt
        );
    }

    /// @notice Checks a leaf's eligibility and inclusion against the configured source and anchor.
    /// @dev The proof expires at the anchor's source timestamp plus the requested freshness window.
    ///      Recorded revocations and stale source confirmation can block use before expiry.
    function verifyForeignLeafInclusion(
        bytes32 localAppId,
        uint256 anchorId,
        ForeignRecognitionLeaf calldata leaf,
        bytes32[] calldata proof,
        uint64 freshnessWindowSeconds
    ) external view returns (uint64 expiresAt, bytes32 finalityRuleHash, bytes32 leafHash) {
        if (
            localAppId == bytes32(0) || anchorId == 0 || leaf.sourceChainId == 0 || leaf.sourceKernel == address(0)
                || leaf.sourceAppId == bytes32(0) || leaf.sourceRecognisedStateId == 0 || leaf.sourceTransitionId == 0
                || leaf.sourceObjectId == 0 || leaf.sourceStateCommitment == bytes32(0)
                || leaf.sourceRulePackageHash == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (
            leaf.sourceStatus != AVACoreTypes.RecognisedStateStatus.Vested
                && leaf.sourceStatus != AVACoreTypes.RecognisedStateStatus.Restored
        ) {
            revert IneligibleForeignStatus(leaf.sourceStatus);
        }

        StoredAnchorRecord storage anchor = anchors[anchorId];
        if (anchor.recordedAt == 0) revert AVACoreTypes.UnknownReference(anchorId);
        StoredSourceIdentity storage identity = sourceIdentityById[anchor.sourceId];
        bytes32 anchorLocalAppId = identity.localAppId;
        if (anchorLocalAppId != localAppId) {
            revert AVACoreTypes.CrossApplicationReference(anchorLocalAppId, localAppId);
        }
        if (!anchor.active) revert AVACoreTypes.InvalidState(anchorId);
        uint256 anchorChainId = identity.sourceChainId;
        address anchorKernel = identity.sourceKernel;
        if (leaf.sourceChainId != anchorChainId || leaf.sourceKernel != anchorKernel) {
            revert ForeignLeafSourceMismatch(
                leaf.sourceChainId, leaf.sourceKernel, anchorChainId, anchorKernel
            );
        }

        bytes32 sourceKey = computeSourceKey(localAppId, leaf.sourceChainId, leaf.sourceKernel);
        StoredSourceConfig storage cfg = sources[sourceKey];
        if (!cfg.enabled) revert SourceNotActive(sourceKey);
        uint32 anchorRuleId = anchor.finalityRuleId;
        if (anchorRuleId != cfg.finalityRuleId) {
            revert FinalityRuleMismatch(cfg.finalityRuleHash, finalityRuleHashById[anchorRuleId]);
        }
        finalityRuleHash = cfg.finalityRuleHash;
        if (freshnessWindowSeconds <= 1 || freshnessWindowSeconds > cfg.maxFreshnessWindowSeconds) {
            revert InvalidFreshnessWindow(freshnessWindowSeconds);
        }

        uint64 sourceTs = anchor.sourceTimestamp;
        uint256 rawExpiry;
        unchecked {
            rawExpiry = uint256(sourceTs) + uint256(freshnessWindowSeconds);
        }
        if (rawExpiry > type(uint64).max) {
            revert FreshnessWindowOverflow(sourceTs, freshnessWindowSeconds);
        }
        expiresAt = uint64(rawExpiry);

        leafHash = computeLeafHash(leaf);
        if (!verifyMerkleProof(leafHash, proof, anchor.stateRoot)) {
            revert InvalidMerkleProof(anchorId, leafHash);
        }

        (
            bool live,
            ProofFailureReason reason,
            AVAEventTime.Relation freshnessRelation,
            AVAEventTime.Relation syncRelation
        ) = _evaluateLiveTail(
            sourceKey, cfg, anchorRuleId, anchorId, leaf.sourceRecognisedStateId, leaf.sourceTransitionId, expiresAt
        );
        if (!live) {
            revert ForeignProofNotLive(anchorId, reason, freshnessRelation, syncRelation);
        }
    }

    function _requireConfiguredSourceAsAdmin(bytes32 localAppId, uint256 sourceChainId, address sourceKernel)
        private
        view
        returns (bytes32 sourceKey, StoredSourceConfig storage cfg)
    {
        if (localAppId == bytes32(0) || sourceChainId == 0 || sourceKernel == address(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, localAppId);
        sourceKey = computeSourceKey(localAppId, sourceChainId, sourceKernel);
        cfg = sources[sourceKey];
        if (!cfg.configured) revert SourceNotConfigured(sourceKey);
    }

    function _isRevoked(bytes32 sourceKey, uint256 sourceRecognisedStateId, uint256 sourceTransitionId)
        private
        view
        returns (bool)
    {
        if (revocations[_revocationKey(sourceKey, sourceRecognisedStateId, 0)].revoked) {
            return true;
        }
        if (sourceTransitionId != 0) {
            return revocations[_revocationKey(sourceKey, sourceRecognisedStateId, sourceTransitionId)].revoked;
        }
        return false;
    }

    function _internFinalityRuleHash(bytes32 ruleHash) private returns (uint32 id) {
        id = finalityRuleIdByHash[ruleHash];
        if (id == 0) {
            id = nextFinalityRuleId;
            if (id == type(uint32).max) revert AVACoreTypes.InvalidState(id);
            unchecked {
                nextFinalityRuleId = id + 1;
            }
            finalityRuleIdByHash[ruleHash] = id;
            finalityRuleHashById[id] = ruleHash;
        }
    }

    function _evaluateLiveTail(
        bytes32 sourceKey,
        StoredSourceConfig storage cfg,
        uint32 expectedFinalityRuleId,
        uint256 anchorId,
        uint256 sourceRecognisedStateId,
        uint256 sourceTransitionId,
        uint64 expiresAt
    )
        private
        view
        returns (
            bool live,
            ProofFailureReason reason,
            AVAEventTime.Relation freshnessRelation,
            AVAEventTime.Relation syncRelation
        )
    {
        if (cfg.hasRevocations && _isRevoked(sourceKey, sourceRecognisedStateId, sourceTransitionId)) {
            return (
                false, ProofFailureReason.UpstreamRevoked, AVAEventTime.Relation.Unknown, AVAEventTime.Relation.Unknown
            );
        }

        freshnessRelation = AVAEventTime.compareSeconds(block.timestamp, expiresAt);
        if (freshnessRelation != AVAEventTime.Relation.Before) {
            return (false, ProofFailureReason.FreshnessExpired, freshnessRelation, AVAEventTime.Relation.Unknown);
        }

        if (cfg.requireSyncConfirmation) {
            uint64 latestId = cfg.latestAnchorId;
            uint64 latestSyncConfirmedAt = cfg.latestSyncConfirmedAt;
            if (latestSyncConfirmedAt == 0) {
                return (
                    false,
                    ProofFailureReason.SyncConfirmationExpired,
                    freshnessRelation,
                    AVAEventTime.Relation.Unknown
                );
            }
            if (latestId != anchorId) {
                StoredAnchorRecord storage latestAnchor = anchors[latestId];
                if (!latestAnchor.active || latestAnchor.finalityRuleId != expectedFinalityRuleId) {
                    return (
                        false,
                        ProofFailureReason.SyncConfirmationExpired,
                        freshnessRelation,
                        AVAEventTime.Relation.Unknown
                    );
                }
            }
            uint256 syncDeadline;
            unchecked {
                syncDeadline = uint256(latestSyncConfirmedAt) + uint256(cfg.syncConfirmationWindowSeconds);
            }
            syncRelation = AVAEventTime.compareSeconds(block.timestamp, syncDeadline);
            if (syncRelation != AVAEventTime.Relation.Before) {
                return (false, ProofFailureReason.SyncConfirmationExpired, freshnessRelation, syncRelation);
            }
        }

        return (true, ProofFailureReason.None, freshnessRelation, syncRelation);
    }

    function _updateAnchorer(
        mapping(address => bool) storage anchorerSet,
        bytes32 sourceKey,
        bytes32 localAppId,
        address anchorer,
        bool allowed,
        uint16 count
    ) private returns (uint16) {
        if (anchorerSet[anchorer] != allowed) {
            anchorerSet[anchorer] = allowed;
            if (allowed) {
                count += 1;
            } else {
                count -= 1;
            }
            emit AnchorerUpdated(sourceKey, localAppId, anchorer, allowed);
        }
        return count;
    }

    function _verifyAnchorerQuorum(
        bytes32 sourceKey,
        uint16 quorum,
        bytes32 digest,
        address[] calldata signers,
        bytes[] calldata signatures
    ) private view {
        uint256 len = signers.length;
        if (len != signatures.length) {
            revert SignerSignatureLengthMismatch(len, signatures.length);
        }
        if (len < quorum || len > MAX_QUORUM_SIGNERS) {
            revert InsufficientAnchorQuorum(len, quorum);
        }
        mapping(address => bool) storage anchorerSet = isAnchorer[sourceKey];
        for (uint256 i; i < len;) {
            address signer = signers[i];
            if (!anchorerSet[signer]) {
                revert UnauthorizedAnchorer(sourceKey, signer);
            }
            for (uint256 j; j < i;) {
                if (signers[j] == signer) {
                    revert DuplicateAnchorerSigner(signer);
                }
                unchecked {
                    ++j;
                }
            }
            if (!SignatureChecker.isValidSignatureNow(signer, digest, signatures[i])) {
                revert InvalidAnchorerSignature(signer);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _revocationKey(bytes32 sourceKey, uint256 sourceRecognisedStateId, uint256 sourceTransitionId)
        private
        pure
        returns (bytes32 key)
    {
        bytes32 domain = REVOCATION_KEY_DOMAIN;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), sourceKey)
            mstore(add(ptr, 0x40), sourceRecognisedStateId)
            mstore(add(ptr, 0x60), sourceTransitionId)
            key := keccak256(ptr, 0x80)
        }
    }

    function _merkleLeafNode(bytes32 leafHash) private pure returns (bytes32 node) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x01)
            mstore(add(ptr, 1), leafHash)
            node := keccak256(ptr, 33)
        }
    }
}
