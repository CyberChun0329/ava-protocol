// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVARecognitionDependencies} from "../../core/AVARecognitionDependencies.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVADisclosurePolicyRegistry} from "../../core/AVADisclosurePolicyRegistry.sol";
import {SignatureChecker} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";
import {AVACommitmentRuleLib} from "./AVACommitmentRuleLib.sol";
import {AVADispatchTrackGuard} from "./AVADispatchTrackGuard.sol";
import {AVANoticeObligationExtension} from "./AVANoticeObligationExtension.sol";

/// @title AVABatchCommitmentExtension
/// @notice Optional batch commitment settlement extension composing Core, `AVADispatchTrackGuard`
///         single-dispatch exclusion, and optional `AVANoticeObligationExtension` tracking.
contract AVABatchCommitmentExtension {
    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("AVA Batch Commitment Extension");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");

    bytes32 public constant MODE_TAG = keccak256("ava.batch-commitment.solidity-keccak.v1");
    bytes32 public constant BATCH_FORMATION_DOMAIN = keccak256("ava.batch-commitment.batch-formation.v1");
    bytes32 public constant BATCH_FORMATION_AUTH_TYPEHASH = keccak256(
        "BatchFormationAuthorisation(bytes32 appId,bytes32 workflowKey,uint256 packageId,uint256 batchId,bytes32 batchFormationRoot,uint16 itemCount,bytes32 daHash,bytes32 handoffEpochsHash,uint64 authDeadline,bytes32 authoriserRoleKey,bytes32 authoriserAuthorityId)"
    );

    bytes32 private constant OBJECT_TYPE = keccak256("ava.batch-commitment.object.v1");
    bytes32 private constant LEAF_EVIDENCE_TYPE = keccak256("ava.batch-commitment.evidence.settled-leaf.v1");
    bytes32 private constant REASON_MATERIALIZE = keccak256("ava.batch-commitment.reason.materialize.v1");
    bytes32 private constant REASON_MATERIALIZE_CHALLENGEABLE =
        keccak256("ava.batch-commitment.reason.materialize-challengeable.v1");

    // Canonical AVAB v1 binary payload layout (AVA Batch Commitment Payload v1):
    //   Header (8B):  "AVAB" (4B) | version=1 (1B) | format=1 (1B) | itemCount (2B)
    //   Record (312B):
    //     [0..31]    obligationId (bytes32)
    //     [32..63]   termsHash (bytes32)
    //     [64..95]   effectHash (bytes32)
    //     [96..127]  caseScope (bytes32)
    //     [128..159] enclosingScope (bytes32)
    //     [160..179] actor (address)
    //     [180..211] roleKey (bytes32)
    //     [212..243] actionKey (bytes32)
    //     [244..275] expectedSubjectId (bytes32)
    //     [276..283] originStateId (uint64)
    //     [284..291] originTransitionId (uint64)
    //     [292..299] revocationEpochAtSelection (uint64)
    //     [300..304] selectedAt (uint40)
    //     [305..309] dueTick (uint40)
    //     [310]      mode (uint8: 1=standard, 2=instrumented)
    //     [311]      formFlags (bit0=enabled, bit1=orderExists, bit2=authAtSelection, bit3=assessmentValidAtSelection)
    uint48 private constant DA_HEADER_PREFIX = 0x415641420101; // "AVAB" | version=1 | format=1
    uint256 private constant DA_HEADER_BYTES = 8;
    uint256 private constant DA_RECORD_BYTES = 312;

    /// @notice Maximum distinct downgraded origins whose notices are materialized inline during `settleBatch`.
    ///         Any additional origins emit `BatchNoticeMaterializationDeferred` for asynchronous materialization.
    uint256 public constant MAX_AUTO_NOTICE_ORIGINS = 16;

    // AVADispatchTrackGuard track and stage constants.
    uint8 public constant TRACK_BATCH_COMMITMENT = 2;
    uint8 public constant STAGE_DISPATCHED = 2;
    uint8 public constant STAGE_PRODUCED = 3;

    struct BatchAuth {
        address authoriser;
        bytes32 authoriserRoleKey;
        bytes32 authoriserAuthorityId;
        uint64 authDeadline;
    }

    struct BatchRecord {
        uint8 approvalRule;
        uint8 assessmentRule;
        bool requireActiveSubjectOnS;
        uint64 challengeWindow;
        address authoriser;
        bytes32 ruleConfigHash;
        bytes32 batchFormationRoot;
        bytes32 batchEffectRoot;
        bytes32 daHash;
        uint256 noticeMask;
        uint40 minDueTick;
        uint64 settledAt;
        uint16 activeCount;
        uint16 itemCount;
        uint8 merkleDepth;
    }

    /// @notice Settled batch leaf committed into `batchEffectRoot`.
    /// @dev `noticeDue` records `!isAssessmentCurrent(originStateId, originTransitionId)`.
    ///      When inline notice materialization is deferred or unconfigured, callers inspect
    ///      `deriveNoticeFromKernel` (three-state: NOT_TRIGGERED / TRIGGERED / UNKNOWN).
    struct SettledCommitmentLeaf {
        bytes32 obligationId;
        bytes32 effectHash;
        uint8 mode;
        bool noticeDue;
        uint40 dueTick;
        uint64 originStateId;
        uint64 originTransitionId;
        uint64 handoffEpoch;
        bytes32 formationMetaHash;
    }

    struct BatchEvalCache {
        address subjActor;
        bytes32 subjRoleKey;
        bytes32 subjExpectedId;
        bool hasPerm;
        bytes32 permRoleKey;
        bytes32 permActionKey;
        uint64 permEpoch;
        bytes32 cleanCaseScope;
        bytes32 cleanEnclosingScope;
        uint256 uniqueOriginCount;
        // Packed per unique origin: [0..63] stateId | [64..127] txId | [128] assessCurrent | [129..255] noticeCount
        bytes32[] originMeta;
        bool canAutoNotice;
        uint256 pendingNoticeCount;
        // Stride-3 tuples per pending notice: [p*3] originIdx, [p*3+1] obligationId, [p*3+2] recipientHash
        bytes32[] pending;
    }

    uint256 private constant ORIGIN_CACHE_ASSESS_CURRENT = 1 << 128;
    uint256 private constant ORIGIN_CACHE_COUNT_STEP = 1 << 129;

    uint256 private immutable INITIAL_CHAIN_ID;
    bytes32 private immutable INITIAL_DOMAIN_SEPARATOR;

    AVAGovernanceKernel public immutable KERNEL;
    AVARecognitionDependencies private immutable DEPENDENCIES;
    AVAEvidenceRegistry private immutable EVIDENCE;
    AVAAuthorityMatrix public immutable AUTHORITY;
    AVAIdentityRegistry public immutable IDENTITY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGES;
    AVADisclosurePolicyRegistry private immutable DISCLOSURE;
    AVAApplicationRegistry private immutable APPLICATION_REGISTRY;
    AVADispatchTrackGuard public immutable TRACK_GUARD;
    AVANoticeObligationExtension public immutable NOTICE_EXTENSION;

    bytes32 public immutable APP_ID;
    bytes32 public immutable WORKFLOW_KEY;
    bytes32 public immutable BRIDGE_ROLE_KEY;
    bytes32 public immutable RESOLVER_ROLE_KEY;
    bytes32 public immutable STAY_ACTION_KEY;
    bytes32 public immutable AUTHORISE_ACTION_KEY;

    uint256 public packageId;
    uint256 public disclosurePolicyId;
    uint64 public activeChallengeWindow;
    AVACommitmentRuleLib.RuleConfig public activeRule;

    mapping(uint256 => BatchRecord) public batches;
    mapping(bytes32 => mapping(uint64 => bool)) public attemptConsumed;
    mapping(bytes32 => bool) public scopeCancelled;
    mapping(bytes32 => bool) public obligationCancelled;
    mapping(bytes32 => uint256) public materializedStateId;

    mapping(bytes32 => uint256) public activeStayCount;
    mapping(bytes32 => mapping(bytes32 => bool)) public stayActive;
    mapping(bytes32 => uint256) public activeObligationStayCount;
    mapping(bytes32 => mapping(bytes32 => bool)) public obligationStayActive;

    error EmptyValue();
    error InvalidCoreBinding();
    error NotAuthorisedAdmin(address caller);
    error NotAuthorisedStayActor(address caller);
    error AlreadyConfigured();
    error NotConfigured();
    error InvalidRuleConfig();
    error InvalidDaPayload();
    error EmptyBatch();
    error BatchTooLarge();
    error HandoffEpochLengthMismatch(uint256 expected, uint256 actual);
    error AuthExpired(uint64 authDeadline, uint64 nowTs);
    error BatchAlreadySettled(uint256 batchId);
    error InactiveRulePackage(uint256 expected, uint256 active);
    error UnauthorisedBatchAuthoriser(address authoriser);
    error InvalidAuthoriserSignature(address authoriser);
    error RuleViolation(uint16 slot, uint8 reasonCode);
    error StayAlreadyActive(bytes32 targetId, bytes32 stayId);
    error StayNotActive(bytes32 targetId, bytes32 stayId);
    error ObligationAlreadyConsumed(bytes32 obligationId);
    error BatchNotSettled(uint256 batchId);
    error ChallengeWindowExpired(uint256 batchId, uint64 deadline, uint64 nowTs);
    error InvalidMerkleProof();
    error AlreadyMaterialized(bytes32 leafKey, uint256 stateId);
    error LeafAttemptExcluded(bytes32 obligationId, uint64 leafEpoch, uint64 currentEpoch);
    error MissingBridgeIdentity();
    error OriginReadFailed(uint256 originStateId);

    event CoreConfigBound(uint256 indexed packageId, uint256 indexed disclosurePolicyId);
    event ActiveRuleConfigured(
        uint8 approvalRule, uint8 assessmentRule, bool requireActiveSubjectOnS, bytes32 ruleConfigHash
    );
    event ChallengeWindowConfigured(uint64 windowSeconds);
    event StayImposed(
        bytes32 indexed scopeId, bytes32 indexed stayId, bytes32 reasonHash, address indexed actor, uint256 activeCount
    );
    event StayLifted(bytes32 indexed scopeId, bytes32 indexed stayId, address indexed actor, uint256 activeCount);
    event ObligationStayImposed(
        bytes32 indexed obligationId,
        bytes32 indexed stayId,
        bytes32 reasonHash,
        address indexed actor,
        uint256 activeCount
    );
    event ObligationStayLifted(
        bytes32 indexed obligationId, bytes32 indexed stayId, address indexed actor, uint256 activeCount
    );
    event ScopeCancelled(bytes32 indexed scopeId, bytes32 reasonHash, address indexed actor);
    event ObligationCancelled(bytes32 indexed obligationId, bytes32 reasonHash, address indexed actor);
    event BatchNoticeMaterializationDeferred(
        uint256 indexed batchId, uint64 indexed originStateId, uint64 originTransitionId, uint256 obligationCount
    );
    event BatchSettled(
        uint256 indexed batchId,
        uint8 approvalRule,
        uint8 assessmentRule,
        bool requireActiveSubjectOnS,
        bytes32 ruleConfigHash,
        bytes32 batchFormationRoot,
        bytes32 batchEffectRoot,
        uint256 noticeMask,
        uint40 minDueTick,
        uint16 activeCount,
        uint16 itemCount,
        uint8 merkleDepth,
        uint64 challengeWindow,
        address indexed authoriser,
        bytes32 daHash
    );
    event LeafMaterialized(
        uint256 indexed batchId,
        uint256 indexed leafIndex,
        uint256 indexed recognisedStateId,
        bytes32 obligationId,
        bytes32 effectHash,
        bool noticeDue,
        bool dependencyPinned,
        address caller
    );

    constructor(
        AVAGovernanceKernel kernel_,
        AVADispatchTrackGuard trackGuard_,
        AVANoticeObligationExtension noticeExtension_,
        bytes32 appId_,
        bytes32 workflowKey_,
        bytes32 bridgeRoleKey_,
        bytes32 resolverRoleKey_,
        bytes32 stayActionKey_,
        bytes32 authoriseActionKey_
    ) {
        if (
            address(kernel_) == address(0) || address(trackGuard_) == address(0) || appId_ == bytes32(0)
                || workflowKey_ == bytes32(0) || bridgeRoleKey_ == bytes32(0) || resolverRoleKey_ == bytes32(0)
                || stayActionKey_ == bytes32(0) || authoriseActionKey_ == bytes32(0)
        ) {
            revert EmptyValue();
        }
        if (
            !AVACoreTypes.hasContractCode(address(kernel_)) || !AVACoreTypes.hasContractCode(address(trackGuard_))
                || (address(noticeExtension_) != address(0) && !AVACoreTypes.hasContractCode(address(noticeExtension_)))
        ) {
            revert InvalidCoreBinding();
        }
        AVAAuthorityMatrix authority_ = kernel_.AUTHORITY_MATRIX();
        if (trackGuard_.APP_ID() != appId_ || address(trackGuard_.AUTHORITY_MATRIX()) != address(authority_)) {
            revert InvalidCoreBinding();
        }
        try trackGuard_.effectiveProducedRecord(bytes32(0)) returns (
            bool produced, bool disputed, bytes32 effectHash, uint48 occurredAt, uint64 latestCorrectionId
        ) {
            if (produced || disputed || effectHash != bytes32(0) || occurredAt != 0 || latestCorrectionId != 0) {
                revert InvalidCoreBinding();
            }
        } catch {
            revert InvalidCoreBinding();
        }
        try authority_.permissionState(appId_, bytes32(0), bytes32(0)) returns (bool allowed, uint64) {
            if (allowed) revert InvalidCoreBinding();
        } catch {
            revert InvalidCoreBinding();
        }
        AVACoreRulePackageRegistry rulePackages_ = kernel_.RULE_PACKAGE_REGISTRY();
        if (
            !_supportsZeroUnknownRefProbe(address(kernel_), AVAGovernanceKernel.fetchSourceStateTuple.selector)
                || !_supportsZeroUnknownRefProbe(
                    address(rulePackages_), AVACoreRulePackageRegistry.hasVerifiedPackageDrift.selector
                )
        ) revert InvalidCoreBinding();
        if (
            address(noticeExtension_) != address(0)
                && (noticeExtension_.APP_ID() != appId_ || address(noticeExtension_.KERNEL()) != address(kernel_))
        ) {
            revert InvalidCoreBinding();
        }

        KERNEL = kernel_;
        DEPENDENCIES = kernel_.DEPENDENCIES();
        EVIDENCE = kernel_.EVIDENCE_REGISTRY();
        AUTHORITY = authority_;
        IDENTITY = kernel_.IDENTITY_REGISTRY();
        RULE_PACKAGES = rulePackages_;
        DISCLOSURE = kernel_.DISCLOSURE_REGISTRY();
        APPLICATION_REGISTRY = authority_.APPLICATION_REGISTRY();
        TRACK_GUARD = trackGuard_;
        NOTICE_EXTENSION = noticeExtension_;

        APP_ID = appId_;
        WORKFLOW_KEY = workflowKey_;
        BRIDGE_ROLE_KEY = bridgeRoleKey_;
        RESOLVER_ROLE_KEY = resolverRoleKey_;
        STAY_ACTION_KEY = stayActionKey_;
        AUTHORISE_ACTION_KEY = authoriseActionKey_;

        INITIAL_CHAIN_ID = block.chainid;
        INITIAL_DOMAIN_SEPARATOR = _computeDomainSeparator();
    }

    function bindCoreConfig(uint256 packageId_, uint256 disclosurePolicyId_) external {
        _requireAdmin();
        if (packageId != 0) revert AlreadyConfigured();
        if (packageId_ == 0 || disclosurePolicyId_ == 0) revert EmptyValue();
        if (!_verifyPackageBinding(packageId_)) revert InvalidCoreBinding();
        DISCLOSURE.requireActivePolicyReference(disclosurePolicyId_, APP_ID);
        packageId = packageId_;
        disclosurePolicyId = disclosurePolicyId_;
        emit CoreConfigBound(packageId_, disclosurePolicyId_);
    }

    function setActiveRule(uint8 approvalRule, uint8 assessmentRule, bool requireActiveSubjectOnS) external {
        _requireAdmin();
        _setActiveRule(approvalRule, assessmentRule, requireActiveSubjectOnS);
    }

    /// @notice Switches `approvalRule` while retaining `assessmentRule` and `requireActiveSubjectOnS`.
    function switchApprovalRule(uint8 newApprovalRule) external {
        _requireAdmin();
        AVACommitmentRuleLib.RuleConfig memory cur = activeRule;
        _setActiveRule(newApprovalRule, cur.assessmentRule, cur.requireActiveSubjectOnS);
    }

    function setChallengeWindow(uint64 windowSeconds) external {
        _requireAdmin();
        activeChallengeWindow = windowSeconds;
        emit ChallengeWindowConfigured(windowSeconds);
    }

    function imposeStay(bytes32 scopeId, bytes32 stayId, bytes32 reasonHash) external {
        _requireAdminOrResolver();
        uint256 count = _imposeStay(stayActive, activeStayCount, scopeId, stayId, reasonHash);
        emit StayImposed(scopeId, stayId, reasonHash, msg.sender, count);
    }

    function liftStay(bytes32 scopeId, bytes32 stayId) external {
        _requireAdminOrResolver();
        uint256 count = _liftStay(stayActive, activeStayCount, scopeId, stayId);
        emit StayLifted(scopeId, stayId, msg.sender, count);
    }

    function imposeObligationStay(bytes32 obligationId, bytes32 stayId, bytes32 reasonHash) external {
        _requireAdminOrResolver();
        _requireNotConsumed(obligationId);
        uint256 count = _imposeStay(obligationStayActive, activeObligationStayCount, obligationId, stayId, reasonHash);
        emit ObligationStayImposed(obligationId, stayId, reasonHash, msg.sender, count);
    }

    function liftObligationStay(bytes32 obligationId, bytes32 stayId) external {
        _requireAdminOrResolver();
        uint256 count = _liftStay(obligationStayActive, activeObligationStayCount, obligationId, stayId);
        emit ObligationStayLifted(obligationId, stayId, msg.sender, count);
    }

    function cancelScope(bytes32 scopeId, bytes32 reasonHash) external {
        _requireAdminOrResolver();
        if (scopeId == bytes32(0) || reasonHash == bytes32(0)) revert EmptyValue();
        scopeCancelled[scopeId] = true;
        emit ScopeCancelled(scopeId, reasonHash, msg.sender);
    }

    function cancelObligation(bytes32 obligationId, bytes32 reasonHash) external {
        _requireAdminOrResolver();
        if (obligationId == bytes32(0) || reasonHash == bytes32(0)) revert EmptyValue();
        _requireNotConsumed(obligationId);
        obligationCancelled[obligationId] = true;
        emit ObligationCancelled(obligationId, reasonHash, msg.sender);
    }

    /// @notice Returns true while `obligationId` is actively dispatched or permanently produced in `TRACK_GUARD`.
    function isObligationConsumed(bytes32 obligationId) public view returns (bool) {
        if (obligationId == bytes32(0)) return false;
        (, uint8 stage,) = _readDispatchState(obligationId);
        return stage == STAGE_PRODUCED || stage == STAGE_DISPATCHED;
    }

    /// @notice Alias for `isObligationConsumed`.
    function consumed(bytes32 obligationId) external view returns (bool) {
        return isObligationConsumed(obligationId);
    }

    /// @notice Derives the canonical domain-separated recipient digest pinned from formation identity.
    function deriveRecipientHash(bytes32 subjectId, address account) public pure returns (bytes32 digest) {
        bytes32 domain = "ava.commitment.recipient.v1";
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 0x60)
            mstore(add(ptr, 0x20), subjectId)
            mstore(add(ptr, 0x40), and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x60), 27)
            mstore(add(ptr, 0x80), domain)
            digest := keccak256(ptr, 0xa0)
        }
    }

    function isObligationBlocked(bytes32 obligationId, bytes32 caseScope, bytes32 enclosingScope)
        public
        view
        returns (bool)
    {
        return (obligationId != bytes32(0) && activeObligationStayCount[obligationId] > 0)
            || (caseScope != bytes32(0) && activeStayCount[caseScope] > 0)
            || (enclosingScope != bytes32(0) && activeStayCount[enclosingScope] > 0);
    }

    /// @notice Returns true iff `originStateId` belongs to `APP_ID`, remains `Vested` at `originTransitionId`,
    ///         its evidence receipt remains available for its package, and its upstream Core dependencies remain current.
    function isAssessmentCurrent(uint256 originStateId, uint256 originTransitionId) public view returns (bool) {
        return _checkOriginAssessment(originStateId, originTransitionId, false);
    }

    function domainSeparator() public view returns (bytes32) {
        return block.chainid == INITIAL_CHAIN_ID ? INITIAL_DOMAIN_SEPARATOR : _computeDomainSeparator();
    }

    function _computeDomainSeparator() private view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this))
        );
    }

    function leafKeyFor(uint256 batchId, uint256 leafIndex) public pure returns (bytes32) {
        bytes32 key;
        assembly ("memory-safe") {
            mstore(0x00, batchId)
            mstore(0x20, leafIndex)
            key := keccak256(0x00, 0x40)
        }
        return key;
    }

    function batchRuleConfig(uint256 batchId)
        external
        view
        returns (
            uint8 approvalRule,
            uint8 assessmentRule,
            bool requireActiveSubjectOnS,
            uint64 challengeWindow,
            bytes32 ruleConfigHash
        )
    {
        BatchRecord storage b = batches[batchId];
        return (b.approvalRule, b.assessmentRule, b.requireActiveSubjectOnS, b.challengeWindow, b.ruleConfigHash);
    }

    function computeFormationMetaHash(
        bytes32 termsHash,
        bytes32 caseScope,
        bytes32 enclosingScope,
        address allocator,
        bytes32 allocatorRoleKey,
        bytes32 allocatorActionKey,
        bytes32 expectedSubjectId,
        address executor,
        uint40 selectedAt
    ) external pure returns (bytes32) {
        return _formationMetaHash(
            termsHash,
            caseScope,
            enclosingScope,
            allocator,
            allocatorRoleKey,
            allocatorActionKey,
            expectedSubjectId,
            executor,
            selectedAt
        );
    }

    function computeFormationRoot(uint256 batchId, bytes calldata daPayload)
        external
        view
        returns (bytes32 batchFormationRoot, uint16 itemCount, bytes32 daHash)
    {
        return _computeFormationRootWithMeta(batchId, daPayload);
    }

    function batchFormationAuthDigest(
        uint256 batchId,
        bytes32 batchFormationRoot,
        uint16 itemCount,
        bytes32 daHash,
        bytes32 handoffEpochsHash,
        BatchAuth calldata auth
    ) external view returns (bytes32) {
        return _batchFormationAuthDigest(
            packageId, batchId, batchFormationRoot, itemCount, daHash, handoffEpochsHash, auth
        );
    }

    /// @notice Settles an AVAB v1 batch after verifying the authoriser signature, active rule
    ///         package and authority, commitment rule v1 predicates, and track-guard exclusion.
    /// @dev Sets `leaf.noticeDue = !isAssessmentCurrent(originStateId, originTransitionId)` and
    ///      flushes grouped notices for up to `MAX_AUTO_NOTICE_ORIGINS` unique downgraded origins via
    ///      `NOTICE_EXTENSION.tryMaterializeNoticesForOrigin`, emitting `BatchNoticeMaterializationDeferred`
    ///      for any additional origins so block gas stays bounded.
    function settleBatch(
        uint256 batchId,
        bytes calldata daPayload,
        uint64[] calldata expectedHandoffEpochs,
        BatchAuth calldata auth,
        bytes calldata signature
    ) external {
        uint256 pkgId = packageId;
        if (pkgId == 0) revert NotConfigured();
        if (block.timestamp > auth.authDeadline) revert AuthExpired(auth.authDeadline, uint64(block.timestamp));
        if (batches[batchId].settledAt != 0) revert BatchAlreadySettled(batchId);

        uint256 activePkg = RULE_PACKAGES.getActivePackageId(APP_ID, WORKFLOW_KEY);
        if (activePkg != pkgId) revert InactiveRulePackage(pkgId, activePkg);

        if (
            !AUTHORITY.isAuthorisedSubject(
                auth.authoriser, APP_ID, auth.authoriserRoleKey, AUTHORISE_ACTION_KEY, auth.authoriserAuthorityId
            )
        ) {
            revert UnauthorisedBatchAuthoriser(auth.authoriser);
        }

        (bytes32 batchFormationRoot, uint16 itemCount, bytes32 daHash) =
            _computeFormationRootWithMeta(batchId, daPayload);
        if (expectedHandoffEpochs.length != itemCount) {
            revert HandoffEpochLengthMismatch(itemCount, expectedHandoffEpochs.length);
        }

        bytes32 digest = _batchFormationAuthDigest(
            pkgId, batchId, batchFormationRoot, itemCount, daHash, keccak256(abi.encode(expectedHandoffEpochs)), auth
        );
        if (!SignatureChecker.isValidSignatureNow(auth.authoriser, digest, signature)) {
            revert InvalidAuthoriserSignature(auth.authoriser);
        }

        AVACommitmentRuleLib.RuleConfig memory cfg = activeRule;
        bytes32 cfgHash = AVACommitmentRuleLib.ruleConfigHash(cfg);

        (bytes32 batchEffectRoot, uint256 noticeMask, uint40 minDueTick, uint16 activeCount, uint8 depth) =
            _evaluateCommitAndFold(batchId, cfg, itemCount, daPayload, expectedHandoffEpochs);

        uint64 win = activeChallengeWindow;
        batches[batchId] = BatchRecord({
            approvalRule: cfg.approvalRule,
            assessmentRule: cfg.assessmentRule,
            requireActiveSubjectOnS: cfg.requireActiveSubjectOnS,
            challengeWindow: win,
            authoriser: auth.authoriser,
            ruleConfigHash: cfgHash,
            batchFormationRoot: batchFormationRoot,
            batchEffectRoot: batchEffectRoot,
            daHash: daHash,
            noticeMask: noticeMask,
            minDueTick: minDueTick,
            settledAt: uint64(block.timestamp),
            activeCount: activeCount,
            itemCount: itemCount,
            merkleDepth: depth
        });

        emit BatchSettled(
            batchId,
            cfg.approvalRule,
            cfg.assessmentRule,
            cfg.requireActiveSubjectOnS,
            cfgHash,
            batchFormationRoot,
            batchEffectRoot,
            noticeMask,
            minDueTick,
            activeCount,
            itemCount,
            depth,
            win,
            auth.authoriser,
            daHash
        );
    }

    /// @notice Verifies a settled leaf inclusion proof and notice-mask bit against `batchId`.
    function verifyLeafProof(
        uint256 batchId,
        uint256 leafIndex,
        SettledCommitmentLeaf calldata leaf,
        bytes32[] calldata siblings
    ) external view returns (bool) {
        return _verifyLeaf(batches[batchId], leafIndex, leaf, siblings);
    }

    /// @notice Materializes one Merkle-proven settled leaf into Core as a Challengeable recognised state
    ///         within the batch's snapshotted challenge window, pinning `(originStateId, originTransitionId)`
    ///         in `AVARecognitionDependencies` whenever the origin assessment is currently live and verifiable.
    function materializeLeaf(
        uint256 batchId,
        uint256 leafIndex,
        SettledCommitmentLeaf calldata leaf,
        bytes32[] calldata siblings
    ) external returns (uint256 recognisedStateId) {
        BatchRecord storage batch = batches[batchId];
        uint64 settledAt = batch.settledAt;
        if (settledAt == 0) revert BatchNotSettled(batchId);
        uint64 challengeWindow = batch.challengeWindow;
        if (challengeWindow != 0) {
            uint256 deadline = uint256(settledAt) + uint256(challengeWindow);
            if (block.timestamp > deadline) {
                uint64 capped = deadline > type(uint64).max ? type(uint64).max : uint64(deadline);
                revert ChallengeWindowExpired(batchId, capped, uint64(block.timestamp));
            }
        }

        bytes32 leafKey = leafKeyFor(batchId, leafIndex);
        uint256 existing = materializedStateId[leafKey];
        if (existing != 0) revert AlreadyMaterialized(leafKey, existing);

        if (!_verifyLeaf(batch, leafIndex, leaf, siblings)) revert InvalidMerkleProof();

        (uint8 activeTrack, uint8 stage, uint64 currentHandoffEpoch) = _readDispatchState(leaf.obligationId);
        if (
            activeTrack != TRACK_BATCH_COMMITMENT || (stage != STAGE_DISPATCHED && stage != STAGE_PRODUCED)
                || currentHandoffEpoch != leaf.handoffEpoch
        ) {
            revert LeafAttemptExcluded(leaf.obligationId, leaf.handoffEpoch, currentHandoffEpoch);
        }
        if (stage == STAGE_PRODUCED) {
            (, bool disputed, bytes32 effectiveEffectHash,,) = TRACK_GUARD.effectiveProducedRecord(leaf.obligationId);
            if (disputed || effectiveEffectHash != leaf.effectHash) {
                revert LeafAttemptExcluded(leaf.obligationId, leaf.handoffEpoch, currentHandoffEpoch);
            }
        }

        uint256 pkgId = packageId;
        uint256 discId = disclosurePolicyId;

        bytes32 bridgeSubj = IDENTITY.subjectOf(address(this), APP_ID, BRIDGE_ROLE_KEY);
        if (bridgeSubj == bytes32(0)) revert MissingBridgeIdentity();

        // Reserve leafKey before external Core/module calls to prevent re-entrant materialization.
        materializedStateId[leafKey] = type(uint256).max;

        bytes32 leafCommitment = _hashLeafCalldata(leaf);
        uint256 evidenceId = EVIDENCE.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP_ID,
                workflowKey: WORKFLOW_KEY,
                packageId: pkgId,
                roleKey: BRIDGE_ROLE_KEY,
                subjectId: bridgeSubj,
                commitment: keccak256(
                    abi.encode(
                        "ava.batch-commitment.settled-leaf.v1",
                        batchId,
                        leafIndex,
                        batch.batchFormationRoot,
                        batch.batchEffectRoot,
                        leafCommitment
                    )
                ),
                evidenceTypeHash: LEAF_EVIDENCE_TYPE,
                disclosurePolicyId: discId,
                authorityId: bridgeSubj,
                uri: "local:ava-batch-commitment/settled-leaf"
            })
        );

        AVAGovernanceKernel.GovernedObjectInput memory objInput = AVAGovernanceKernel.GovernedObjectInput({
            appId: APP_ID,
            workflowKey: WORKFLOW_KEY,
            packageId: pkgId,
            roleKey: BRIDGE_ROLE_KEY,
            objectTypeKey: OBJECT_TYPE,
            objectCommitment: leafCommitment,
            parentObjectId: 0,
            subjectId: bridgeSubj,
            evidenceReceiptId: evidenceId,
            disclosurePolicyId: discId,
            metadataHash: leaf.effectHash,
            authorityId: bridgeSubj,
            uri: ""
        });

        bool dependencyPinned = _checkOriginAssessment(leaf.originStateId, leaf.originTransitionId, true);
        uint256 objectId;
        if (dependencyPinned) {
            AVACoreTypes.SourceOccurrence[] memory deps = new AVACoreTypes.SourceOccurrence[](1);
            deps[0] = AVACoreTypes.SourceOccurrence({
                recognisedStateId: leaf.originStateId, transitionId: leaf.originTransitionId
            });
            try KERNEL.registerGovernedObjectWithDependencies(objInput, deps) returns (uint256 id) {
                objectId = id;
            } catch (bytes memory reason) {
                if (!_canDegradeDependencyPin(leaf.originStateId, leaf.originTransitionId, reason)) {
                    _rethrow(reason);
                }
                dependencyPinned = false;
                objectId = KERNEL.registerGovernedObject(objInput);
            }
        } else {
            objectId = KERNEL.registerGovernedObject(objInput);
        }

        recognisedStateId = KERNEL.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: BRIDGE_ROLE_KEY,
                authorityId: bridgeSubj,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: REASON_MATERIALIZE,
                reasonURI: ""
            }),
            REASON_MATERIALIZE_CHALLENGEABLE,
            ""
        );

        materializedStateId[leafKey] = recognisedStateId;
        emit LeafMaterialized(
            batchId,
            leafIndex,
            recognisedStateId,
            leaf.obligationId,
            leaf.effectHash,
            leaf.noticeDue,
            dependencyPinned,
            msg.sender
        );
    }

    function _extractInvalidStateId(bytes memory reason) private pure returns (bool ok, uint256 id) {
        bytes4 invalidStateSel = AVACoreTypes.InvalidState.selector;
        assembly ("memory-safe") {
            if eq(mload(reason), 0x24) {
                if eq(and(mload(add(reason, 0x20)), shl(224, 0xffffffff)), invalidStateSel) {
                    ok := 1
                    id := mload(add(reason, 0x24))
                }
            }
        }
    }

    function _rethrow(bytes memory reason) private pure {
        assembly ("memory-safe") {
            revert(add(reason, 0x20), mload(reason))
        }
    }

    function _isVerifiedPackageDrift(uint256 pkgId) private view returns (bool drifted) {
        address registry = address(RULE_PACKAGES);
        bytes4 driftSel = AVACoreRulePackageRegistry.hasVerifiedPackageDrift.selector;
        assembly ("memory-safe") {
            mstore(0x00, driftSel)
            mstore(0x04, pkgId)
            let ok := staticcall(gas(), registry, 0x00, 0x24, 0x00, 0x20)
            if and(ok, eq(returndatasize(), 0x20)) {
                drifted := eq(mload(0x00), 1)
            }
        }
    }

    function _stateTupleWord(uint256 stateId) private view returns (uint256 word) {
        address kernelAddr = address(KERNEL);
        bytes4 sel = AVAGovernanceKernel.fetchSourceStateTuple.selector;
        bool ok;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            mstore(0x04, stateId)
            let ptr := mload(0x40)
            let callOk := staticcall(gas(), kernelAddr, 0x00, 0x24, ptr, 0x60)
            ok := and(callOk, eq(returndatasize(), 0x60))
            if ok { word := mload(ptr) }
        }
        if (!ok) revert OriginReadFailed(stateId);
    }

    function _transitionDecisionPackageId(uint256 transitionId) private view returns (uint256 decPkgId) {
        address kernelAddr = address(KERNEL);
        bytes4 sel = AVAGovernanceKernel.getRecognisedStateTransitionReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            mstore(0x04, transitionId)
            let ptr := mload(0x40)
            let ok := staticcall(gas(), kernelAddr, 0x00, 0x24, ptr, 0x1e0)
            if and(ok, eq(returndatasize(), 0x1e0)) {
                decPkgId := mload(add(ptr, 0xc0))
            }
        }
    }

    function _canDegradeDependencyPin(uint256 originStateId, uint256 originTransitionId, bytes memory reason)
        private
        view
        returns (bool)
    {
        (bool isInvalidState, uint256 errId) = _extractInvalidStateId(reason);
        if (!isInvalidState) return false;
        uint256 originWord = _stateTupleWord(originStateId);
        uint256 originObjId = originWord & 0xffffffffff;
        uint256 originPkgId = (originWord >> 120) & 0xffffffffff;
        if (errId == KERNEL.nextGovernedObjectId()) {
            address depsAddr = address(DEPENDENCIES);
            bytes4 curSel = AVARecognitionDependencies.dependenciesCurrentForVerifiedObject.selector;
            bytes32 appId = APP_ID;
            bool confirmedNonCurrent;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, curSel)
                mstore(add(ptr, 0x04), originObjId)
                mstore(add(ptr, 0x24), appId)
                let ok := staticcall(gas(), depsAddr, ptr, 0x44, 0x00, 0x20)
                if and(ok, eq(returndatasize(), 0x20)) {
                    confirmedNonCurrent := iszero(mload(0x00))
                }
            }
            if (confirmedNonCurrent || _walkOriginClosure(originObjId, 0, true)) return true;
        }
        if (!_isVerifiedPackageDrift(errId)) return false;
        if (errId == originPkgId || _transitionDecisionPackageId(originTransitionId) == errId) return true;
        return _walkOriginClosure(originObjId, errId, false);
    }

    function _walkOriginClosure(uint256 originObjId, uint256 targetPkgId, bool checkBudgetOverflow)
        private
        view
        returns (bool)
    {
        uint256 maxTraversal = DEPENDENCIES.MAX_TRAVERSAL();
        address depsAddr = address(DEPENDENCIES);
        bytes4 getDepsSel = AVARecognitionDependencies.getDependencies.selector;
        uint256[] memory pending = new uint256[](maxTraversal + 1);
        uint256[] memory expanded = new uint256[](maxTraversal + 1);
        pending[0] = originObjId;
        uint256 pendingCount = 1;
        uint256 expandedCount;
        uint256 traversed = 1;
        while (pendingCount != 0) {
            uint256 parent;
            unchecked {
                parent = pending[--pendingCount];
            }
            bool seen;
            for (uint256 k; k < expandedCount;) {
                if (expanded[k] == parent) {
                    seen = true;
                    break;
                }
                unchecked {
                    ++k;
                }
            }
            if (seen) continue;
            if (expandedCount > maxTraversal) return checkBudgetOverflow;
            expanded[expandedCount] = parent;
            unchecked {
                ++expandedCount;
            }
            uint256 edgeCount;
            uint256 depData;
            uint256 retPtr;
            assembly ("memory-safe") {
                mstore(0x00, getDepsSel)
                mstore(0x04, parent)
                let ok := staticcall(gas(), depsAddr, 0x00, 0x24, 0x00, 0x00)
                let rsize := returndatasize()
                if iszero(ok) {
                    let errPtr := mload(0x40)
                    returndatacopy(errPtr, 0, rsize)
                    revert(errPtr, rsize)
                }
                if lt(rsize, 0x40) { revert(0, 0) }
                retPtr := mload(0x40)
                returndatacopy(retPtr, 0, rsize)
                let arrOff := mload(retPtr)
                if or(gt(arrOff, sub(rsize, 0x20)), gt(arrOff, 0xffffffff)) { revert(0, 0) }
                let lenPtr := add(retPtr, arrOff)
                edgeCount := mload(lenPtr)
                depData := add(lenPtr, 0x20)
                if or(gt(edgeCount, 0xffff), gt(add(add(arrOff, 0x20), shl(6, edgeCount)), rsize)) { revert(0, 0) }
                // Advance free memory pointer (32-byte aligned) past the returned buffer while edges are scanned.
                mstore(0x40, add(retPtr, and(add(rsize, 0x1f), not(0x1f))))
            }
            for (uint256 i; i < edgeCount;) {
                unchecked {
                    ++traversed;
                }
                if (traversed > maxTraversal) return checkBudgetOverflow;
                uint256 stId;
                uint256 txId;
                assembly ("memory-safe") {
                    let elem := add(depData, shl(6, i))
                    stId := mload(elem)
                    txId := mload(add(elem, 0x20))
                }
                uint256 stWord = _stateTupleWord(stId);
                if (!checkBudgetOverflow) {
                    if (((stWord >> 120) & 0xffffffffff) == targetPkgId || _transitionDecisionPackageId(txId) == targetPkgId)
                    {
                        return true;
                    }
                }
                if (pendingCount > maxTraversal) return checkBudgetOverflow;
                pending[pendingCount] = stWord & 0xffffffffff;
                unchecked {
                    ++pendingCount;
                    ++i;
                }
            }
            // Reclaim per-node `getDependencies` scratch buffer; no escaping memory allocation may be added inside the loop above.
            assembly ("memory-safe") {
                mstore(0x40, retPtr)
            }
        }
        return false;
    }

    function _supportsZeroUnknownRefProbe(address target, bytes4 selector) private view returns (bool supported) {
        bytes4 unknownRefSel = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, selector)
            mstore(0x04, 0)
            let success := staticcall(gas(), target, 0x00, 0x24, 0x00, 0x00)
            if and(iszero(success), eq(returndatasize(), 0x24)) {
                returndatacopy(0x00, 0x00, 0x24)
                supported := and(eq(and(mload(0x00), shl(224, 0xffffffff)), unknownRefSel), iszero(mload(0x04)))
            }
        }
    }

    function _checkOriginAssessment(
        uint256 originStateId,
        uint256 originTransitionId,
        bool forDependencyPin
    ) private view returns (bool) {
        if (originStateId == 0 || originTransitionId == 0) return false;
        address kernelAddr = address(KERNEL);
        bytes32 expectedAppId = APP_ID;
        uint256 verificationStage = uint256(AVACoreTypes.Stage.Verification);
        uint256 maxStage = uint256(type(AVACoreTypes.Stage).max);
        uint256 vestedStatus = uint256(AVACoreTypes.RecognisedStateStatus.Vested);
        uint256 restoredStatus = uint256(AVACoreTypes.RecognisedStateStatus.Restored);
        uint256 maxStatus = uint256(type(AVACoreTypes.RecognisedStateStatus).max);
        bytes4 sel = AVAGovernanceKernel.fetchSourceStateTuple.selector;
        bytes4 unknownRefSel = AVACoreTypes.UnknownReference.selector;
        bool readFailed;
        bool stateOk;
        uint256 govObjId;
        uint256 pkgId;
        uint256 evId;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            mstore(0x04, originStateId)
            let ptr := mload(0x40)
            let ok := staticcall(gas(), kernelAddr, 0x00, 0x24, 0x00, 0x00)
            switch ok
            case 1 {
                switch eq(returndatasize(), 0x60)
                case 1 {
                    returndatacopy(ptr, 0x00, 0x60)
                    let stateWord := mload(ptr)
                    let gotAppId := mload(add(ptr, 0x20))
                    let gotWorkflowKey := mload(add(ptr, 0x40))
                    let gId := and(stateWord, 0xffffffffff)
                    let firstTx := and(shr(40, stateWord), 0xffffffffff)
                    let lastTx := and(shr(80, stateWord), 0xffffffffff)
                    let pId := and(shr(120, stateWord), 0xffffffffff)
                    let eId := and(shr(160, stateWord), 0xffffffffff)
                    let discId := and(shr(200, stateWord), 0xffffffffff)
                    let stStage := and(shr(240, stateWord), 0xff)
                    let stStatus := and(shr(248, stateWord), 0xff)
                    let malformed := or(
                        or(or(iszero(gId), iszero(firstTx)), or(lt(lastTx, firstTx), iszero(pId))),
                        or(
                            or(or(iszero(eId), iszero(discId)), or(iszero(gotAppId), iszero(gotWorkflowKey))),
                            or(or(iszero(stStage), gt(stStage, maxStage)), or(iszero(stStatus), gt(stStatus, maxStatus)))
                        )
                    )
                    switch malformed
                    case 1 {
                        readFailed := 1
                    }
                    default {
                        if and(eq(gotAppId, expectedAppId), eq(lastTx, originTransitionId)) {
                            let statusMatch := eq(stStatus, vestedStatus)
                            if forDependencyPin {
                                statusMatch := and(
                                    eq(stStage, verificationStage),
                                    or(statusMatch, eq(stStatus, restoredStatus))
                                )
                            }
                            if statusMatch {
                                govObjId := gId
                                pkgId := pId
                                evId := eId
                                stateOk := 1
                            }
                        }
                    }
                }
                default {
                    readFailed := 1
                }
            }
            default {
                readFailed := 1
                if eq(returndatasize(), 0x24) {
                    returndatacopy(0x00, 0x00, 0x24)
                    if and(eq(and(mload(0x00), shl(224, 0xffffffff)), unknownRefSel), eq(mload(0x04), originStateId)) {
                        readFailed := 0 // Confirmed UnknownReference(originStateId)
                    }
                }
            }
        }
        if (readFailed) revert OriginReadFailed(originStateId);
        if (!stateOk) return false;
        if (forDependencyPin) {
            try EVIDENCE.isEvidenceAvailableForPackage(evId, pkgId) returns (bool available) {
                return available;
            } catch (bytes memory err) {
                (bool isInvalidState, uint256 errId) = _extractInvalidStateId(err);
                if (isInvalidState && errId == pkgId && _isVerifiedPackageDrift(pkgId)) {
                    return false;
                }
                _rethrow(err);
            }
        }
        if (!EVIDENCE.isEvidenceAvailableForPackage(evId, pkgId)) return false;
        return DEPENDENCIES.dependenciesCurrentForVerifiedObject(govObjId, APP_ID);
    }

    function _setActiveRule(uint8 approvalRule, uint8 assessmentRule, bool requireActiveSubjectOnS) private {
        if (
            approvalRule > AVACommitmentRuleLib.RULE_UNINTERRUPTED
                || assessmentRule > AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION
        ) {
            revert InvalidRuleConfig();
        }
        AVACommitmentRuleLib.RuleConfig memory cfg = AVACommitmentRuleLib.RuleConfig({
            approvalRule: approvalRule,
            assessmentRule: assessmentRule,
            requireActiveSubjectOnS: requireActiveSubjectOnS
        });
        activeRule = cfg;
        emit ActiveRuleConfigured(
            approvalRule, assessmentRule, requireActiveSubjectOnS, AVACommitmentRuleLib.ruleConfigHash(cfg)
        );
    }

    function _imposeStay(
        mapping(bytes32 => mapping(bytes32 => bool)) storage activeMap,
        mapping(bytes32 => uint256) storage countMap,
        bytes32 targetId,
        bytes32 stayId,
        bytes32 reasonHash
    ) private returns (uint256 count) {
        if (targetId == bytes32(0) || stayId == bytes32(0) || reasonHash == bytes32(0)) revert EmptyValue();
        if (activeMap[targetId][stayId]) revert StayAlreadyActive(targetId, stayId);
        activeMap[targetId][stayId] = true;
        unchecked {
            count = countMap[targetId] + 1;
        }
        countMap[targetId] = count;
    }

    function _liftStay(
        mapping(bytes32 => mapping(bytes32 => bool)) storage activeMap,
        mapping(bytes32 => uint256) storage countMap,
        bytes32 targetId,
        bytes32 stayId
    ) private returns (uint256 count) {
        if (targetId == bytes32(0) || stayId == bytes32(0)) revert EmptyValue();
        if (!activeMap[targetId][stayId]) revert StayNotActive(targetId, stayId);
        activeMap[targetId][stayId] = false;
        unchecked {
            count = countMap[targetId] - 1;
        }
        countMap[targetId] = count;
    }

    function _computeFormationRootWithMeta(uint256 batchId, bytes calldata daPayload)
        private
        view
        returns (bytes32 batchFormationRoot, uint16 itemCount, bytes32 daHash)
    {
        if (daPayload.length < DA_HEADER_BYTES) revert InvalidDaPayload();
        uint256 headerPrefix;
        assembly ("memory-safe") {
            let hdr := calldataload(daPayload.offset)
            headerPrefix := shr(208, hdr)
            itemCount := and(shr(192, hdr), 0xffff)
        }
        if (headerPrefix != DA_HEADER_PREFIX) revert InvalidDaPayload();
        if (itemCount == 0) revert EmptyBatch();
        if (itemCount > 256) revert BatchTooLarge();
        if (daPayload.length != DA_HEADER_BYTES + uint256(itemCount) * DA_RECORD_BYTES) {
            revert InvalidDaPayload();
        }

        bytes32 batchScope = keccak256(abi.encode(block.chainid, address(this), APP_ID, batchId, MODE_TAG));
        batchFormationRoot = keccak256(abi.encode(BATCH_FORMATION_DOMAIN, batchScope, itemCount));
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let dst := add(ptr, 32)
            let src := add(daPayload.offset, DA_HEADER_BYTES)
            let end := add(src, mul(itemCount, DA_RECORD_BYTES))
            for {} lt(src, end) { src := add(src, DA_RECORD_BYTES) } {
                mstore(ptr, batchFormationRoot)
                calldatacopy(dst, src, DA_RECORD_BYTES)
                batchFormationRoot := keccak256(ptr, 344)
            }
        }
        daHash = keccak256(daPayload);
    }

    function _batchFormationAuthDigest(
        uint256 pkgId,
        uint256 batchId,
        bytes32 batchFormationRoot,
        uint16 itemCount,
        bytes32 daHash,
        bytes32 handoffEpochsHash,
        BatchAuth calldata auth
    ) private view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                BATCH_FORMATION_AUTH_TYPEHASH,
                APP_ID,
                WORKFLOW_KEY,
                pkgId,
                batchId,
                batchFormationRoot,
                itemCount,
                daHash,
                handoffEpochsHash,
                auth.authDeadline,
                auth.authoriserRoleKey,
                auth.authoriserAuthorityId
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _evaluateCommitAndFold(
        uint256 batchId,
        AVACommitmentRuleLib.RuleConfig memory cfg,
        uint16 itemCount,
        bytes calldata daPayload,
        uint64[] calldata expectedHandoffEpochs
    )
        private
        returns (bytes32 batchEffectRoot, uint256 noticeMask, uint40 minDueTick, uint16 activeCount, uint8 depth)
    {
        bytes32[] memory nodes = new bytes32[](itemCount);
        uint40 minDue = type(uint40).max;

        BatchEvalCache memory cache;
        cache.originMeta = new bytes32[](itemCount);
        cache.canAutoNotice = cfg.assessmentRule != AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION
            && address(NOTICE_EXTENSION) != address(0) && NOTICE_EXTENSION.producers(address(this));

        uint256 daBase;
        assembly ("memory-safe") {
            daBase := add(daPayload.offset, DA_HEADER_BYTES)
        }
        for (uint256 i = 0; i < itemCount;) {
            uint256 recOff;
            uint256 formByte;
            unchecked {
                recOff = daBase + i * DA_RECORD_BYTES;
            }
            assembly ("memory-safe") {
                formByte := byte(0, calldataload(add(recOff, 311)))
            }
            if ((formByte & 0x01) != 0) {
                bytes32 leafHash;
                bool noticeDue;
                uint40 dueTick;
                (leafHash, noticeDue, dueTick) = _enforceAndConsumeSlot(
                    uint16(i), cfg, expectedHandoffEpochs[i], recOff, cache
                );
                nodes[i] = leafHash;
                if (noticeDue) noticeMask |= (uint256(1) << i);
                if (dueTick < minDue) minDue = dueTick;
                unchecked {
                    activeCount += 1;
                }
            }
            unchecked {
                ++i;
            }
        }

        if (activeCount == 0) {
            _revertRule(itemCount, AVACommitmentRuleLib.RefusalCode.EMPTY_BATCH);
        }
        if (cache.pendingNoticeCount != 0) {
            _flushPendingNotices(batchId, cache);
        }
        depth = _ceilLog2(itemCount);
        batchEffectRoot = _foldKeccakMerkleTree(nodes, itemCount, depth);
        minDueTick = minDue;
    }

    function _revertRule(uint16 slot, AVACommitmentRuleLib.RefusalCode code) private pure {
        revert RuleViolation(slot, uint8(code));
    }

    function _enforceAndConsumeSlot(
        uint16 slot,
        AVACommitmentRuleLib.RuleConfig memory cfg,
        uint64 expectedHandoffEpoch,
        uint256 recOff,
        BatchEvalCache memory cache
    ) private returns (bytes32 leafHash, bool noticeDue, uint40 dueTick) {
        bytes32 obligationId;
        bytes32 effectHash;
        address actor;
        bytes32 expectedSubjectId;
        uint64 originStateId;
        uint64 originTransitionId;
        uint40 selectedAt;
        uint8 mode;
        uint8 formFlags;
        assembly ("memory-safe") {
            obligationId := calldataload(recOff)
            effectHash := calldataload(add(recOff, 64))
            actor := shr(96, calldataload(add(recOff, 160)))
            expectedSubjectId := calldataload(add(recOff, 244))
            let w1 := calldataload(add(recOff, 276))
            originStateId := shr(192, w1)
            originTransitionId := and(shr(128, w1), 0xffffffffffffffff)
            selectedAt := and(shr(24, w1), 0xffffffffff)
            let w2 := calldataload(add(recOff, 280))
            dueTick := and(shr(16, w2), 0xffffffffff)
            mode := and(shr(8, w2), 0xff)
            formFlags := and(w2, 0xff)
        }
        uint256 originIdx;

        // Evaluate commitment rule v1 predicates in strict priority order 1..12 (matching AVACommitmentRuleLib.evaluateRule).
        {
            if ((formFlags & 0x02) == 0) _revertRule(slot, AVACommitmentRuleLib.RefusalCode.NO_ORDER);

            (, uint8 dispatchStage,) = _readDispatchState(obligationId);
            if (
                dispatchStage == STAGE_PRODUCED || dispatchStage == STAGE_DISPATCHED
                    || attemptConsumed[obligationId][expectedHandoffEpoch]
            ) {
                _revertRule(slot, AVACommitmentRuleLib.RefusalCode.CONSUMED);
            }

            bytes32 caseScope;
            bytes32 enclosingScope;
            bytes32 roleKey;
            assembly ("memory-safe") {
                caseScope := calldataload(add(recOff, 96))
                enclosingScope := calldataload(add(recOff, 128))
                roleKey := calldataload(add(recOff, 180))
            }

            bool caseClean = caseScope == bytes32(0) || caseScope == cache.cleanCaseScope;
            bool enclosingClean = enclosingScope == bytes32(0) || enclosingScope == cache.cleanEnclosingScope;
            if (
                obligationCancelled[obligationId] || (!caseClean && scopeCancelled[caseScope])
                    || (!enclosingClean && scopeCancelled[enclosingScope])
            ) {
                _revertRule(slot, AVACommitmentRuleLib.RefusalCode.CANCELLED);
            }

            uint64 nowTs = uint64(block.timestamp);
            if (nowTs < uint64(selectedAt)) _revertRule(slot, AVACommitmentRuleLib.RefusalCode.PREMATURE);
            if (nowTs > uint64(dueTick)) _revertRule(slot, AVACommitmentRuleLib.RefusalCode.EXPIRED);

            if (
                (obligationId != bytes32(0) && activeObligationStayCount[obligationId] > 0)
                    || (!caseClean && activeStayCount[caseScope] > 0)
                    || (!enclosingClean && activeStayCount[enclosingScope] > 0)
            ) {
                _revertRule(slot, AVACommitmentRuleLib.RefusalCode.STAY_ACTIVE);
            }
            if (!caseClean) cache.cleanCaseScope = caseScope;
            if (!enclosingClean) cache.cleanEnclosingScope = enclosingScope;

            if (cfg.approvalRule != AVACommitmentRuleLib.RULE_STANDING || cfg.requireActiveSubjectOnS) {
                if (
                    expectedSubjectId == bytes32(0) || cache.subjExpectedId != expectedSubjectId
                        || cache.subjRoleKey != roleKey || cache.subjActor != actor
                ) {
                    (bool subjectMismatch, bool subjectInactive) =
                        AVACommitmentRuleLib.readSubjectFacts(IDENTITY, APP_ID, roleKey, actor, expectedSubjectId);
                    if (subjectMismatch) _revertRule(slot, AVACommitmentRuleLib.RefusalCode.SUBJECT_MISMATCH);
                    if (subjectInactive) _revertRule(slot, AVACommitmentRuleLib.RefusalCode.SUBJECT_INACTIVE);
                    cache.subjRoleKey = roleKey;
                    cache.subjActor = actor;
                    cache.subjExpectedId = expectedSubjectId;
                }
            }

            if (cfg.approvalRule != AVACommitmentRuleLib.RULE_STANDING) {
                bytes32 actionKey;
                uint64 selectionEpoch;
                assembly ("memory-safe") {
                    actionKey := calldataload(add(recOff, 212))
                    selectionEpoch := shr(192, calldataload(add(recOff, 292)))
                }
                uint64 currentEpoch;
                if (cache.hasPerm && cache.permRoleKey == roleKey && cache.permActionKey == actionKey) {
                    currentEpoch = cache.permEpoch;
                } else {
                    bool permAllowed;
                    (permAllowed, currentEpoch) = AUTHORITY.permissionState(APP_ID, roleKey, actionKey);
                    if (!permAllowed) _revertRule(slot, AVACommitmentRuleLib.RefusalCode.AUTHORITY_REVOKED);
                    cache.hasPerm = true;
                    cache.permRoleKey = roleKey;
                    cache.permActionKey = actionKey;
                    cache.permEpoch = currentEpoch;
                }
                if (cfg.approvalRule == AVACommitmentRuleLib.RULE_UNINTERRUPTED && currentEpoch != selectionEpoch) {
                    _revertRule(slot, AVACommitmentRuleLib.RefusalCode.AUTHORITY_INTERRUPTED);
                }
            }

            bool assessCurrent;
            (originIdx, assessCurrent) = _resolveOriginAssessment(cache, originStateId, originTransitionId);
            if (cfg.assessmentRule == AVACommitmentRuleLib.ASSESSMENT_AT_EXECUTION && !assessCurrent) {
                _revertRule(slot, AVACommitmentRuleLib.RefusalCode.ASSESSMENT_INVALID);
            }
            noticeDue = !assessCurrent;

            if (
                (formFlags & 0x0c) != 0x0c || (mode != 1 && mode != 2) || effectHash == bytes32(0)
                    || obligationId == bytes32(0) || originStateId == 0 || originTransitionId == 0
                    || !AVACommitmentRuleLib.isValidTemporalBounds(selectedAt, dueTick)
            ) {
                _revertRule(slot, AVACommitmentRuleLib.RefusalCode.INVALID_FORMATION);
            }
        }

        // Atomic cross-track single-dispatch exclusion.
        TRACK_GUARD.consumeForTrack(obligationId, expectedHandoffEpoch);
        attemptConsumed[obligationId][expectedHandoffEpoch] = true;

        if (noticeDue && cache.canAutoNotice) {
            _recordPendingNotice(cache, originIdx, obligationId, expectedSubjectId, actor);
        }

        bytes32 formationMetaHash = _formationMetaHashFromCalldata(recOff);

        leafHash = _hashLeaf(
            obligationId,
            effectHash,
            mode,
            noticeDue,
            dueTick,
            originStateId,
            originTransitionId,
            expectedHandoffEpoch,
            formationMetaHash
        );
    }

    function _resolveOriginAssessment(
        BatchEvalCache memory cache,
        uint64 originStateId,
        uint64 originTransitionId
    ) private view returns (uint256 originIdx, bool assessCurrent) {
        uint256 originKey = uint256(originStateId) | (uint256(originTransitionId) << 64);
        uint256 count = cache.uniqueOriginCount;
        for (uint256 j = 0; j < count;) {
            uint256 entry = uint256(cache.originMeta[j]);
            if ((entry & type(uint128).max) == originKey) {
                return (j, (entry & ORIGIN_CACHE_ASSESS_CURRENT) != 0);
            }
            unchecked {
                ++j;
            }
        }
        assessCurrent = isAssessmentCurrent(originStateId, originTransitionId);
        originIdx = count;
        cache.originMeta[originIdx] = bytes32(originKey | (assessCurrent ? ORIGIN_CACHE_ASSESS_CURRENT : 0));
        unchecked {
            cache.uniqueOriginCount = count + 1;
        }
    }

    function _recordPendingNotice(
        BatchEvalCache memory cache,
        uint256 originIdx,
        bytes32 obligationId,
        bytes32 expectedSubjectId,
        address actor
    ) private pure {
        uint256 pIdx = cache.pendingNoticeCount;
        if (pIdx == 0) {
            cache.pending = new bytes32[](cache.originMeta.length * 3);
        }
        bytes32 recip = deriveRecipientHash(expectedSubjectId, actor);
        unchecked {
            uint256 base = pIdx * 3;
            cache.pending[base] = bytes32(originIdx);
            cache.pending[base + 1] = obligationId;
            cache.pending[base + 2] = recip;
            cache.originMeta[originIdx] = bytes32(uint256(cache.originMeta[originIdx]) + ORIGIN_CACHE_COUNT_STEP);
            cache.pendingNoticeCount = pIdx + 1;
        }
    }

    function _flushPendingNotices(uint256 batchId, BatchEvalCache memory cache) private {
        uint256 uniqueCount = cache.uniqueOriginCount;
        uint256 pendingEnd;
        unchecked {
            pendingEnd = cache.pendingNoticeCount * 3;
        }
        bytes32[] memory originMeta = cache.originMeta;
        bytes32[] memory pending = cache.pending;
        address noticeAddr = address(NOTICE_EXTENSION);
        bytes4 sel = AVANoticeObligationExtension.tryMaterializeNoticesForOrigin.selector;
        uint256 materializedOrigins;

        for (uint256 o = 0; o < uniqueCount;) {
            uint256 entry = uint256(originMeta[o]);
            uint256 groupSize = entry >> 129;
            if (groupSize != 0) {
                if (materializedOrigins < MAX_AUTO_NOTICE_ORIGINS) {
                    assembly ("memory-safe") {
                        let ptr := mload(0x40)
                        let groupBytes := shl(5, groupSize)
                        mstore(ptr, sel)
                        mstore(add(ptr, 0x04), and(entry, 0xffffffffffffffff))
                        mstore(add(ptr, 0x24), and(shr(64, entry), 0xffffffffffffffff))
                        mstore(add(ptr, 0x44), 0x80)
                        mstore(add(ptr, 0x64), add(0xa0, groupBytes))
                        mstore(add(ptr, 0x84), groupSize)
                        let obDst := add(ptr, 0xa4)
                        let recLenDst := add(obDst, groupBytes)
                        mstore(recLenDst, groupSize)
                        let recDst := add(recLenDst, 0x20)

                        let src := add(pending, 0x20)
                        let srcEnd := add(src, shl(5, pendingEnd))
                        for { let cur := 0 } lt(src, srcEnd) { src := add(src, 0x60) } {
                            if eq(mload(src), o) {
                                let off := shl(5, cur)
                                mstore(add(obDst, off), mload(add(src, 0x20)))
                                mstore(add(recDst, off), mload(add(src, 0x40)))
                                cur := add(cur, 1)
                                if eq(cur, groupSize) { break }
                            }
                        }

                        let callLen := add(0xc4, shl(6, groupSize))
                        let ok := call(gas(), noticeAddr, 0, ptr, callLen, 0x00, 0x00)
                        if iszero(ok) {
                            returndatacopy(ptr, 0, returndatasize())
                            revert(ptr, returndatasize())
                        }
                    }
                    unchecked {
                        ++materializedOrigins;
                    }
                } else {
                    emit BatchNoticeMaterializationDeferred(
                        batchId, uint64(entry), uint64(entry >> 64), groupSize
                    );
                }
            }
            unchecked {
                ++o;
            }
        }
    }

    function _verifyLeaf(
        BatchRecord storage batch,
        uint256 leafIndex,
        SettledCommitmentLeaf calldata leaf,
        bytes32[] calldata siblings
    ) private view returns (bool) {
        uint64 settledAt = batch.settledAt;
        uint16 itemCount = batch.itemCount;
        uint8 merkleDepth = batch.merkleDepth;
        if (settledAt == 0) return false;
        if (leaf.effectHash == bytes32(0) || (leaf.mode != 1 && leaf.mode != 2)) return false;
        if (leafIndex >= itemCount || siblings.length != merkleDepth) return false;
        if ((((batch.noticeMask >> leafIndex) & 1) == 1) != leaf.noticeDue) return false;

        bytes32 cur = _hashLeafCalldata(leaf);
        uint256 idx = leafIndex;
        for (uint256 lvl = 0; lvl < merkleDepth;) {
            bytes32 sib = siblings[lvl];
            cur = (idx & 1) == 0 ? _hashNode(cur, sib) : _hashNode(sib, cur);
            idx >>= 1;
            unchecked {
                ++lvl;
            }
        }
        return cur == batch.batchEffectRoot;
    }

    function _formationMetaHash(
        bytes32 termsHash,
        bytes32 caseScope,
        bytes32 enclosingScope,
        address allocator,
        bytes32 allocatorRoleKey,
        bytes32 allocatorActionKey,
        bytes32 expectedSubjectId,
        address executor,
        uint40 selectedAt
    ) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, termsHash)
            mstore(add(ptr, 32), caseScope)
            mstore(add(ptr, 64), enclosingScope)
            mstore(add(ptr, 96), shl(96, allocator))
            mstore(add(ptr, 116), allocatorRoleKey)
            mstore(add(ptr, 148), allocatorActionKey)
            mstore(add(ptr, 180), expectedSubjectId)
            mstore(add(ptr, 212), shl(96, executor))
            mstore(add(ptr, 232), shl(216, selectedAt))
            digest := keccak256(ptr, 237)
        }
    }

    function _formationMetaHashFromCalldata(uint256 recOff) private view returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, add(recOff, 32), 32)
            calldatacopy(add(ptr, 32), add(recOff, 96), 180)
            mstore(add(ptr, 212), shl(96, address()))
            calldatacopy(add(ptr, 232), add(recOff, 300), 5)
            digest := keccak256(ptr, 237)
        }
    }

    function _verifyPackageBinding(uint256 packageId_) private view returns (bool valid) {
        address reg = address(RULE_PACKAGES);
        bytes4 sel = AVACoreRulePackageRegistry.getVerifiedPackageContext.selector;
        bytes32 expectedApp = APP_ID;
        bytes32 expectedWf = WORKFLOW_KEY;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, sel)
            mstore(add(ptr, 4), packageId_)
            let ok := staticcall(gas(), reg, ptr, 0x24, 0x00, 0x00)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if iszero(lt(returndatasize(), 0xc0)) {
                returndatacopy(0x00, 0x20, 0x40)
                valid := and(eq(mload(0x00), expectedApp), eq(mload(0x20), expectedWf))
            }
        }
    }

    function _hashLeafCalldata(SettledCommitmentLeaf calldata leaf) private pure returns (bytes32) {
        return _hashLeaf(
            leaf.obligationId,
            leaf.effectHash,
            leaf.mode,
            leaf.noticeDue,
            leaf.dueTick,
            leaf.originStateId,
            leaf.originTransitionId,
            leaf.handoffEpoch,
            leaf.formationMetaHash
        );
    }

    function _hashLeaf(
        bytes32 obligationId,
        bytes32 effectHash,
        uint8 mode,
        bool noticeDue,
        uint40 dueTick,
        uint64 originStateId,
        uint64 originTransitionId,
        uint64 handoffEpoch,
        bytes32 formationMetaHash
    ) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x00)
            mstore(add(ptr, 1), obligationId)
            mstore(add(ptr, 33), effectHash)
            mstore8(add(ptr, 65), mode)
            mstore8(add(ptr, 66), noticeDue)
            mstore(add(ptr, 67), shl(216, dueTick))
            mstore(add(ptr, 72), shl(192, originStateId))
            mstore(add(ptr, 80), shl(192, originTransitionId))
            mstore(add(ptr, 88), shl(192, handoffEpoch))
            mstore(add(ptr, 96), formationMetaHash)
            digest := keccak256(ptr, 128)
        }
    }

    function _hashNode(bytes32 left, bytes32 right) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore8(ptr, 0x01)
            mstore(add(ptr, 1), left)
            mstore(add(ptr, 33), right)
            digest := keccak256(ptr, 65)
        }
    }

    function _ceilLog2(uint256 n) private pure returns (uint8 d) {
        if (n <= 1) return 0;
        uint256 p = 1;
        while (p < n) {
            p <<= 1;
            unchecked {
                ++d;
            }
        }
    }

    function _foldKeccakMerkleTree(bytes32[] memory nodes, uint256 count, uint8 depth)
        private
        pure
        returns (bytes32)
    {
        uint256 active = count;
        bytes32 zeroHash = bytes32(0);
        uint256 zeroLvl = 0;
        for (uint256 lvl = 0; lvl < depth;) {
            uint256 pairs = (active + 1) >> 1;
            if ((active & 1) != 0) {
                while (zeroLvl < lvl) {
                    zeroHash = _hashNode(zeroHash, zeroHash);
                    unchecked {
                        ++zeroLvl;
                    }
                }
            }
            for (uint256 k = 0; k < pairs;) {
                uint256 leftIdx = k << 1;
                bytes32 right = (leftIdx + 1 < active) ? nodes[leftIdx + 1] : zeroHash;
                nodes[k] = _hashNode(nodes[leftIdx], right);
                unchecked {
                    ++k;
                }
            }
            active = pairs;
            unchecked {
                ++lvl;
            }
        }
        return nodes[0];
    }

    function _isAdmin() private view returns (bool) {
        return AVACommitmentRuleLib.isAppAdmin(APPLICATION_REGISTRY, APP_ID, msg.sender);
    }

    function _isResolver() private view returns (bool) {
        return AVACommitmentRuleLib.isResolver(AUTHORITY, APP_ID, RESOLVER_ROLE_KEY, STAY_ACTION_KEY, msg.sender);
    }

    function _requireAdmin() private view {
        if (!_isAdmin()) revert NotAuthorisedAdmin(msg.sender);
    }

    function _requireNotConsumed(bytes32 obligationId) private view {
        if (isObligationConsumed(obligationId)) revert ObligationAlreadyConsumed(obligationId);
    }

    function _readDispatchState(bytes32 obligationId)
        private
        view
        returns (uint8 track, uint8 stage, uint64 handoffEpoch)
    {
        (track, stage,, handoffEpoch) = TRACK_GUARD.dispatchStates(obligationId);
    }

    function _requireAdminOrResolver() private view {
        if (!_isAdmin() && !_isResolver()) revert NotAuthorisedStayActor(msg.sender);
    }
}
