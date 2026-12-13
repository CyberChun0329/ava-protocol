// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVADisclosurePolicyRegistry} from "../../core/AVADisclosurePolicyRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {IRuleModuleIdentity, RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {SignatureChecker} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";
import {AVADecisionRegistry} from "../decisions/AVADecisionRegistry.sol";
import {AVAOffchainAnchorExtension} from "../offchain/AVAOffchainAnchorExtension.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";
import {IAVADelegationPolicy} from "./IAVADelegationPolicy.sol";

/// @notice Grant limited mandates for signed receipts and on-chain calls.
/// @dev Each child inherits the parent’s restrictions and has less remaining delegation depth.
///      A call must satisfy every applicable policy and consumes one use on each mandate up to the root.
contract AVAHierarchicalDelegation is RuleModuleIdentity {
    enum L1PreimageKind {
        None,
        OffchainReceipt,
        SignedEvidenceRegistration
    }

    struct HierarchicalActionInput {
        bytes32 appId;
        bytes32 roleKey;
        bytes32 actionKey;
        address target;
        bytes4 selector;
        bool allowL1;
        bool allowL2;
        uint64 maxDuration;
        uint32 maxUsesCap;
        uint8 maxDepthCap;
        bool enabled;
    }

    struct HierarchicalActionConfig {
        bool enabled;
        bool allowL1;
        bool allowL2;
        uint64 maxDuration;
        uint32 maxUsesCap;
        uint8 maxDepthCap;
    }

    struct MandateInput {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 principalSubjectId;
        address delegate;
        address target;
        bytes4 selector;
        bytes32 scopeHash;
        bytes32 exactCallHash;
        address policyModule;
        uint64 validAfter;
        uint64 validUntil;
        uint32 maxUses;
        bool allowOffchainReceipts;
        bool allowSubDelegation;
        uint8 maxSubDelegationDepth;
    }

    struct Mandate {
        uint256 id;
        uint256 parentMandateId;
        uint256 rootMandateId;
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 principalSubjectId;
        bytes32 scopeHash;
        bytes32 exactCallHash;
        bytes32 policyModuleIdentityHash;
        address rootPrincipalAccount;
        address granter;
        address delegate;
        address target;
        bytes4 selector;
        address policyModule;
        uint64 principalEpoch;
        uint64 validAfter;
        uint64 validUntil;
        uint64 grantedAt;
        uint32 maxUses;
        uint32 usedCount;
        uint8 depth;
        uint8 maxSubDelegationDepth;
        bool allowSubDelegation;
        bool allowOffchainReceipts;
        bool revoked;
        bool frozen;
    }

    struct StoredMandate {
        // A zero rootMandateId marks an unused entry. The flags identify fields stored only at the root.
        uint64 parentMandateId;
        uint64 rootMandateId;
        uint64 grantedAt;
        uint8 depth;
        uint8 maxSubDelegationDepth;
        bool allowSubDelegation;
        bool allowOffchainReceipts;
        bool revoked;
        bool frozen;
        uint8 rootInheritFlags;
        address delegate;
        uint64 validAfter;
        uint32 usedCount;
        address granter;
        uint64 validUntil;
        uint32 maxUses;
        // A child can restrict a previously unbound field or add its own policy.
        bytes32 workflowKey;
        bytes32 scopeHash;
        bytes32 exactCallHash;
        address policyModule;
        bytes32 policyModuleIdentityHash;
        // Only the root stores these fields. Its granter is the principal account.
        address target;
        bytes4 selector;
        uint64 principalEpoch;
        bytes32 appId;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 principalSubjectId;
    }

    struct GrantArgs {
        uint256 parentMandateId;
        MandateInput input;
    }

    struct ChainQuery {
        uint256 startMandateId;
        uint8 checkDepth;
        address forbidDelegate;
    }

    struct RevokeArgs {
        uint256 mandateId;
        bytes32 reasonHash;
        bool isRenounce;
    }

    uint8 public constant MAX_DELEGATION_DEPTH = 4;
    uint8 private constant FLAG_WF_EQ_ROOT = 1 << 0;
    uint8 private constant FLAG_SCOPE_EQ_ROOT = 1 << 1;
    uint8 private constant FLAG_CALL_EQ_ROOT = 1 << 2;

    bytes4 public constant SELECTOR_OFFCHAIN_RECEIPT = AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector;
    bytes4 public constant SELECTOR_SIGNED_EVIDENCE = AVAEvidenceRegistry.registerSignedEvidence.selector;
    bytes4 public constant SELECTOR_REGISTER_EVIDENCE = AVAEvidenceRegistry.registerEvidence.selector;
    bytes4 public constant SELECTOR_REGISTER_GOVERNED_OBJECT = AVAGovernanceKernel.registerGovernedObject.selector;
    bytes4 public constant SELECTOR_DECISION_CHOOSE = AVADecisionRegistry.choose.selector;
    bytes4 public constant SELECTOR_CREATE_REQUEST = AVARequestAllocation.createRequest.selector;
    bytes4 public constant SELECTOR_CREATE_SUPPORTED_REQUEST = AVARequestAllocation.createSupportedRequest.selector;

    bytes8 public constant DELEGATED_SIG_MAGIC = bytes8(keccak256("ava.hierarchical-delegated-l1-signature.v1"));
    bytes32 private constant SCOPE_DECISION_REQUEST = keccak256("ava.delegation.scope.decision-request.v1");

    bytes4 private constant PROBE_DELEGATED_SIG_MAGIC = bytes4(keccak256("DELEGATED_SIG_MAGIC()"));
    bytes4 private constant PROBE_ACTION_REVISE_RULE = bytes4(keccak256("ACTION_REVISE_RULE()"));
    bytes4 private constant PROBE_DELEGATION_REGISTRY = bytes4(keccak256("DELEGATION_REGISTRY()"));
    bytes4 private constant PROBE_HIERARCHICAL_DELEGATION = bytes4(keccak256("HIERARCHICAL_DELEGATION()"));
    bytes4 private constant PROBE_OWNER = bytes4(keccak256("OWNER()"));
    bytes32 private constant EXPECTED_ACTION_REVISE_RULE = keccak256("ava.extension.rule-governance.revise.v1");

    error DelegatedAccountCannotGrantRoot(address account);

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("AVA Hierarchical Delegation");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 private constant HIERARCHICAL_L1_SIGNATURE_TYPEHASH =
        keccak256("HierarchicalL1Signature(address rootPrincipalAccount,uint256 mandateId,uint8 depth,bytes32 targetDigest)");
    bytes32 private constant HIERARCHICAL_EXECUTION_TYPEHASH = keccak256(
        "HierarchicalExecution(address rootPrincipalAccount,uint256 mandateId,uint8 depth,address target,bytes32 callHash,uint64 deadline,bytes32 nonce)"
    );

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVADisclosurePolicyRegistry public immutable DISCLOSURE_REGISTRY;
    address private immutable CORRECTIONS;
    address public immutable V1_DELEGATION_REGISTRY;
    address public immutable RULE_GOVERNANCE;
    bytes32 private immutable MODULE_CONFIG_HASH;

    mapping(bytes32 => HierarchicalActionConfig) private hierarchicalActions;
    mapping(uint256 => StoredMandate) private mandates;
    mapping(address => uint64) public principalEpoch;
    mapping(address => mapping(bytes32 => bool)) public usedExecutionNonces;
    uint256 public nextMandateId = 1;

    event HierarchicalActionConfigured(
        bytes32 indexed appId,
        bytes32 indexed roleKey,
        bytes32 indexed actionKey,
        address target,
        bytes4 selector,
        bool allowL1,
        bool allowL2,
        uint64 maxDuration,
        uint32 maxUsesCap,
        uint8 maxDepthCap,
        bool enabled
    );
    event MandateGranted(
        uint256 indexed mandateId,
        uint256 indexed parentMandateId,
        uint256 indexed rootMandateId,
        bytes32 appId,
        bytes32 principalSubjectId,
        address granter,
        address delegate,
        uint8 depth,
        address target,
        bytes4 selector,
        uint64 validAfter,
        uint64 validUntil,
        uint32 maxUses
    );
    event MandateRevoked(uint256 indexed mandateId, bytes32 indexed appId, address indexed actor, bytes32 reasonHash);
    event MandateFrozen(uint256 indexed mandateId, bytes32 indexed appId, address indexed admin, bytes32 reasonHash);
    event MandateRenounced(
        uint256 indexed mandateId, bytes32 indexed appId, address indexed delegate, bytes32 reasonHash
    );
    event PrincipalEpochBumped(address indexed principalAccount, uint64 newEpoch);
    event DelegatedExecutionNonceCancelled(address indexed delegate, bytes32 indexed nonce);
    event HierarchicalActionExecuted(
        uint256 indexed mandateId,
        uint256 indexed rootMandateId,
        bytes32 indexed appId,
        bytes32 principalSubjectId,
        address rootPrincipalAccount,
        address delegate,
        uint8 depth,
        address target,
        bytes4 selector,
        bytes32 callHash,
        uint32 useIndex
    );

    constructor(AVAGovernanceKernel host, address v1DelegationRegistry_, address ruleGovernance_) {
        if (!AVACoreTypes.hasContractCode(address(host))) revert AVACoreTypes.EmptyValue();
        if (v1DelegationRegistry_ != address(0) && !AVACoreTypes.hasContractCode(v1DelegationRegistry_)) {
            revert AVACoreTypes.EmptyValue();
        }
        if (ruleGovernance_ != address(0) && !AVACoreTypes.hasContractCode(ruleGovernance_)) {
            revert AVACoreTypes.EmptyValue();
        }
        GOVERNANCE_KERNEL = host;
        AUTHORITY_MATRIX = host.AUTHORITY_MATRIX();
        APPLICATION_REGISTRY = AUTHORITY_MATRIX.APPLICATION_REGISTRY();
        IDENTITY_REGISTRY = host.IDENTITY_REGISTRY();
        EVIDENCE_REGISTRY = host.EVIDENCE_REGISTRY();
        RULE_PACKAGE_REGISTRY = host.RULE_PACKAGE_REGISTRY();
        DISCLOSURE_REGISTRY = host.DISCLOSURE_REGISTRY();
        CORRECTIONS = address(host.CORRECTIONS());
        V1_DELEGATION_REGISTRY = v1DelegationRegistry_;
        RULE_GOVERNANCE = ruleGovernance_;
        MODULE_CONFIG_HASH =
            keccak256(abi.encode(address(host), v1DelegationRegistry_, ruleGovernance_, MAX_DELEGATION_DEPTH));
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }

    function domainSeparator() public view returns (bytes32) {
        bytes32 typeHash = EIP712_DOMAIN_TYPEHASH;
        bytes32 nameHash = EIP712_NAME_HASH;
        bytes32 verHash = EIP712_VERSION_HASH;
        bytes32 hash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), nameHash)
            mstore(add(ptr, 0x40), verHash)
            mstore(add(ptr, 0x60), chainid())
            mstore(add(ptr, 0x80), address())
            hash := keccak256(ptr, 0xa0)
        }
        return hash;
    }

    /// @notice Returns this registry’s signing domain, distinct from single-hop delegation.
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
        return (
            hex"0f", "AVA Hierarchical Delegation", "1", block.chainid, address(this), bytes32(0), new uint256[](0)
        );
    }

    function decisionRequestScopeHash(uint256 requestId) public pure returns (bytes32 hash) {
        bytes32 scopeKey = SCOPE_DECISION_REQUEST;
        assembly ("memory-safe") {
            mstore(0x00, scopeKey)
            mstore(0x20, requestId)
            hash := keccak256(0x00, 0x40)
        }
    }

    function hierarchicalL1Digest(address rootPrincipalAccount, uint256 mandateId, uint8 depth, bytes32 targetDigest)
        public
        view
        returns (bytes32)
    {
        bytes32 typeHash = HIERARCHICAL_L1_SIGNATURE_TYPEHASH;
        bytes32 structHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), and(rootPrincipalAccount, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x40), mandateId)
            mstore(add(ptr, 0x60), and(depth, 0xff))
            mstore(add(ptr, 0x80), targetDigest)
            structHash := keccak256(ptr, 0xa0)
        }
        return _toTypedDataHash(structHash);
    }

    function hierarchicalExecutionDigest(
        address rootPrincipalAccount,
        uint256 mandateId,
        uint8 depth,
        address target,
        bytes32 callHash,
        uint64 deadline,
        bytes32 nonce
    ) public view returns (bytes32) {
        bytes32 typeHash = HIERARCHICAL_EXECUTION_TYPEHASH;
        bytes32 structHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), and(rootPrincipalAccount, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x40), mandateId)
            mstore(add(ptr, 0x60), and(depth, 0xff))
            mstore(add(ptr, 0x80), and(target, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0xa0), callHash)
            mstore(add(ptr, 0xc0), and(deadline, 0xffffffffffffffff))
            mstore(add(ptr, 0xe0), nonce)
            structHash := keccak256(ptr, 0x100)
        }
        return _toTypedDataHash(structHash);
    }

    function _toTypedDataHash(bytes32 structHash) private view returns (bytes32 digest) {
        bytes32 sep = domainSeparator();
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, shl(240, 0x1901))
            mstore(add(ptr, 2), sep)
            mstore(add(ptr, 34), structHash)
            digest := keccak256(ptr, 66)
        }
    }

    /// @notice Enable or disable hierarchical delegation for an action. Single-hop settings are independent.
    function configureHierarchicalAction(HierarchicalActionInput calldata input) external {
        if (
            input.appId == bytes32(0) || input.roleKey == bytes32(0) || input.actionKey == bytes32(0)
                || input.selector == bytes4(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, input.appId);

        if (input.enabled) {
            if (input.maxDepthCap > MAX_DELEGATION_DEPTH) revert AVACoreTypes.InvalidState(0);
            if (!AVACoreTypes.hasContractCode(input.target) || _isForbiddenTarget(input.target)) {
                revert AVACoreTypes.InvalidState(0);
            }
            if (_isL1Selector(input.selector)) {
                if (!input.allowL1 || input.allowL2 || input.maxUsesCap != 0) revert AVACoreTypes.InvalidState(0);
            } else {
                if (input.allowL1 || !input.allowL2 || input.maxUsesCap == 0) revert AVACoreTypes.InvalidState(0);
            }
            _validateBuiltinTargetBinding(input.target, input.selector, input.actionKey);
        }

        bytes32 key = _actionKey(input.appId, input.roleKey, input.actionKey, input.target, input.selector);
        HierarchicalActionConfig memory cfg = HierarchicalActionConfig({
            enabled: input.enabled,
            allowL1: input.enabled && input.allowL1,
            allowL2: input.enabled && input.allowL2,
            maxDuration: input.enabled ? input.maxDuration : 0,
            maxUsesCap: input.enabled ? input.maxUsesCap : 0,
            maxDepthCap: input.enabled ? input.maxDepthCap : 0
        });
        hierarchicalActions[key] = cfg;

        emit HierarchicalActionConfigured(
            input.appId,
            input.roleKey,
            input.actionKey,
            input.target,
            input.selector,
            cfg.allowL1,
            cfg.allowL2,
            cfg.maxDuration,
            cfg.maxUsesCap,
            cfg.maxDepthCap,
            cfg.enabled
        );
    }

    /// @notice The principal account grants a root mandate at depth zero.
    function grantRootMandate(MandateInput calldata input) external returns (uint256 mandateId) {
        return _grantMandate(GrantArgs({parentMandateId: 0, input: input}));
    }

    /// @notice A delegate may pass on at most the parent’s scope, time window and remaining quota.
    function grantSubMandate(uint256 parentMandateId, MandateInput calldata input) external returns (uint256 mandateId) {
        if (parentMandateId == 0) revert AVACoreTypes.EmptyValue();
        return _grantMandate(GrantArgs({parentMandateId: parentMandateId, input: input}));
    }

    function _grantMandate(GrantArgs memory args) private returns (uint256 mandateId) {
        uint256 parentMandateId = args.parentMandateId;
        MandateInput memory input = args.input;
        uint64 rootMandateId;
        uint64 epoch;
        uint8 depth;
        bool workflowChecked;
        uint8 inheritFlags;

        if (parentMandateId == 0) {
            if (_isDisallowedRootGranter(msg.sender, true)) revert DelegatedAccountCannotGrantRoot(msg.sender);
            if (
                !input.allowOffchainReceipts && !_isBuiltinL2Selector(input.selector)
                    && input.exactCallHash == bytes32(0) && input.policyModule == address(0)
            ) {
                revert AVACoreTypes.InvalidState(0);
            }
            AUTHORITY_MATRIX.requireAuthorisedSubject(
                msg.sender, input.appId, input.roleKey, input.actionKey, input.principalSubjectId
            );
            epoch = principalEpoch[msg.sender];
        } else {
            StoredMandate storage parent = _mandate(parentMandateId);
            rootMandateId = parent.rootMandateId;
            StoredMandate storage root = mandates[rootMandateId];
            if (msg.sender != parent.delegate) revert AVACoreTypes.NotAuthorised(msg.sender, root.actionKey);
            bytes32 parentWorkflow = _effectiveWorkflowKey(parent, root);
            bytes32 parentScope = _effectiveScopeHash(parent, root);
            bytes32 parentExactCall = _effectiveExactCallHash(parent, root);
            if (
                !parent.allowSubDelegation || parent.maxSubDelegationDepth == 0
                    || input.maxSubDelegationDepth >= parent.maxSubDelegationDepth || input.appId != root.appId
                    || input.roleKey != root.roleKey || input.actionKey != root.actionKey
                    || input.principalSubjectId != root.principalSubjectId || input.target != root.target
                    || input.selector != root.selector
                    || (parentWorkflow != bytes32(0) && input.workflowKey != parentWorkflow)
                    || (parentScope != bytes32(0) && input.scopeHash != parentScope)
                    || (parentExactCall != bytes32(0) && input.exactCallHash != parentExactCall)
                    || (input.allowOffchainReceipts && !parent.allowOffchainReceipts)
                    || input.validAfter < parent.validAfter || input.validUntil > parent.validUntil
            ) {
                revert AVACoreTypes.InvalidState(parentMandateId);
            }
            depth = parent.depth + 1;
            if (depth > MAX_DELEGATION_DEPTH) revert AVACoreTypes.InvalidState(parentMandateId);
            if (!input.allowOffchainReceipts) {
                uint32 parentUsed = parent.usedCount;
                uint32 parentMax = parent.maxUses;
                if (parentUsed >= parentMax || input.maxUses > parentMax - parentUsed) {
                    revert AVACoreTypes.InvalidState(parentMandateId);
                }
            }
            if (input.delegate == root.granter) revert AVACoreTypes.InvalidState(parentMandateId);
            // Reject a proposed delegate already on the path, even if the parent is still active.
            (bool active,) = _isChainActive(ChainQuery(parentMandateId, depth, input.delegate));
            if (!active) revert AVACoreTypes.InvalidState(parentMandateId);
            workflowChecked = parentWorkflow != bytes32(0);
            if (parentMandateId == rootMandateId) {
                if (parentWorkflow != bytes32(0)) inheritFlags |= FLAG_WF_EQ_ROOT;
                if (parentScope != bytes32(0)) inheritFlags |= FLAG_SCOPE_EQ_ROOT;
                if (parentExactCall != bytes32(0)) inheritFlags |= FLAG_CALL_EQ_ROOT;
            } else {
                inheritFlags = parent.rootInheritFlags;
            }
        }

        if (
            input.appId == bytes32(0) || input.roleKey == bytes32(0) || input.actionKey == bytes32(0)
                || input.principalSubjectId == bytes32(0) || input.delegate == address(0) || input.target == address(0)
                || input.selector == bytes4(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }

        HierarchicalActionConfig storage cfg =
            hierarchicalActions[_actionKey(input.appId, input.roleKey, input.actionKey, input.target, input.selector)];
        if (
            input.delegate == msg.sender || !cfg.enabled || depth > cfg.maxDepthCap
                || (!input.allowOffchainReceipts && !_isBuiltinL2Selector(input.selector) && input.workflowKey == bytes32(0))
                || input.validUntil <= block.timestamp || input.validAfter >= input.validUntil
                || (cfg.maxDuration != 0 && input.validUntil - input.validAfter > cfg.maxDuration)
                || (
                    input.allowSubDelegation
                        ? (
                            input.maxSubDelegationDepth == 0
                                || uint16(depth) + uint16(input.maxSubDelegationDepth) > cfg.maxDepthCap
                        )
                        : input.maxSubDelegationDepth != 0
                )
                || (
                    input.allowOffchainReceipts
                        ? (!cfg.allowL1 || input.maxUses != 0 || input.exactCallHash != bytes32(0))
                        : (!cfg.allowL2 || input.maxUses == 0 || input.maxUses > cfg.maxUsesCap)
                )
                || (
                    !workflowChecked && input.workflowKey != bytes32(0)
                        && RULE_PACKAGE_REGISTRY.governanceController(input.appId, input.workflowKey) == input.target
                )
        ) {
            revert AVACoreTypes.InvalidState(parentMandateId);
        }

        bytes32 policyIdentity;
        if (input.policyModule != address(0)) {
            if (!AVACoreTypes.hasContractCode(input.policyModule)) revert AVACoreTypes.EmptyValue();
            policyIdentity = IRuleModuleIdentity(input.policyModule).moduleIdentityHash();
            if (policyIdentity == bytes32(0)) revert AVACoreTypes.EmptyValue();
        }

        mandateId = nextMandateId++;
        if (mandateId > type(uint64).max) revert AVACoreTypes.InvalidState(mandateId);
        uint64 rootId = rootMandateId == 0 ? uint64(mandateId) : rootMandateId;
        StoredMandate storage m = mandates[mandateId];
        m.parentMandateId = uint64(parentMandateId);
        m.rootMandateId = rootId;
        m.grantedAt = uint64(block.timestamp);
        m.depth = depth;
        m.maxSubDelegationDepth = input.maxSubDelegationDepth;
        m.allowSubDelegation = input.allowSubDelegation;
        m.allowOffchainReceipts = input.allowOffchainReceipts;
        if (inheritFlags != 0) m.rootInheritFlags = inheritFlags;
        m.delegate = input.delegate;
        m.validAfter = input.validAfter;
        m.granter = msg.sender;
        m.validUntil = input.validUntil;
        m.maxUses = input.maxUses;
        if (input.workflowKey != bytes32(0) && (inheritFlags & FLAG_WF_EQ_ROOT) == 0) m.workflowKey = input.workflowKey;
        if (input.scopeHash != bytes32(0) && (inheritFlags & FLAG_SCOPE_EQ_ROOT) == 0) m.scopeHash = input.scopeHash;
        if (input.exactCallHash != bytes32(0) && (inheritFlags & FLAG_CALL_EQ_ROOT) == 0) {
            m.exactCallHash = input.exactCallHash;
        }
        if (input.policyModule != address(0)) {
            m.policyModule = input.policyModule;
            m.policyModuleIdentityHash = policyIdentity;
        }
        if (parentMandateId == 0) {
            m.target = input.target;
            m.selector = input.selector;
            m.principalEpoch = epoch;
            m.appId = input.appId;
            m.roleKey = input.roleKey;
            m.actionKey = input.actionKey;
            m.principalSubjectId = input.principalSubjectId;
        }

        emit MandateGranted(
            mandateId,
            parentMandateId,
            rootId,
            input.appId,
            input.principalSubjectId,
            msg.sender,
            input.delegate,
            depth,
            input.target,
            input.selector,
            input.validAfter,
            input.validUntil,
            input.maxUses
        );
    }

    /// @notice Revoke the mandate and invalidate its descendants.
    function revokeMandate(uint256 mandateId, bytes32 reasonHash) external {
        _revokeMandate(RevokeArgs(mandateId, reasonHash, false));
    }

    /// @notice Invalidate all mandates rooted at the caller without walking the trees.
    function bumpPrincipalEpoch() external returns (uint64 newEpoch) {
        newEpoch = ++principalEpoch[msg.sender];
        emit PrincipalEpochBumped(msg.sender, newEpoch);
    }

    /// @notice The application admin can freeze a mandate and its descendants.
    function freezeMandate(uint256 mandateId, bytes32 reasonHash) external {
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        StoredMandate storage m = _mandate(mandateId);
        bytes32 appId = mandates[m.rootMandateId].appId;
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        if (m.frozen) revert AVACoreTypes.InvalidState(mandateId);
        m.frozen = true;
        emit MandateFrozen(mandateId, appId, msg.sender, reasonHash);
    }

    /// @notice A delegate can give up its mandate. Its descendants then lose authority too.
    function renounceMandate(uint256 mandateId, bytes32 reasonHash) external {
        _revokeMandate(RevokeArgs(mandateId, reasonHash, true));
    }

    function _revokeMandate(RevokeArgs memory args) private {
        uint256 mandateId = args.mandateId;
        bytes32 reasonHash = args.reasonHash;
        bool isRenounce = args.isRenounce;
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        StoredMandate storage m = _mandate(mandateId);
        StoredMandate storage root = mandates[m.rootMandateId];
        bytes32 appId = root.appId;
        bool authorised;
        if (isRenounce) {
            authorised = msg.sender == m.delegate;
        } else {
            authorised = msg.sender == m.granter || msg.sender == root.granter
                || _isAncestorGranter(m.parentMandateId, msg.sender);
            if (!authorised) {
                try APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId) {
                    authorised = true;
                } catch {}
            }
        }
        if (!authorised) revert AVACoreTypes.NotAuthorised(msg.sender, root.actionKey);
        if (m.revoked) revert AVACoreTypes.InvalidState(mandateId);
        m.revoked = true;
        if (isRenounce) {
            emit MandateRenounced(mandateId, appId, msg.sender, reasonHash);
        } else {
            emit MandateRevoked(mandateId, appId, msg.sender, reasonHash);
        }
    }

    /// @notice Cancel an unused nonce for a relayed call.
    function cancelDelegatedExecutionNonce(bytes32 nonce) external {
        if (nonce == bytes32(0)) revert AVACoreTypes.EmptyValue();
        if (usedExecutionNonces[msg.sender][nonce]) revert AVACoreTypes.InvalidState(0);
        usedExecutionNonces[msg.sender][nonce] = true;
        emit DelegatedExecutionNonceCancelled(msg.sender, nonce);
    }

    /// @notice Only the root principal account can consume a use on every mandate in the path.
    function consumeExecution(uint256 mandateId, address delegateCaller, address target, bytes calldata callData)
        external
        returns (uint32 useIndex)
    {
        StoredMandate storage leaf = _mandate(mandateId);
        StoredMandate storage root = mandates[leaf.rootMandateId];
        if (root.granter != msg.sender || delegateCaller != leaf.delegate) {
            revert AVACoreTypes.NotAuthorised(delegateCaller, root.actionKey);
        }
        bytes32 callHash = keccak256(callData);
        (bytes4 selector, bool hasPolicy) = _validateL2Preconditions(mandateId, leaf, root, target, callData, callHash);
        return _finalizeL2Consumption(mandateId, leaf, root, target, selector, callData, callHash, hasPolicy);
    }

    /// @notice Verify the delegate’s signature and charge the path for a relayed call from the root account.
    function consumeSignedExecution(
        uint256 mandateId,
        address target,
        bytes calldata callData,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata delegateSignature
    ) external returns (address delegate, uint32 useIndex) {
        StoredMandate storage leaf = _mandate(mandateId);
        StoredMandate storage root = mandates[leaf.rootMandateId];
        if (root.granter != msg.sender) {
            revert AVACoreTypes.NotAuthorised(msg.sender, root.actionKey);
        }
        delegate = leaf.delegate;
        if (nonce == bytes32(0) || deadline < block.timestamp || usedExecutionNonces[delegate][nonce]) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
        bytes32 callHash = keccak256(callData);
        (bytes4 selector, bool hasPolicy) = _validateL2Preconditions(mandateId, leaf, root, target, callData, callHash);
        bytes32 execDigest =
            hierarchicalExecutionDigest(msg.sender, mandateId, leaf.depth, target, callHash, deadline, nonce);
        if (!_isValidSignature(delegate, execDigest, delegateSignature)) {
            revert AVACoreTypes.NotAuthorised(delegate, root.actionKey);
        }
        usedExecutionNonces[delegate][nonce] = true;
        useIndex = _finalizeL2Consumption(mandateId, leaf, root, target, selector, callData, callHash, hasPolicy);
    }

    /// @notice Verify an off-chain receipt or evidence signature against the full mandate path.
    function isValidHierarchicalL1Signature(address rootPrincipalAccount, bytes32 digest, bytes calldata payload)
        external
        view
        returns (bool)
    {
        if (rootPrincipalAccount == address(0) || digest == bytes32(0)) return false;

        (
            uint256 mandateId,
            address verifyingContract,
            L1PreimageKind kind,
            bytes memory encodedPreimage,
            bytes memory delegateSignature
        ) = abi.decode(payload, (uint256, address, L1PreimageKind, bytes, bytes));

        StoredMandate storage leaf = mandates[mandateId];
        uint64 rootId = leaf.rootMandateId;
        if (rootId == 0) return false;
        StoredMandate storage root = mandates[rootId];
        if (
            root.granter != rootPrincipalAccount || !leaf.allowOffchainReceipts
                || root.target != verifyingContract
        ) {
            return false;
        }

        uint8 depth = leaf.depth;
        (bool active, bool hasPolicy) = _isChainActive(ChainQuery(mandateId, depth, address(0)));
        if (!active) return false;
        if (!_verifyL1Preimage(leaf, root, rootPrincipalAccount, verifyingContract, kind, encodedPreimage, digest)) {
            return false;
        }
        if (hasPolicy && !_validateChainPolicies(mandateId, digest, encodedPreimage)) {
            return false;
        }

        bytes32 delegatedDigest = hierarchicalL1Digest(rootPrincipalAccount, mandateId, depth, digest);
        return _isValidSignature(leaf.delegate, delegatedDigest, delegateSignature);
    }

    function _isValidSignature(address signer, bytes32 digest, bytes memory signature) private view returns (bool) {
        return SignatureChecker.isValidSignatureNow(signer, digest, signature);
    }

    function getHierarchicalAction(
        bytes32 appId,
        bytes32 roleKey,
        bytes32 actionKey,
        address target,
        bytes4 selector
    ) external view returns (HierarchicalActionConfig memory) {
        return hierarchicalActions[_actionKey(appId, roleKey, actionKey, target, selector)];
    }

    function getMandate(uint256 mandateId) external view returns (Mandate memory) {
        StoredMandate storage m = _mandate(mandateId);
        uint64 rootId = m.rootMandateId;
        StoredMandate storage root = mandates[rootId];
        return Mandate({
            id: mandateId,
            parentMandateId: m.parentMandateId,
            rootMandateId: rootId,
            appId: root.appId,
            workflowKey: _effectiveWorkflowKey(m, root),
            roleKey: root.roleKey,
            actionKey: root.actionKey,
            principalSubjectId: root.principalSubjectId,
            scopeHash: _effectiveScopeHash(m, root),
            exactCallHash: _effectiveExactCallHash(m, root),
            policyModuleIdentityHash: m.policyModuleIdentityHash,
            rootPrincipalAccount: root.granter,
            granter: m.granter,
            delegate: m.delegate,
            target: root.target,
            selector: root.selector,
            policyModule: m.policyModule,
            principalEpoch: root.principalEpoch,
            validAfter: m.validAfter,
            validUntil: m.validUntil,
            grantedAt: m.grantedAt,
            maxUses: m.maxUses,
            usedCount: m.usedCount,
            depth: m.depth,
            maxSubDelegationDepth: m.maxSubDelegationDepth,
            allowSubDelegation: m.allowSubDelegation,
            allowOffchainReceipts: m.allowOffchainReceipts,
            revoked: m.revoked,
            frozen: m.frozen
        });
    }

    /// @notice Return mandate IDs from leaf to root, including both ends.
    function getMandateChain(uint256 mandateId) external view returns (uint256[] memory chainIds) {
        StoredMandate storage leaf = _mandate(mandateId);
        uint256 len = uint256(leaf.depth) + 1;
        chainIds = new uint256[](len);
        uint256 currId = mandateId;
        for (uint256 i; i < len;) {
            chainIds[i] = currId;
            currId = mandates[currId].parentMandateId;
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Check the mandate and its ancestors, including current root authority and policy identities.
    ///         A particular call must also satisfy the applicable policies.
    function isMandateActive(uint256 mandateId) external view returns (bool) {
        (bool active,) = _isChainActive(ChainQuery(mandateId, mandates[mandateId].depth, address(0)));
        return active;
    }

    function _isChainActive(ChainQuery memory q) private view returns (bool active, bool hasPolicy) {
        uint256 startMandateId = q.startMandateId;
        uint8 checkDepth = q.checkDepth;
        address forbidDelegate = q.forbidDelegate;
        StoredMandate storage first = mandates[startMandateId];
        uint64 rootId = first.rootMandateId;
        if (rootId == 0) return (false, false);
        StoredMandate storage root = mandates[rootId];
        bytes32 firstWorkflow = _effectiveWorkflowKey(first, root);
        if (
            firstWorkflow != bytes32(0)
                && RULE_PACKAGE_REGISTRY.governanceController(root.appId, firstWorkflow) == root.target
        ) {
            return (false, false);
        }
        bool offchain = first.allowOffchainReceipts;
        uint256 currId = startMandateId;
        for (uint256 steps; steps <= MAX_DELEGATION_DEPTH;) {
            StoredMandate storage node = mandates[currId];
            if (
                node.rootMandateId == 0 || node.revoked || node.frozen || node.allowOffchainReceipts != offchain
                    || block.timestamp < node.validAfter || block.timestamp >= node.validUntil
            ) {
                return (false, false);
            }
            if (forbidDelegate != address(0) && (forbidDelegate == node.delegate || forbidDelegate == node.granter)) {
                return (false, false);
            }
            if (!offchain && node.usedCount >= node.maxUses) return (false, false);
            address policy = node.policyModule;
            if (policy != address(0)) {
                hasPolicy = true;
                try IRuleModuleIdentity(policy).moduleIdentityHash() returns (bytes32 currentIdentity) {
                    if (currentIdentity != node.policyModuleIdentityHash) return (false, false);
                } catch {
                    return (false, false);
                }
            }
            uint64 parentId = node.parentMandateId;
            if (parentId == 0) {
                address rootPrincipal = node.granter;
                if (
                    node.depth != 0 || node.principalEpoch != principalEpoch[rootPrincipal]
                        || !_isActionEnabled(node, offchain, checkDepth)
                ) {
                    return (false, false);
                }
                return (
                    AUTHORITY_MATRIX.isAuthorisedSubject(
                        rootPrincipal, node.appId, node.roleKey, node.actionKey, node.principalSubjectId
                    ),
                    hasPolicy
                );
            }
            currId = parentId;
            unchecked {
                ++steps;
            }
        }
        return (false, false);
    }

    function _validateL2Preconditions(
        uint256 mandateId,
        StoredMandate storage leaf,
        StoredMandate storage root,
        address target,
        bytes calldata callData,
        bytes32 callHash
    ) private view returns (bytes4 selector, bool hasPolicy) {
        if (leaf.allowOffchainReceipts || callData.length < 4 || target != root.target) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
        selector = bytes4(callData[0:4]);
        bytes32 exactHash = _effectiveExactCallHash(leaf, root);
        if (selector != root.selector || (exactHash != bytes32(0) && callHash != exactHash)) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
        bool active;
        (active, hasPolicy) = _isChainActive(ChainQuery(mandateId, leaf.depth, address(0)));
        if (!active) revert AVACoreTypes.InvalidState(mandateId);
        if (_isBuiltinL2Selector(selector)) {
            _validateBuiltinL2Calldata(mandateId, leaf, root, target, selector, callData);
        }
    }

    function _finalizeL2Consumption(
        uint256 mandateId,
        StoredMandate storage leaf,
        StoredMandate storage root,
        address target,
        bytes4 selector,
        bytes calldata callData,
        bytes32 callHash,
        bool hasPolicy
    ) private returns (uint32 leafUseIndex) {
        // Siblings share their ancestors’ remaining quota.
        uint256 currId = mandateId;
        for (uint256 steps; steps <= MAX_DELEGATION_DEPTH;) {
            StoredMandate storage node = mandates[currId];
            uint32 nextUse;
            unchecked {
                nextUse = ++node.usedCount;
            }
            if (currId == mandateId) leafUseIndex = nextUse;
            uint64 parentId = node.parentMandateId;
            if (parentId == 0) break;
            currId = parentId;
            unchecked {
                ++steps;
            }
        }

        // Each policy sees the same call, subject to its own mandate’s restrictions.
        if (hasPolicy) {
            _validateChainPolicies(mandateId, callHash, callData);
        }

        emit HierarchicalActionExecuted(
            mandateId,
            leaf.rootMandateId,
            root.appId,
            root.principalSubjectId,
            root.granter,
            leaf.delegate,
            leaf.depth,
            target,
            selector,
            callHash,
            leafUseIndex
        );
    }

    function _validateChainPolicies(uint256 leafMandateId, bytes32 callHash, bytes memory payload)
        private
        view
        returns (bool)
    {
        StoredMandate storage leaf = mandates[leafMandateId];
        StoredMandate storage root = mandates[leaf.rootMandateId];
        bool offchain = leaf.allowOffchainReceipts;
        bytes4 validateSel = IAVADelegationPolicy.validateDelegation.selector;
        bytes32 appId = root.appId;
        bytes32 workflowKey = _effectiveWorkflowKey(leaf, root);
        bytes32 roleKey = root.roleKey;
        bytes32 actionKey = root.actionKey;
        address principalAccount = root.granter;
        bytes32 principalSubjectId = root.principalSubjectId;
        address delegate = leaf.delegate;
        address target = root.target;
        bytes4 selector = root.selector;

        uint256 buf;
        uint256 totalLen;
        assembly ("memory-safe") {
            buf := mload(0x40)
            let payloadLen := mload(payload)
            let paddedLen := and(add(payloadLen, 31), not(31))
            totalLen := add(0x224, paddedLen)
            mstore(0x40, add(buf, and(add(totalLen, 31), not(31))))
            mstore(buf, validateSel)
            mstore(add(buf, 0x04), 0x20)
            let head := add(buf, 0x24)
            mstore(add(head, 0x20), appId)
            mstore(add(head, 0x40), workflowKey)
            mstore(add(head, 0x60), roleKey)
            mstore(add(head, 0x80), actionKey)
            mstore(add(head, 0xa0), and(principalAccount, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(head, 0xc0), principalSubjectId)
            mstore(add(head, 0xe0), and(delegate, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(head, 0x100), and(target, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(head, 0x120), and(selector, shl(224, 0xffffffff)))
            mstore(add(head, 0x160), callHash)
            mstore(add(head, 0x180), 0)
            mstore(add(head, 0x1a0), iszero(iszero(offchain)))
            mstore(add(head, 0x1c0), 0x1e0)
            mstore(add(head, 0x1e0), payloadLen)
            if and(payloadLen, 31) {
                mstore(add(head, add(0x200, sub(paddedLen, 32))), 0)
            }
            mcopy(add(head, 0x200), add(payload, 32), payloadLen)
        }

        uint256 currId = leafMandateId;
        for (uint256 steps; steps <= MAX_DELEGATION_DEPTH;) {
            StoredMandate storage node = mandates[currId];
            address policy = node.policyModule;
            if (policy != address(0)) {
                bytes32 scopeHash = _effectiveScopeHash(node, root);
                uint32 useIndex = offchain ? 0 : node.usedCount;
                bool ok;
                assembly ("memory-safe") {
                    let head := add(buf, 0x24)
                    mstore(head, currId)
                    mstore(add(head, 0x140), scopeHash)
                    mstore(add(head, 0x180), and(useIndex, 0xffffffff))
                    ok := staticcall(gas(), policy, buf, totalLen, 0, 0)
                    if iszero(ok) {
                        if iszero(offchain) {
                            let rds := returndatasize()
                            returndatacopy(0, 0, rds)
                            revert(0, rds)
                        }
                    }
                }
                if (!ok) return false;
            }
            uint64 parentId = node.parentMandateId;
            if (parentId == 0) break;
            currId = parentId;
            unchecked {
                ++steps;
            }
        }
        return true;
    }

    function _validateBuiltinL2Calldata(
        uint256 mandateId,
        StoredMandate storage leaf,
        StoredMandate storage root,
        address target,
        bytes4 selector,
        bytes calldata callData
    ) private view {
        if (selector == SELECTOR_REGISTER_EVIDENCE || selector == SELECTOR_REGISTER_GOVERNED_OBJECT) {
            bool isEv = selector == SELECTOR_REGISTER_EVIDENCE;
            uint256 minWords = isEv ? 10 : 13;
            if (callData.length < 36) revert AVACoreTypes.InvalidState(mandateId);
            uint256 off = uint256(_readWordUnchecked(callData, 4, 0));
            if (off > callData.length - 4 || callData.length - 4 - off < minWords * 32) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            uint256 base = 4 + off;
            _requireScopedIdentity(
                mandateId,
                leaf,
                root,
                _readWordUnchecked(callData, base, 0),
                _readWordUnchecked(callData, base, 1),
                _readWordUnchecked(callData, base, 3),
                _readWordUnchecked(callData, base, isEv ? 8 : 11),
                _readWordUnchecked(callData, base, isEv ? 6 : 4)
            );
            return;
        }
        if (selector == SELECTOR_DECISION_CHOOSE) {
            if (callData.length < 4 + 6 * 32) revert AVACoreTypes.InvalidState(mandateId);
            uint256 requestId = uint256(_readWordUnchecked(callData, 4, 0));
            bytes32 optionKey = _readWordUnchecked(callData, 4, 1);
            bytes32 roleKey = _readWordUnchecked(callData, 4, 4);
            bytes32 authorityId = _readWordUnchecked(callData, 4, 5);
            bytes32 leafScope = _effectiveScopeHash(leaf, root);
            if (
                roleKey != root.roleKey || authorityId != root.principalSubjectId
                    || (leafScope != bytes32(0) && decisionRequestScopeHash(requestId) != leafScope)
            ) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            bytes4 getReqSel = AVADecisionRegistry.getRequest.selector;
            bool ok;
            bytes32 reqAppId;
            bytes32 reqWorkflowKey;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, getReqSel)
                mstore(add(ptr, 4), requestId)
                let callOk := staticcall(gas(), target, ptr, 0x24, ptr, 0x60)
                ok := and(callOk, iszero(lt(returndatasize(), 0x60)))
                reqAppId := mload(add(ptr, 0x20))
                reqWorkflowKey := mload(add(ptr, 0x40))
            }
            bytes32 leafWorkflow = _effectiveWorkflowKey(leaf, root);
            if (!ok || reqAppId != root.appId || (leafWorkflow != bytes32(0) && reqWorkflowKey != leafWorkflow))
            {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            bytes4 getAdmSel = AVADecisionRegistry.getAdmissibleDecisions.selector;
            address rootAcct = root.granter;
            bool optionMatched;
            bytes32 matchedActionKey;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, getAdmSel)
                mstore(add(ptr, 4), requestId)
                mstore(add(ptr, 0x24), and(rootAcct, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 0x44), roleKey)
                mstore(add(ptr, 0x64), authorityId)
                let callOk := staticcall(gas(), target, ptr, 0x84, 0, 0)
                let rds := returndatasize()
                if iszero(callOk) {
                    returndatacopy(0, 0, rds)
                    revert(0, rds)
                }
                if iszero(lt(rds, 0x40)) {
                    returndatacopy(ptr, 0, rds)
                    let off := mload(ptr)
                    if and(iszero(gt(off, sub(rds, 0x20))), iszero(gt(off, 0xffffffff))) {
                        let arrLen := mload(add(ptr, off))
                        let dataStart := add(off, 0x20)
                        if iszero(gt(arrLen, div(sub(rds, dataStart), 0xc0))) {
                            let cur := add(ptr, dataStart)
                            let end := add(cur, mul(arrLen, 0xc0))
                            for {} lt(cur, end) { cur := add(cur, 0xc0) } {
                                if eq(mload(cur), optionKey) {
                                    matchedActionKey := mload(add(cur, 0x40))
                                    optionMatched := 1
                                    break
                                }
                            }
                        }
                    }
                }
            }
            if (!optionMatched) revert AVACoreTypes.InvalidState(mandateId);
            if (matchedActionKey != root.actionKey) {
                revert AVACoreTypes.NotAuthorised(leaf.delegate, matchedActionKey);
            }
            return;
        }
        if (selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST) {
            bool supported = selector == SELECTOR_CREATE_SUPPORTED_REQUEST;
            if (callData.length < (supported ? 292 : 260)) revert AVACoreTypes.InvalidState(mandateId);
            uint256 stateId = uint256(_readWordUnchecked(callData, 4, 0));
            bytes32 responseClass = _readWordUnchecked(callData, 4, 2);
            bytes32 roleKey = _readWordUnchecked(callData, 4, supported ? 7 : 6);
            bytes32 authorityId = _readWordUnchecked(callData, 4, supported ? 8 : 7);
            AVAGovernanceKernel.RecognisedStateReference memory src =
                GOVERNANCE_KERNEL.getRecognisedStateReference(stateId);
            _requireScopedIdentity(mandateId, leaf, root, src.appId, src.workflowKey, roleKey, authorityId, responseClass);
        }
    }

    function _readWordUnchecked(bytes calldata data, uint256 base, uint256 wordIndex)
        private
        pure
        returns (bytes32 word)
    {
        assembly ("memory-safe") {
            word := calldataload(add(data.offset, add(base, shl(5, wordIndex))))
        }
    }

    function _effectiveWorkflowKey(StoredMandate storage m, StoredMandate storage root)
        private
        view
        returns (bytes32)
    {
        return (m.rootInheritFlags & FLAG_WF_EQ_ROOT) != 0 ? root.workflowKey : m.workflowKey;
    }

    function _effectiveScopeHash(StoredMandate storage m, StoredMandate storage root)
        private
        view
        returns (bytes32)
    {
        return (m.rootInheritFlags & FLAG_SCOPE_EQ_ROOT) != 0 ? root.scopeHash : m.scopeHash;
    }

    function _effectiveExactCallHash(StoredMandate storage m, StoredMandate storage root)
        private
        view
        returns (bytes32)
    {
        return (m.rootInheritFlags & FLAG_CALL_EQ_ROOT) != 0 ? root.exactCallHash : m.exactCallHash;
    }

    function _matchesScope(
        StoredMandate storage leaf,
        StoredMandate storage root,
        bytes32 appId,
        bytes32 workflowKey,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 scopedValue
    ) private view returns (bool) {
        bytes32 leafWorkflow = _effectiveWorkflowKey(leaf, root);
        bytes32 leafScope = _effectiveScopeHash(leaf, root);
        return appId == root.appId && (leafWorkflow == bytes32(0) || workflowKey == leafWorkflow)
            && roleKey == root.roleKey && authorityId == root.principalSubjectId
            && (leafScope == bytes32(0) || scopedValue == leafScope);
    }

    function _requireScopedIdentity(
        uint256 mandateId,
        StoredMandate storage leaf,
        StoredMandate storage root,
        bytes32 appId,
        bytes32 workflowKey,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 scopedValue
    ) private view {
        if (!_matchesScope(leaf, root, appId, workflowKey, roleKey, authorityId, scopedValue)) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
    }

    function _verifyL1Preimage(
        StoredMandate storage leaf,
        StoredMandate storage root,
        address rootPrincipalAccount,
        address verifyingContract,
        L1PreimageKind kind,
        bytes memory encodedPreimage,
        bytes32 digest
    ) private view returns (bool) {
        bool isReceipt = kind == L1PreimageKind.OffchainReceipt;
        if (!isReceipt && kind != L1PreimageKind.SignedEvidenceRegistration) return false;
        if (isReceipt) {
            if (
                root.selector != SELECTOR_OFFCHAIN_RECEIPT
                    || address(AVAOffchainAnchorExtension(verifyingContract).GOVERNANCE_KERNEL())
                        != address(GOVERNANCE_KERNEL)
            ) {
                return false;
            }
        } else if (
            verifyingContract != address(EVIDENCE_REGISTRY) || root.selector != SELECTOR_SIGNED_EVIDENCE
                || root.actionKey != AVACoreTypes.ACTION_REGISTER_EVIDENCE
        ) {
            return false;
        }

        uint256 minHead = isReceipt ? 32 : 4 * 32;
        uint256 minStruct = isReceipt ? 16 * 32 : 10 * 32;
        if (encodedPreimage.length < minHead) return false;
        uint256 off = uint256(_readMemWord(encodedPreimage, 0));
        if (off > encodedPreimage.length || encodedPreimage.length - off < minStruct) return false;

        uint256 base = isReceipt ? off + 32 : off;
        bytes32 signerWord = _readMemWord(encodedPreimage, isReceipt ? off + 7 * 32 : 1 * 32);
        uint256 ts = uint256(_readMemWord(encodedPreimage, isReceipt ? off + 12 * 32 : 2 * 32));
        if (
            signerWord != bytes32(uint256(uint160(rootPrincipalAccount))) || ts < leaf.validAfter
                || ts >= leaf.validUntil
                || (isReceipt && _readMemWord(encodedPreimage, off + 5 * 32) != root.actionKey)
                || !_matchesScope(
                    leaf,
                    root,
                    _readMemWord(encodedPreimage, base),
                    _readMemWord(encodedPreimage, base + 32),
                    _readMemWord(encodedPreimage, base + 3 * 32),
                    _readMemWord(encodedPreimage, isReceipt ? off + 6 * 32 : off + 8 * 32),
                    _readMemWord(encodedPreimage, isReceipt ? off + 10 * 32 : off + 6 * 32)
                )
        ) {
            return false;
        }

        bytes4 digestSelector = isReceipt
            ? AVAOffchainAnchorExtension.receiptDigest.selector
            : AVAEvidenceRegistry.signedEvidenceDigest.selector;
        bool ok;
        bytes32 computedDigest;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let len := mload(encodedPreimage)
            mstore(ptr, digestSelector)
            mcopy(add(ptr, 4), add(encodedPreimage, 32), len)
            let callOk := staticcall(gas(), verifyingContract, ptr, add(len, 4), 0x00, 0x20)
            ok := and(callOk, eq(returndatasize(), 0x20))
            computedDigest := mload(0x00)
        }
        return ok && computedDigest == digest;
    }

    function _readMemWord(bytes memory data, uint256 offset) private pure returns (bytes32 word) {
        assembly ("memory-safe") {
            word := mload(add(add(data, 32), offset))
        }
    }

    function _validateBuiltinTargetBinding(address target, bytes4 selector, bytes32 actionKey) private view {
        if (selector == SELECTOR_SIGNED_EVIDENCE || selector == SELECTOR_REGISTER_EVIDENCE) {
            if (target != address(EVIDENCE_REGISTRY) || actionKey != AVACoreTypes.ACTION_REGISTER_EVIDENCE) {
                revert AVACoreTypes.InvalidState(0);
            }
        } else if (selector == SELECTOR_REGISTER_GOVERNED_OBJECT) {
            if (target != address(GOVERNANCE_KERNEL) || actionKey != AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT) {
                revert AVACoreTypes.InvalidState(0);
            }
        } else if (
            selector == SELECTOR_OFFCHAIN_RECEIPT || selector == SELECTOR_DECISION_CHOOSE
                || selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST
        ) {
            if (address(AVAOffchainAnchorExtension(target).GOVERNANCE_KERNEL()) != address(GOVERNANCE_KERNEL)) {
                revert AVACoreTypes.InvalidState(0);
            }
            if (
                (selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST)
                    && actionKey != AVARequestAllocation(target).ACTION_CREATE_REQUEST()
            ) {
                revert AVACoreTypes.InvalidState(0);
            }
        }
    }

    function _isForbiddenTarget(address target) private view returns (bool) {
        if (
            target == address(this) || target == address(APPLICATION_REGISTRY) || target == address(IDENTITY_REGISTRY)
                || target == address(AUTHORITY_MATRIX) || target == address(RULE_PACKAGE_REGISTRY)
                || target == address(DISCLOSURE_REGISTRY) || target == CORRECTIONS
                || (V1_DELEGATION_REGISTRY != address(0) && target == V1_DELEGATION_REGISTRY)
                || (RULE_GOVERNANCE != address(0) && target == RULE_GOVERNANCE)
        ) {
            return true;
        }
        (bool ok, bytes32 w) = _probeRaw(target, PROBE_ACTION_REVISE_RULE);
        if (ok && w == EXPECTED_ACTION_REVISE_RULE) return true;
        if (_probeNonZero(target, PROBE_DELEGATED_SIG_MAGIC)) return true;
        if (_probeNonZero(target, PROBE_DELEGATION_REGISTRY)) return true;
        return _probeNonZero(target, PROBE_HIERARCHICAL_DELEGATION);
    }

    function _probeNonZero(address target, bytes4 selector) private view returns (bool) {
        (bool ok, bytes32 w) = _probeRaw(target, selector);
        return ok && w != bytes32(0);
    }

    function _isDisallowedRootGranter(address account, bool allowSelfV2) private view returns (bool) {
        if (account.code.length == 0) return false;
        (bool hasV1, bytes32 v1Reg) = _probeRaw(account, PROBE_DELEGATION_REGISTRY);
        if (hasV1 && v1Reg != bytes32(0)) return true;
        (bool hasV2, bytes32 v2Reg) = _probeRaw(account, PROBE_HIERARCHICAL_DELEGATION);
        if (hasV2 && v2Reg != bytes32(0)) {
            if (!allowSelfV2 || v2Reg != bytes32(uint256(uint160(address(this))))) return true;
            (bool hasOwner, bytes32 ownerWord) = _probeRaw(account, PROBE_OWNER);
            if (!hasOwner || ownerWord == bytes32(0)) return true;
            return _isDisallowedRootGranter(address(uint160(uint256(ownerWord))), false);
        }
        return false;
    }

    function _probeRaw(address target, bytes4 selector) private view returns (bool ok32, bytes32 word) {
        assembly ("memory-safe") {
            mstore(0x00, selector)
            let ok := staticcall(10000, target, 0x00, 0x04, 0x00, 0x20)
            ok32 := and(ok, eq(returndatasize(), 0x20))
            if ok32 { word := mload(0x00) }
        }
    }

    function _isActionEnabled(StoredMandate storage node, bool offchain, uint8 leafDepth) private view returns (bool) {
        HierarchicalActionConfig storage cfg =
            hierarchicalActions[_actionKey(node.appId, node.roleKey, node.actionKey, node.target, node.selector)];
        return cfg.enabled && (offchain ? cfg.allowL1 : cfg.allowL2) && leafDepth <= cfg.maxDepthCap;
    }

    function _isAncestorGranter(uint256 parentMandateId, address candidate) private view returns (bool) {
        uint256 currId = parentMandateId;
        for (uint256 steps; steps <= MAX_DELEGATION_DEPTH && currId != 0;) {
            StoredMandate storage node = mandates[currId];
            if (node.granter == candidate) return true;
            currId = node.parentMandateId;
            unchecked {
                ++steps;
            }
        }
        return false;
    }

    function _isL1Selector(bytes4 selector) private pure returns (bool) {
        return selector == SELECTOR_OFFCHAIN_RECEIPT || selector == SELECTOR_SIGNED_EVIDENCE;
    }

    function _isBuiltinL2Selector(bytes4 selector) private pure returns (bool) {
        return selector == SELECTOR_REGISTER_EVIDENCE || selector == SELECTOR_REGISTER_GOVERNED_OBJECT
            || selector == SELECTOR_DECISION_CHOOSE || selector == SELECTOR_CREATE_REQUEST
            || selector == SELECTOR_CREATE_SUPPORTED_REQUEST;
    }

    function _mandate(uint256 mandateId) private view returns (StoredMandate storage mandate) {
        mandate = mandates[mandateId];
        if (mandate.rootMandateId == 0) revert AVACoreTypes.UnknownReference(mandateId);
    }

    function _actionKey(bytes32 appId, bytes32 roleKey, bytes32 actionKey, address target, bytes4 selector)
        private
        pure
        returns (bytes32 hash)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 32), roleKey)
            mstore(add(ptr, 64), actionKey)
            mstore(add(ptr, 96), and(target, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 128), and(selector, shl(224, 0xffffffff)))
            hash := keccak256(ptr, 160)
        }
    }
}
