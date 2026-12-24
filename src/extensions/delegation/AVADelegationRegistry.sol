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
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";
import {AVADelegationLib} from "./AVADelegationLib.sol";
import {IAVADelegationPolicy} from "./IAVADelegationPolicy.sol";

/// @notice Grant limited single-hop mandates for signed receipts and on-chain calls.
/// @dev Enforces explicit action configuration, live Core authority checks, bounded quotas and expiry,
///      calldata and preimage scope verification, and revocation by mandate, epoch, or admin freeze.
contract AVADelegationRegistry is RuleModuleIdentity {
    enum L1PreimageKind {
        None,
        OffchainReceipt,
        SignedEvidenceRegistration
    }

    struct DelegatableActionInput {
        bytes32 appId;
        bytes32 roleKey;
        bytes32 actionKey;
        address target;
        bytes4 selector;
        bool allowL1;
        bool allowL2;
        uint64 maxDuration;
        uint32 maxUsesCap;
        bool enabled;
    }

    struct DelegatableActionConfig {
        bool enabled;
        bool allowL1;
        bool allowL2;
        uint64 maxDuration;
        uint32 maxUsesCap;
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
    }

    struct Mandate {
        uint256 id;
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 principalSubjectId;
        bytes32 scopeHash;
        bytes32 exactCallHash;
        bytes32 policyModuleIdentityHash;
        address principalAccount;
        uint64 principalEpoch;
        uint32 maxUses;
        address delegate;
        uint64 validAfter;
        uint32 usedCount;
        address target;
        bytes4 selector;
        uint64 validUntil;
        address policyModule;
        uint64 grantedAt;
        bool allowOffchainReceipts;
        bool revoked;
        bool frozen;
    }

    bytes4 public constant SELECTOR_OFFCHAIN_RECEIPT = AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector;
    bytes4 public constant SELECTOR_SIGNED_EVIDENCE = AVAEvidenceRegistry.registerSignedEvidence.selector;
    bytes4 public constant SELECTOR_REGISTER_EVIDENCE = AVAEvidenceRegistry.registerEvidence.selector;
    bytes4 public constant SELECTOR_REGISTER_GOVERNED_OBJECT = AVAGovernanceKernel.registerGovernedObject.selector;
    bytes4 public constant SELECTOR_DECISION_CHOOSE = AVADecisionRegistry.choose.selector;
    bytes4 public constant SELECTOR_CREATE_REQUEST = AVARequestAllocation.createRequest.selector;
    bytes4 public constant SELECTOR_CREATE_SUPPORTED_REQUEST = AVARequestAllocation.createSupportedRequest.selector;

    bytes8 public constant DELEGATED_SIG_MAGIC = bytes8(keccak256("ava.delegated-l1-signature.v1"));

    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("AVA Agent Delegation");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 private constant DELEGATED_L1_SIGNATURE_TYPEHASH =
        keccak256("DelegatedL1Signature(address principalAccount,uint256 mandateId,bytes32 targetDigest)");
    bytes32 private constant DELEGATED_EXECUTION_TYPEHASH = keccak256(
        "DelegatedExecution(address principalAccount,uint256 mandateId,address target,bytes32 callHash,uint64 deadline,bytes32 nonce)"
    );

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVADisclosurePolicyRegistry public immutable DISCLOSURE_REGISTRY;
    address private immutable CORRECTIONS;
    bytes32 private immutable MODULE_CONFIG_HASH;
    uint256 private immutable INITIAL_CHAIN_ID;
    bytes32 private immutable INITIAL_DOMAIN_SEPARATOR;

    struct StoredMandate {
        // Packed writes in grantMandate depend on this slot/bit layout.
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 principalSubjectId;
        bytes32 scopeHash;
        bytes32 exactCallHash;
        bytes32 policyModuleIdentityHash;
        address principalAccount;
        uint64 principalEpoch;
        uint32 maxUses;
        address delegate;
        uint64 validAfter;
        uint32 usedCount;
        address target;
        bytes4 selector;
        uint64 validUntil;
        address policyModule;
        uint64 grantedAt;
        bool allowOffchainReceipts;
        bool revoked;
        bool frozen;
    }

    mapping(bytes32 => DelegatableActionConfig) private delegatableActions;
    mapping(uint256 => StoredMandate) private mandates;
    mapping(address => uint64) public principalEpoch;
    mapping(address => mapping(bytes32 => bool)) public usedExecutionNonces;
    uint256 public nextMandateId = 1;

    event DelegatableActionConfigured(
        bytes32 indexed appId,
        bytes32 indexed roleKey,
        bytes32 indexed actionKey,
        address target,
        bytes4 selector,
        bool allowL1,
        bool allowL2,
        uint64 maxDuration,
        uint32 maxUsesCap,
        bool enabled
    );
    event MandateGranted(
        uint256 indexed mandateId,
        bytes32 indexed appId,
        bytes32 indexed principalSubjectId,
        address principalAccount,
        address delegate,
        address target,
        bytes4 selector,
        uint64 validAfter,
        uint64 validUntil,
        uint32 maxUses,
        bool allowOffchainReceipts
    );
    event MandateRevoked(uint256 indexed mandateId, bytes32 indexed appId, address indexed actor, bytes32 reasonHash);
    event MandateFrozen(uint256 indexed mandateId, bytes32 indexed appId, address indexed admin, bytes32 reasonHash);
    event MandateRenounced(
        uint256 indexed mandateId, bytes32 indexed appId, address indexed delegate, bytes32 reasonHash
    );
    event PrincipalEpochBumped(address indexed principalAccount, uint64 newEpoch);
    event DelegatedExecutionNonceCancelled(address indexed delegate, bytes32 indexed nonce);
    event DelegatedActionExecuted(
        uint256 indexed mandateId,
        bytes32 indexed appId,
        bytes32 indexed principalSubjectId,
        address principalAccount,
        address delegate,
        address target,
        bytes4 selector,
        bytes32 callHash,
        uint32 useIndex
    );

    constructor(AVAGovernanceKernel host) {
        if (!AVACoreTypes.hasContractCode(address(host))) revert AVACoreTypes.EmptyValue();
        GOVERNANCE_KERNEL = host;
        AUTHORITY_MATRIX = host.AUTHORITY_MATRIX();
        APPLICATION_REGISTRY = AUTHORITY_MATRIX.APPLICATION_REGISTRY();
        IDENTITY_REGISTRY = host.IDENTITY_REGISTRY();
        EVIDENCE_REGISTRY = host.EVIDENCE_REGISTRY();
        RULE_PACKAGE_REGISTRY = host.RULE_PACKAGE_REGISTRY();
        DISCLOSURE_REGISTRY = host.DISCLOSURE_REGISTRY();
        CORRECTIONS = address(host.CORRECTIONS());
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
        return (hex"0f", "AVA Agent Delegation", "1", block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    function decisionRequestScopeHash(uint256 requestId) public pure returns (bytes32) {
        return AVADelegationLib.decisionRequestScopeHash(requestId);
    }

    function delegatedL1Digest(address principalAccount, uint256 mandateId, bytes32 targetDigest)
        public
        view
        returns (bytes32)
    {
        bytes32 typeHash = DELEGATED_L1_SIGNATURE_TYPEHASH;
        bytes32 structHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), and(principalAccount, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x40), mandateId)
            mstore(add(ptr, 0x60), targetDigest)
            structHash := keccak256(ptr, 0x80)
        }
        return _eip712Digest(structHash);
    }

    function delegatedExecutionDigest(
        address principalAccount,
        uint256 mandateId,
        address target,
        bytes32 callHash,
        uint64 deadline,
        bytes32 nonce
    ) public view returns (bytes32) {
        bytes32 typeHash = DELEGATED_EXECUTION_TYPEHASH;
        bytes32 structHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), and(principalAccount, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x40), mandateId)
            mstore(add(ptr, 0x60), and(target, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x80), callHash)
            mstore(add(ptr, 0xa0), and(deadline, 0xffffffffffffffff))
            mstore(add(ptr, 0xc0), nonce)
            structHash := keccak256(ptr, 0xe0)
        }
        return _eip712Digest(structHash);
    }

    function _eip712Digest(bytes32 structHash) private view returns (bytes32) {
        return AVAExtensionHelpers.toTypedDataHash(domainSeparator(), structHash);
    }

    /// @notice Enable or disable single-hop delegation for an action. Actions are disabled until configured.
    function configureDelegatableAction(DelegatableActionInput calldata input) external {
        if (input.appId == bytes32(0) || input.roleKey == bytes32(0) || input.actionKey == bytes32(0) || input.selector == bytes4(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, input.appId);

        if (input.enabled) {
            if (!AVACoreTypes.hasContractCode(input.target) || _isForbiddenTarget(input.target)) {
                revert AVACoreTypes.InvalidState(0);
            }
            if (AVADelegationLib.isL1Selector(input.selector)) {
                if (!input.allowL1 || input.allowL2 || input.maxUsesCap != 0) revert AVACoreTypes.InvalidState(0);
            } else {
                if (input.allowL1 || !input.allowL2 || input.maxUsesCap == 0) revert AVACoreTypes.InvalidState(0);
            }
            AVADelegationLib.validateBuiltinTargetBinding(
                input.target, input.selector, input.actionKey, address(GOVERNANCE_KERNEL), address(EVIDENCE_REGISTRY)
            );
        }

        bytes32 key = AVADelegationLib.actionKey(input.appId, input.roleKey, input.actionKey, input.target, input.selector);
        DelegatableActionConfig memory cfg = DelegatableActionConfig({
            enabled: input.enabled,
            allowL1: input.enabled && input.allowL1,
            allowL2: input.enabled && input.allowL2,
            maxDuration: input.enabled ? input.maxDuration : 0,
            maxUsesCap: input.enabled ? input.maxUsesCap : 0
        });
        delegatableActions[key] = cfg;

        emit DelegatableActionConfigured(
            input.appId,
            input.roleKey,
            input.actionKey,
            input.target,
            input.selector,
            cfg.allowL1,
            cfg.allowL2,
            cfg.maxDuration,
            cfg.maxUsesCap,
            cfg.enabled
        );
    }

    /// @notice Principal grants a bounded mandate to a delegate key under an enabled application action.
    function grantMandate(MandateInput calldata input) external returns (uint256 mandateId) {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.roleKey == bytes32(0)
                || input.actionKey == bytes32(0) || input.principalSubjectId == bytes32(0) || input.delegate == address(0)
                || input.target == address(0) || input.selector == bytes4(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (
            input.delegate == msg.sender
                || RULE_PACKAGE_REGISTRY.governanceController(input.appId, input.workflowKey) == input.target
        ) {
            revert AVACoreTypes.InvalidState(0);
        }

        DelegatableActionConfig storage cfg = delegatableActions[
            AVADelegationLib.actionKey(input.appId, input.roleKey, input.actionKey, input.target, input.selector)
        ];
        if (!cfg.enabled) revert AVACoreTypes.InvalidState(0);

        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, input.appId, input.roleKey, input.actionKey, input.principalSubjectId
        );

        if (input.validUntil <= block.timestamp || input.validUntil <= input.validAfter) {
            revert AVACoreTypes.InvalidState(0);
        }
        if (cfg.maxDuration != 0 && input.validUntil - input.validAfter > cfg.maxDuration) {
            revert AVACoreTypes.InvalidState(0);
        }

        if (input.allowOffchainReceipts) {
            if (!cfg.allowL1 || input.maxUses != 0 || input.exactCallHash != bytes32(0)) {
                revert AVACoreTypes.InvalidState(0);
            }
        } else {
            if (!cfg.allowL2 || input.maxUses == 0 || input.maxUses > cfg.maxUsesCap) {
                revert AVACoreTypes.InvalidState(0);
            }
            if (
                !AVADelegationLib.isBuiltinL2Selector(input.selector) && input.exactCallHash == bytes32(0)
                    && input.policyModule == address(0)
            ) {
                revert AVACoreTypes.InvalidState(0);
            }
        }

        bytes32 policyIdentity;
        if (input.policyModule != address(0)) {
            if (!AVACoreTypes.hasContractCode(input.policyModule)) revert AVACoreTypes.EmptyValue();
            policyIdentity = IRuleModuleIdentity(input.policyModule).moduleIdentityHash();
            if (policyIdentity == bytes32(0)) revert AVACoreTypes.EmptyValue();
        }

        mandateId = nextMandateId++;
        StoredMandate storage mandate = mandates[mandateId];
        mandate.appId = input.appId;
        mandate.workflowKey = input.workflowKey;
        mandate.roleKey = input.roleKey;
        mandate.actionKey = input.actionKey;
        mandate.principalSubjectId = input.principalSubjectId;
        if (input.scopeHash != bytes32(0)) mandate.scopeHash = input.scopeHash;
        if (input.exactCallHash != bytes32(0)) mandate.exactCallHash = input.exactCallHash;
        if (policyIdentity != bytes32(0)) mandate.policyModuleIdentityHash = policyIdentity;
        uint256 slot8 = uint256(uint160(msg.sender)) | (uint256(principalEpoch[msg.sender]) << 160)
            | (uint256(input.maxUses) << 224);
        uint256 slot9 = uint256(uint160(input.delegate)) | (uint256(input.validAfter) << 160);
        uint256 slot10 = uint256(uint160(input.target)) | (uint256(uint32(input.selector)) << 160)
            | (uint256(input.validUntil) << 192);
        uint256 slot11 = uint256(uint160(input.policyModule)) | (uint256(uint64(block.timestamp)) << 160)
            | (input.allowOffchainReceipts ? (uint256(1) << 224) : 0);
        assembly ("memory-safe") {
            let s := mandate.slot
            sstore(add(s, 8), slot8)
            sstore(add(s, 9), slot9)
            sstore(add(s, 10), slot10)
            sstore(add(s, 11), slot11)
        }

        emit MandateGranted(
            mandateId,
            input.appId,
            input.principalSubjectId,
            msg.sender,
            input.delegate,
            input.target,
            input.selector,
            input.validAfter,
            input.validUntil,
            input.maxUses,
            input.allowOffchainReceipts
        );
    }

    function revokeMandate(uint256 mandateId, bytes32 reasonHash) external {
        _revokeMandate(mandateId, reasonHash, true);
    }

    /// @notice Invalidates all active mandates granted by msg.sender in constant time.
    function bumpPrincipalEpoch() external returns (uint64 newEpoch) {
        newEpoch = ++principalEpoch[msg.sender];
        emit PrincipalEpochBumped(msg.sender, newEpoch);
    }

    /// @notice Allows the application admin to freeze an active mandate.
    function freezeMandate(uint256 mandateId, bytes32 reasonHash) external {
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        StoredMandate storage mandate = _mandate(mandateId);
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, mandate.appId);
        if (mandate.frozen) revert AVACoreTypes.InvalidState(mandateId);
        mandate.frozen = true;
        emit MandateFrozen(mandateId, mandate.appId, msg.sender, reasonHash);
    }

    /// @notice A delegate can give up its mandate upon completion or suspected compromise.
    function renounceMandate(uint256 mandateId, bytes32 reasonHash) external {
        _revokeMandate(mandateId, reasonHash, false);
    }

    function _revokeMandate(uint256 mandateId, bytes32 reasonHash, bool byPrincipal) private {
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        StoredMandate storage mandate = _mandate(mandateId);
        if ((byPrincipal ? mandate.principalAccount : mandate.delegate) != msg.sender) {
            revert AVACoreTypes.NotAuthorised(msg.sender, mandate.actionKey);
        }
        if (mandate.revoked) revert AVACoreTypes.InvalidState(mandateId);
        mandate.revoked = true;
        if (byPrincipal) emit MandateRevoked(mandateId, mandate.appId, msg.sender, reasonHash);
        else emit MandateRenounced(mandateId, mandate.appId, msg.sender, reasonHash);
    }

    /// @notice Allows a delegate to cancel an unused relayed execution nonce before submission.
    function cancelDelegatedExecutionNonce(bytes32 nonce) external {
        if (nonce == bytes32(0)) revert AVACoreTypes.EmptyValue();
        if (usedExecutionNonces[msg.sender][nonce]) revert AVACoreTypes.InvalidState(0);
        usedExecutionNonces[msg.sender][nonce] = true;
        emit DelegatedExecutionNonceCancelled(msg.sender, nonce);
    }

    /// @notice Called strictly by mandate.principalAccount to validate and consume one delegated execution slot.
    function consumeExecution(uint256 mandateId, address delegateCaller, address target, bytes calldata callData)
        external
        returns (uint32 useIndex)
    {
        StoredMandate storage mandate = _mandate(mandateId);
        if (mandate.principalAccount != msg.sender || delegateCaller != mandate.delegate) {
            revert AVACoreTypes.NotAuthorised(delegateCaller, mandate.actionKey);
        }
        bytes32 callHash = keccak256(callData);
        bytes4 selector = _validateL2Preconditions(mandateId, mandate, target, callData, callHash);
        return _finalizeL2Consumption(mandateId, mandate, target, selector, callData, callHash);
    }

    /// @notice Called strictly by mandate.principalAccount for relayed EIP-712 signed delegated execution.
    function consumeSignedExecution(
        uint256 mandateId,
        address target,
        bytes calldata callData,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata delegateSignature
    ) external returns (address delegate, uint32 useIndex) {
        StoredMandate storage mandate = _mandate(mandateId);
        if (mandate.principalAccount != msg.sender) {
            revert AVACoreTypes.NotAuthorised(msg.sender, mandate.actionKey);
        }
        delegate = mandate.delegate;
        if (nonce == bytes32(0) || deadline < block.timestamp || usedExecutionNonces[delegate][nonce]) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
        bytes32 callHash = keccak256(callData);
        bytes4 selector = _validateL2Preconditions(mandateId, mandate, target, callData, callHash);
        bytes32 execDigest = delegatedExecutionDigest(msg.sender, mandateId, target, callHash, deadline, nonce);
        if (!SignatureChecker.isValidSignatureNow(delegate, execDigest, delegateSignature)) {
            revert AVACoreTypes.NotAuthorised(delegate, mandate.actionKey);
        }
        usedExecutionNonces[delegate][nonce] = true;
        useIndex = _finalizeL2Consumption(mandateId, mandate, target, selector, callData, callHash);
    }

    /// @notice ERC-1271 helper verifying a delegated off-chain signature envelope against preimage, scope, live authority, and revocation.
    function verifyDelegatedL1Signature(address principalAccount, bytes32 digest, bytes calldata payload)
        external
        view
        returns (bool)
    {
        if (principalAccount == address(0) || digest == bytes32(0)) return false;

        (
            uint256 mandateId,
            address verifyingContract,
            L1PreimageKind kind,
            bytes memory encodedPreimage,
            bytes memory delegateSignature
        ) = abi.decode(payload, (uint256, address, L1PreimageKind, bytes, bytes));

        StoredMandate storage mandate = mandates[mandateId];
        if (
            !_isMandateBaseActive(mandate) || mandate.principalAccount != principalAccount
                || !mandate.allowOffchainReceipts || mandate.target != verifyingContract
        ) {
            return false;
        }

        if (!_isActionEnabled(mandate, true)) return false;

        if (
            !AUTHORITY_MATRIX.isAuthorisedSubject(
                principalAccount, mandate.appId, mandate.roleKey, mandate.actionKey, mandate.principalSubjectId
            )
        ) {
            return false;
        }

        if (!_verifyL1Preimage(mandate, principalAccount, verifyingContract, kind, encodedPreimage, digest)) {
            return false;
        }

        if (mandate.policyModule != address(0)) {
            try IRuleModuleIdentity(mandate.policyModule).moduleIdentityHash() returns (bytes32 currentIdentity) {
                if (currentIdentity != mandate.policyModuleIdentityHash) return false;
            } catch {
                return false;
            }
            try IAVADelegationPolicy(mandate.policyModule).validateDelegation(
                IAVADelegationPolicy.DelegationExecutionContext({
                    mandateId: mandateId,
                    appId: mandate.appId,
                    workflowKey: mandate.workflowKey,
                    roleKey: mandate.roleKey,
                    actionKey: mandate.actionKey,
                    principalAccount: principalAccount,
                    principalSubjectId: mandate.principalSubjectId,
                    delegate: mandate.delegate,
                    target: verifyingContract,
                    selector: mandate.selector,
                    scopeHash: mandate.scopeHash,
                    callHash: digest,
                    useIndex: 0,
                    offchain: true,
                    payload: encodedPreimage
                })
            ) {} catch {
                return false;
            }
        }

        bytes32 delegatedDigest = delegatedL1Digest(principalAccount, mandateId, digest);
        return SignatureChecker.isValidSignatureNow(mandate.delegate, delegatedDigest, delegateSignature);
    }

    function getDelegatableAction(
        bytes32 appId,
        bytes32 roleKey,
        bytes32 actionKey,
        address target,
        bytes4 selector
    ) external view returns (DelegatableActionConfig memory) {
        return delegatableActions[AVADelegationLib.actionKey(appId, roleKey, actionKey, target, selector)];
    }

    function getMandate(uint256 mandateId) external view returns (Mandate memory) {
        StoredMandate storage m = _mandate(mandateId);
        return Mandate({
            id: mandateId,
            appId: m.appId,
            workflowKey: m.workflowKey,
            roleKey: m.roleKey,
            actionKey: m.actionKey,
            principalSubjectId: m.principalSubjectId,
            scopeHash: m.scopeHash,
            exactCallHash: m.exactCallHash,
            policyModuleIdentityHash: m.policyModuleIdentityHash,
            principalAccount: m.principalAccount,
            principalEpoch: m.principalEpoch,
            maxUses: m.maxUses,
            delegate: m.delegate,
            validAfter: m.validAfter,
            usedCount: m.usedCount,
            target: m.target,
            selector: m.selector,
            validUntil: m.validUntil,
            policyModule: m.policyModule,
            grantedAt: m.grantedAt,
            allowOffchainReceipts: m.allowOffchainReceipts,
            revoked: m.revoked,
            frozen: m.frozen
        });
    }

    function isMandateActive(uint256 mandateId) external view returns (bool) {
        StoredMandate storage mandate = mandates[mandateId];
        if (!_isMandateBaseActive(mandate)) return false;
        if (!mandate.allowOffchainReceipts && mandate.usedCount >= mandate.maxUses) return false;
        if (!_isActionEnabled(mandate, mandate.allowOffchainReceipts)) return false;
        address policy = mandate.policyModule;
        if (policy != address(0)) {
            try IRuleModuleIdentity(policy).moduleIdentityHash() returns (bytes32 currentIdentity) {
                if (currentIdentity != mandate.policyModuleIdentityHash) return false;
            } catch {
                return false;
            }
        }
        return AUTHORITY_MATRIX.isAuthorisedSubject(
            mandate.principalAccount, mandate.appId, mandate.roleKey, mandate.actionKey, mandate.principalSubjectId
        );
    }

    function _isMandateBaseActive(StoredMandate storage mandate) private view returns (bool) {
        return mandate.appId != bytes32(0) && !mandate.revoked && !mandate.frozen
            && mandate.principalEpoch == principalEpoch[mandate.principalAccount]
            && block.timestamp >= mandate.validAfter && block.timestamp <= mandate.validUntil
            && RULE_PACKAGE_REGISTRY.governanceController(mandate.appId, mandate.workflowKey) != mandate.target;
    }

    function _isActionEnabled(StoredMandate storage mandate, bool offchain) private view returns (bool) {
        DelegatableActionConfig storage cfg = delegatableActions[AVADelegationLib.actionKey(
            mandate.appId, mandate.roleKey, mandate.actionKey, mandate.target, mandate.selector
        )];
        return cfg.enabled && (offchain ? cfg.allowL1 : cfg.allowL2);
    }

    function _validateL2Preconditions(
        uint256 mandateId,
        StoredMandate storage mandate,
        address target,
        bytes calldata callData,
        bytes32 callHash
    ) private view returns (bytes4 selector) {
        if (
            !_isMandateBaseActive(mandate) || mandate.allowOffchainReceipts
                || mandate.usedCount >= mandate.maxUses || callData.length < 4 || target != mandate.target
        ) {
            revert AVACoreTypes.InvalidState(mandateId);
        }

        selector = bytes4(callData[0:4]);
        if (selector != mandate.selector || !_isActionEnabled(mandate, false)) {
            revert AVACoreTypes.InvalidState(mandateId);
        }

        AUTHORITY_MATRIX.requireAuthorisedSubject(
            mandate.principalAccount, mandate.appId, mandate.roleKey, mandate.actionKey, mandate.principalSubjectId
        );

        if (mandate.exactCallHash != bytes32(0) && callHash != mandate.exactCallHash) {
            revert AVACoreTypes.InvalidState(mandateId);
        }

        if (AVADelegationLib.isBuiltinL2Selector(selector)) {
            _validateBuiltinL2Calldata(mandateId, mandate, target, selector, callData);
        }
    }

    function _finalizeL2Consumption(
        uint256 mandateId,
        StoredMandate storage mandate,
        address target,
        bytes4 selector,
        bytes calldata callData,
        bytes32 callHash
    ) private returns (uint32 useIndex) {
        useIndex = ++mandate.usedCount;

        if (mandate.policyModule != address(0)) {
            if (IRuleModuleIdentity(mandate.policyModule).moduleIdentityHash() != mandate.policyModuleIdentityHash) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            IAVADelegationPolicy(mandate.policyModule).validateDelegation(
                IAVADelegationPolicy.DelegationExecutionContext({
                    mandateId: mandateId,
                    appId: mandate.appId,
                    workflowKey: mandate.workflowKey,
                    roleKey: mandate.roleKey,
                    actionKey: mandate.actionKey,
                    principalAccount: mandate.principalAccount,
                    principalSubjectId: mandate.principalSubjectId,
                    delegate: mandate.delegate,
                    target: target,
                    selector: selector,
                    scopeHash: mandate.scopeHash,
                    callHash: callHash,
                    useIndex: useIndex,
                    offchain: false,
                    payload: callData
                })
            );
        }

        emit DelegatedActionExecuted(
            mandateId,
            mandate.appId,
            mandate.principalSubjectId,
            mandate.principalAccount,
            mandate.delegate,
            target,
            selector,
            callHash,
            useIndex
        );
    }

    function _validateBuiltinL2Calldata(
        uint256 mandateId,
        StoredMandate storage mandate,
        address target,
        bytes4 selector,
        bytes calldata callData
    ) private view {
        if (selector == SELECTOR_REGISTER_EVIDENCE || selector == SELECTOR_REGISTER_GOVERNED_OBJECT) {
            (bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 authorityId, bytes32 scopedValue) =
                AVADelegationLib.extractEvidenceOrObjectCalldata(mandateId, selector == SELECTOR_REGISTER_EVIDENCE, callData);
            _requireScopedIdentity(mandateId, mandate, appId, workflowKey, roleKey, authorityId, scopedValue);
            return;
        }
        if (selector == SELECTOR_DECISION_CHOOSE) {
            (uint256 requestId, bytes32 optionKey, bytes32 roleKey, bytes32 authorityId) =
                AVADelegationLib.extractDecisionChooseCalldata(mandateId, callData);
            if (
                roleKey != mandate.roleKey || authorityId != mandate.principalSubjectId
                    || (mandate.scopeHash != bytes32(0) && decisionRequestScopeHash(requestId) != mandate.scopeHash)
            ) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            (bool ok, bytes32 reqAppId, bytes32 reqWorkflowKey) =
                AVADelegationLib.readDecisionRequestScope(target, requestId);
            if (!ok || reqAppId != mandate.appId || reqWorkflowKey != mandate.workflowKey) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            // Enforce option-level actionKey isolation: a procedural mandate cannot invoke a substantive Allocation option.
            (bool optionMatched, bytes32 matchedActionKey) = AVADelegationLib.findAdmissibleOptionActionKey(
                target, requestId, mandate.principalAccount, roleKey, authorityId, optionKey
            );
            if (!optionMatched) revert AVACoreTypes.InvalidState(mandateId);
            if (matchedActionKey != mandate.actionKey) {
                revert AVACoreTypes.NotAuthorised(mandate.delegate, matchedActionKey);
            }
            return;
        }
        if (selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST) {
            (uint256 stateId, bytes32 responseClass, bytes32 roleKey, bytes32 authorityId) =
                AVADelegationLib.extractCreateRequestCalldata(
                    mandateId, selector == SELECTOR_CREATE_SUPPORTED_REQUEST, callData
                );
            (, bytes32 appId, bytes32 workflowKey) = GOVERNANCE_KERNEL.fetchSourceStateTuple(stateId);
            _requireScopedIdentity(mandateId, mandate, appId, workflowKey, roleKey, authorityId, responseClass);
            return;
        }
    }

    function _requireScopedIdentity(
        uint256 mandateId,
        StoredMandate storage mandate,
        bytes32 appId,
        bytes32 workflowKey,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 scopedValue
    ) private view {
        if (
            appId != mandate.appId || workflowKey != mandate.workflowKey || roleKey != mandate.roleKey
                || authorityId != mandate.principalSubjectId
                || (mandate.scopeHash != bytes32(0) && scopedValue != mandate.scopeHash)
        ) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
    }

    function _verifyL1Preimage(
        StoredMandate storage mandate,
        address principalAccount,
        address verifyingContract,
        L1PreimageKind kind,
        bytes memory encodedPreimage,
        bytes32 digest
    ) private view returns (bool) {
        (bool targetOk, bool isReceipt) = AVADelegationLib.checkL1Target(
            uint8(kind),
            verifyingContract,
            mandate.selector,
            mandate.actionKey,
            address(GOVERNANCE_KERNEL),
            address(EVIDENCE_REGISTRY)
        );
        if (!targetOk) return false;

        (
            bool parsed,
            bytes32 signerWord,
            uint256 ts,
            bytes32 appId,
            bytes32 workflowKey,
            bytes32 roleKey,
            bytes32 receiptActionKey,
            bytes32 subjectId,
            bytes32 scopedValue
        ) = AVADelegationLib.parseL1Preimage(isReceipt, encodedPreimage);
        if (
            !parsed || signerWord != bytes32(uint256(uint160(principalAccount))) || ts < mandate.validAfter
                || ts > mandate.validUntil || (isReceipt && receiptActionKey != mandate.actionKey)
                || appId != mandate.appId || workflowKey != mandate.workflowKey || roleKey != mandate.roleKey
                || subjectId != mandate.principalSubjectId
                || (mandate.scopeHash != bytes32(0) && scopedValue != mandate.scopeHash)
        ) {
            return false;
        }

        return AVADelegationLib.verifyL1Digest(isReceipt, verifyingContract, encodedPreimage, digest);
    }

    function _isForbiddenTarget(address target) private view returns (bool) {
        return AVADelegationLib.isForbiddenTarget(
            target,
            address(this),
            address(APPLICATION_REGISTRY),
            address(IDENTITY_REGISTRY),
            address(AUTHORITY_MATRIX),
            address(RULE_PACKAGE_REGISTRY),
            address(DISCLOSURE_REGISTRY),
            CORRECTIONS,
            address(0),
            address(0)
        );
    }

    function _mandate(uint256 mandateId) private view returns (StoredMandate storage mandate) {
        mandate = mandates[mandateId];
        if (mandate.appId == bytes32(0)) revert AVACoreTypes.UnknownReference(mandateId);
    }
}
