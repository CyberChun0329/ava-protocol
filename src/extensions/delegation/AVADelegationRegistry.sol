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
import {IAVADecisionPolicy} from "../../core/interfaces/IAVADecisionPolicy.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {IRuleModuleIdentity, RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {ECDSA} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/ECDSA.sol";
import {SignatureChecker} from "../../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";
import {AVADecisionRegistry} from "../decisions/AVADecisionRegistry.sol";
import {AVAOffchainAnchorExtension} from "../offchain/AVAOffchainAnchorExtension.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";
import {IAVADelegationPolicy} from "./IAVADelegationPolicy.sol";

/// @notice Standard extension for institutional opt-in and principal-scoped AI agent delegation across L1 and L2.
/// @dev Enforces fail-closed institutional allowlists, live Core authority checks, bounded quotas/expiry,
///      calldata/preimage scope verification, and three-level O(1) revocation without modifying Core contracts.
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
    bytes32 private constant SCOPE_DECISION_REQUEST = keccak256("ava.delegation.scope.decision-request.v1");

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

    struct StoredMandate {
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
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(address(GOVERNANCE_KERNEL)));
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this))
        );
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
        return keccak256(abi.encode(SCOPE_DECISION_REQUEST, requestId));
    }

    function delegatedL1Digest(address principalAccount, uint256 mandateId, bytes32 targetDigest)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash =
            keccak256(abi.encode(DELEGATED_L1_SIGNATURE_TYPEHASH, principalAccount, mandateId, targetDigest));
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
        bytes32 structHash = keccak256(
            abi.encode(DELEGATED_EXECUTION_TYPEHASH, principalAccount, mandateId, target, callHash, deadline, nonce)
        );
        return _eip712Digest(structHash);
    }

    function _eip712Digest(bytes32 structHash) private view returns (bytes32) {
        return ECDSA.toTypedDataHash(domainSeparator(), structHash);
    }

    /// @notice Application-admin institutional opt-in for delegatable actions. Defaults fail-closed (disabled).
    function configureDelegatableAction(DelegatableActionInput calldata input) external {
        if (input.appId == bytes32(0) || input.roleKey == bytes32(0) || input.actionKey == bytes32(0) || input.selector == bytes4(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, input.appId);

        if (input.enabled) {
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

    /// @notice Principal grants a bounded mandate to an ephemeral AI agent key under an enabled institutional action.
    function grantMandate(MandateInput calldata input) external returns (uint256 mandateId) {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.roleKey == bytes32(0)
                || input.actionKey == bytes32(0) || input.principalSubjectId == bytes32(0) || input.delegate == address(0)
                || input.target == address(0) || input.selector == bytes4(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (input.delegate == msg.sender) revert AVACoreTypes.InvalidState(0);

        DelegatableActionConfig storage cfg =
            delegatableActions[_actionKey(input.appId, input.roleKey, input.actionKey, input.target, input.selector)];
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
            if (!_isBuiltinL2Selector(input.selector) && input.exactCallHash == bytes32(0) && input.policyModule == address(0)) {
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
        mandate.principalAccount = msg.sender;
        mandate.principalEpoch = principalEpoch[msg.sender];
        mandate.maxUses = input.maxUses;
        mandate.delegate = input.delegate;
        mandate.validAfter = input.validAfter;
        mandate.target = input.target;
        mandate.selector = input.selector;
        mandate.validUntil = input.validUntil;
        mandate.policyModule = input.policyModule;
        mandate.grantedAt = uint64(block.timestamp);
        mandate.allowOffchainReceipts = input.allowOffchainReceipts;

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

    /// @notice O(1) kill-switch invalidating all active mandates granted by msg.sender.
    function bumpPrincipalEpoch() external returns (uint64 newEpoch) {
        newEpoch = ++principalEpoch[msg.sender];
        emit PrincipalEpochBumped(msg.sender, newEpoch);
    }

    /// @notice Institutional emergency circuit-breaker allowing Application Admin to freeze a mandate.
    function freezeMandate(uint256 mandateId, bytes32 reasonHash) external {
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        StoredMandate storage mandate = _mandate(mandateId);
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, mandate.appId);
        if (mandate.frozen) revert AVACoreTypes.InvalidState(mandateId);
        mandate.frozen = true;
        emit MandateFrozen(mandateId, mandate.appId, msg.sender, reasonHash);
    }

    /// @notice Allows the delegated agent itself to renounce its mandate upon completion or suspected compromise.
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

    /// @notice Allows a delegated agent to cancel an unused relayed L2 execution nonce before submission.
    function cancelDelegatedExecutionNonce(bytes32 nonce) external {
        if (nonce == bytes32(0)) revert AVACoreTypes.EmptyValue();
        if (usedExecutionNonces[msg.sender][nonce]) revert AVACoreTypes.InvalidState(0);
        usedExecutionNonces[msg.sender][nonce] = true;
        emit DelegatedExecutionNonceCancelled(msg.sender, nonce);
    }

    /// @notice Called strictly by mandate.principalAccount to validate and consume one L2 delegated execution slot.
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

    /// @notice Called strictly by mandate.principalAccount for relayed EIP-712 signed L2 delegated execution.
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

    /// @notice ERC-1271 helper verifying an L1 delegated signature envelope against preimage, scope, live authority, and revocation.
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
        return delegatableActions[_actionKey(appId, roleKey, actionKey, target, selector)];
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
        return AUTHORITY_MATRIX.isAuthorisedSubject(
            mandate.principalAccount, mandate.appId, mandate.roleKey, mandate.actionKey, mandate.principalSubjectId
        );
    }

    function _isMandateBaseActive(StoredMandate storage mandate) private view returns (bool) {
        return mandate.appId != bytes32(0) && !mandate.revoked && !mandate.frozen
            && mandate.principalEpoch == principalEpoch[mandate.principalAccount]
            && block.timestamp >= mandate.validAfter && block.timestamp <= mandate.validUntil;
    }

    function _isActionEnabled(StoredMandate storage mandate, bool offchain) private view returns (bool) {
        DelegatableActionConfig storage cfg = delegatableActions[_actionKey(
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

        if (_isBuiltinL2Selector(selector)) {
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
        if (selector == SELECTOR_REGISTER_EVIDENCE) {
            AVAEvidenceRegistry.EvidenceRegistrationInput memory input =
                abi.decode(callData[4:], (AVAEvidenceRegistry.EvidenceRegistrationInput));
            _requireScopedIdentity(
                mandateId, mandate, input.appId, input.workflowKey, input.roleKey, input.authorityId, input.evidenceTypeHash
            );
            return;
        }
        if (selector == SELECTOR_REGISTER_GOVERNED_OBJECT) {
            AVAGovernanceKernel.GovernedObjectInput memory input =
                abi.decode(callData[4:], (AVAGovernanceKernel.GovernedObjectInput));
            _requireScopedIdentity(
                mandateId, mandate, input.appId, input.workflowKey, input.roleKey, input.authorityId, input.objectTypeKey
            );
            return;
        }
        if (selector == SELECTOR_DECISION_CHOOSE) {
            (
                uint256 requestId,
                bytes32 optionKey,
                ,,
                bytes32 roleKey,
                bytes32 authorityId,
            ) = abi.decode(callData[4:], (uint256, bytes32, uint256, uint256, bytes32, bytes32, bytes32));
            if (
                roleKey != mandate.roleKey || authorityId != mandate.principalSubjectId
                    || (mandate.scopeHash != bytes32(0) && decisionRequestScopeHash(requestId) != mandate.scopeHash)
            ) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            AVADecisionRegistry decisionRegistry = AVADecisionRegistry(target);
            AVADecisionRegistry.AtomicRequest memory req = decisionRegistry.getRequest(requestId);
            if (req.input.appId != mandate.appId || req.input.workflowKey != mandate.workflowKey) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            // Enforce option-level actionKey isolation: a procedural mandate cannot invoke a substantive Allocation option.
            IAVADecisionPolicy.Option[] memory admissible =
                decisionRegistry.getAdmissibleDecisions(requestId, mandate.principalAccount, roleKey, authorityId);
            bool optionMatched;
            for (uint256 i; i < admissible.length; ++i) {
                if (admissible[i].key == optionKey) {
                    if (admissible[i].actionKey != mandate.actionKey) {
                        revert AVACoreTypes.NotAuthorised(mandate.delegate, admissible[i].actionKey);
                    }
                    optionMatched = true;
                    break;
                }
            }
            if (!optionMatched) revert AVACoreTypes.InvalidState(mandateId);
            return;
        }
        if (selector == SELECTOR_CREATE_REQUEST) {
            (AVARequestAllocation.RequestInput memory input, bytes32 roleKey, bytes32 authorityId) =
                abi.decode(callData[4:], (AVARequestAllocation.RequestInput, bytes32, bytes32));
            _validateRequestCreationScope(mandateId, mandate, input, roleKey, authorityId);
            return;
        }
        if (selector == SELECTOR_CREATE_SUPPORTED_REQUEST) {
            (AVARequestAllocation.RequestInput memory input,, bytes32 roleKey, bytes32 authorityId) =
                abi.decode(callData[4:], (AVARequestAllocation.RequestInput, IAVARequestPolicy.WitnessInput[], bytes32, bytes32));
            _validateRequestCreationScope(mandateId, mandate, input, roleKey, authorityId);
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

    function _validateRequestCreationScope(
        uint256 mandateId,
        StoredMandate storage mandate,
        AVARequestAllocation.RequestInput memory input,
        bytes32 roleKey,
        bytes32 authorityId
    ) private view {
        AVAGovernanceKernel.RecognisedStateReference memory src =
            GOVERNANCE_KERNEL.getRecognisedStateReference(input.recognisedStateId);
        _requireScopedIdentity(mandateId, mandate, src.appId, src.workflowKey, roleKey, authorityId, input.responseClass);
    }

    function _verifyL1Preimage(
        StoredMandate storage mandate,
        address principalAccount,
        address verifyingContract,
        L1PreimageKind kind,
        bytes memory encodedPreimage,
        bytes32 digest
    ) private view returns (bool) {
        if (kind == L1PreimageKind.OffchainReceipt) {
            if (mandate.selector != SELECTOR_OFFCHAIN_RECEIPT) return false;
            AVAOffchainAnchorExtension anchor = AVAOffchainAnchorExtension(verifyingContract);
            if (address(anchor.GOVERNANCE_KERNEL()) != address(GOVERNANCE_KERNEL)) return false;
            AVAOffchainAnchorExtension.OffchainReceiptData memory receipt =
                abi.decode(encodedPreimage, (AVAOffchainAnchorExtension.OffchainReceiptData));
            if (
                receipt.appId != mandate.appId || receipt.workflowKey != mandate.workflowKey
                    || receipt.roleKey != mandate.roleKey || receipt.actionKey != mandate.actionKey
                    || receipt.authorityId != mandate.principalSubjectId || receipt.signer != principalAccount
                    || receipt.issuedAt < mandate.validAfter || receipt.issuedAt > mandate.validUntil
                    || (mandate.scopeHash != bytes32(0) && receipt.scopeHash != mandate.scopeHash)
            ) {
                return false;
            }
            return anchor.receiptDigest(receipt) == digest;
        }
        if (kind == L1PreimageKind.SignedEvidenceRegistration) {
            if (
                verifyingContract != address(EVIDENCE_REGISTRY) || mandate.selector != SELECTOR_SIGNED_EVIDENCE
                    || mandate.actionKey != AVACoreTypes.ACTION_REGISTER_EVIDENCE
            ) {
                return false;
            }
            (AVAEvidenceRegistry.EvidenceRegistrationInput memory input, address signer, uint64 deadline, bytes32 nonce)
            = abi.decode(encodedPreimage, (AVAEvidenceRegistry.EvidenceRegistrationInput, address, uint64, bytes32));
            if (
                signer != principalAccount || input.appId != mandate.appId || input.workflowKey != mandate.workflowKey
                    || input.roleKey != mandate.roleKey || input.authorityId != mandate.principalSubjectId
                    || deadline < mandate.validAfter || deadline > mandate.validUntil
                    || (mandate.scopeHash != bytes32(0) && input.evidenceTypeHash != mandate.scopeHash)
            ) {
                return false;
            }
            return EVIDENCE_REGISTRY.signedEvidenceDigest(input, signer, deadline, nonce) == digest;
        }
        return false;
    }

    function _validateBuiltinTargetBinding(address target, bytes4 selector, bytes32 actionKey) private view {
        if (selector == SELECTOR_OFFCHAIN_RECEIPT) {
            if (address(AVAOffchainAnchorExtension(target).GOVERNANCE_KERNEL()) != address(GOVERNANCE_KERNEL)) {
                revert AVACoreTypes.InvalidState(0);
            }
            return;
        }
        if (selector == SELECTOR_SIGNED_EVIDENCE || selector == SELECTOR_REGISTER_EVIDENCE) {
            if (target != address(EVIDENCE_REGISTRY) || actionKey != AVACoreTypes.ACTION_REGISTER_EVIDENCE) {
                revert AVACoreTypes.InvalidState(0);
            }
            return;
        }
        if (selector == SELECTOR_REGISTER_GOVERNED_OBJECT) {
            if (target != address(GOVERNANCE_KERNEL) || actionKey != AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT) {
                revert AVACoreTypes.InvalidState(0);
            }
            return;
        }
        if (selector == SELECTOR_DECISION_CHOOSE) {
            if (address(AVADecisionRegistry(target).GOVERNANCE_KERNEL()) != address(GOVERNANCE_KERNEL)) {
                revert AVACoreTypes.InvalidState(0);
            }
            return;
        }
        if (selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST) {
            AVARequestAllocation alloc = AVARequestAllocation(target);
            if (
                address(alloc.GOVERNANCE_KERNEL()) != address(GOVERNANCE_KERNEL)
                    || actionKey != alloc.ACTION_CREATE_REQUEST()
            ) {
                revert AVACoreTypes.InvalidState(0);
            }
        }
    }

    function _isForbiddenTarget(address target) private view returns (bool) {
        return target == address(this) || target == address(APPLICATION_REGISTRY)
            || target == address(IDENTITY_REGISTRY) || target == address(AUTHORITY_MATRIX)
            || target == address(RULE_PACKAGE_REGISTRY) || target == address(DISCLOSURE_REGISTRY)
            || target == CORRECTIONS;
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
        if (mandate.appId == bytes32(0)) revert AVACoreTypes.UnknownReference(mandateId);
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
