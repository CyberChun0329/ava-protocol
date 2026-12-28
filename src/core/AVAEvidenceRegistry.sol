// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IAVAApplicationModule} from "../interfaces/IAVAApplicationModule.sol";
import {AVAAuthorityMatrix} from "./AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "./AVACapabilityKeys.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVACoreCallHelpers} from "./AVACoreCallHelpers.sol";
import {AVACoreRulePackageRegistry} from "./AVACoreRulePackageRegistry.sol";
import {AVADisclosurePolicyRegistry} from "./AVADisclosurePolicyRegistry.sol";
import {AVAIdentityRegistry} from "./AVAIdentityRegistry.sol";
import {IAVACorrectionReview} from "./interfaces/IAVACorrectionReview.sol";
import {
    IAVAEvidencePolicyModule,
    IAVAEvidenceLifecycleModule,
    IAVADisclosurePolicyModule,
    IAVAAuthorityPolicyModule
} from "./interfaces/IAVACoreRuleModules.sol";

contract AVAEvidenceRegistry {
    bytes32 public constant ACTION_REGISTER_CORRECTION_EVIDENCE = keccak256("ava.core.register-correction-evidence.v1");
    bytes32 public constant ACTION_REQUIRE_USABLE_EVIDENCE = AVACoreTypes.ACTION_REQUIRE_USABLE_EVIDENCE;
    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("AVA Evidence Registry");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 private constant SIGNED_EVIDENCE_TYPEHASH = keccak256(
        "SignedEvidenceRegistration(bytes32 appId,bytes32 workflowKey,uint256 packageId,bytes32 roleKey,bytes32 subjectId,bytes32 commitment,bytes32 evidenceTypeHash,uint256 disclosurePolicyId,bytes32 authorityId,string uri,address signer,uint64 deadline,bytes32 nonce)"
    );
    uint256 private constant SLOT0_ID_MASK = 0xffffffffffff;
    uint256 private constant SLOT0_DISCLOSURE_SHIFT = 48;
    uint256 private constant SLOT0_LIFECYCLE_SHIFT = 96;
    uint256 private constant SLOT0_REPLACEMENT_SHIFT = 144;
    uint256 private constant SLOT0_STATUS_SHIFT = 192;
    uint256 private constant SLOT0_CORRECTION_SHIFT = 200;
    uint256 private constant SLOT0_AUTH_EQ_SUBJ_SHIFT = 208;
    uint256 private constant SLOT0_TYPE_SLOT_SHIFT = 216;
    uint256 private constant SLOT0_DEFAULT_SUBJ_SHIFT = 224;
    uint256 private constant SLOT0_FAST_MASK = SLOT0_ID_MASK
        | (uint256(0xff) << SLOT0_STATUS_SHIFT)
        | (uint256(0xff) << SLOT0_CORRECTION_SHIFT)
        | (uint256(0xff) << SLOT0_TYPE_SLOT_SHIFT)
        | (uint256(0xff) << SLOT0_DEFAULT_SUBJ_SHIFT);
    uint256 private constant SLOT0_FAST_EXPECTED_FLAGS =
        (uint256(AVACoreTypes.EvidenceStatus.Active) << SLOT0_STATUS_SHIFT)
            | (uint256(1) << SLOT0_TYPE_SLOT_SHIFT)
            | (uint256(1) << SLOT0_DEFAULT_SUBJ_SHIFT);

    struct CorrectionEvidenceAdmission {
        uint256 admissionPackageId;
        bytes32 reasonHash;
        bytes32 decisionHash;
    }

    struct EvidenceRegistrationInput {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 roleKey;
        bytes32 subjectId;
        bytes32 commitment;
        bytes32 evidenceTypeHash;
        uint256 disclosurePolicyId;
        bytes32 authorityId;
        string uri;
    }

    struct EvidenceRegistrationModules {
        AVACoreRulePackageRegistry.VerifiedPackageContext rulePackage;
        IAVAApplicationModule application;
        IAVAEvidencePolicyModule evidencePolicy;
        IAVADisclosurePolicyModule disclosurePolicy;
        IAVAAuthorityPolicyModule authorityPolicy;
    }

    /// @notice Fixed-size evidence context for contract-to-contract validation paths.
    /// @dev Full metadata, including URI and registrar, remains available through getEvidence.
    struct EvidenceReference {
        uint256 id;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 commitment;
        bytes32 evidenceTypeHash;
        bytes32 subjectId;
        uint256 disclosurePolicyId;
        bytes32 authorityId;
        AVACoreTypes.EvidenceStatus status;
        uint256 lastLifecycleRecordId;
        uint256 replacementEvidenceId;
    }

    // Slot order coupled to assembly sload reads in _returnEvidenceContext (getEvidenceReference and getEvidenceValidationContext).
    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 defaultEvidenceTypeHash;
        bytes32 secondEvidenceTypeHash;
        bytes32 defaultSubjectId;
    }

    struct PolicyCache {
        uint256[] entries; // Packed (packageId << 160) | uint160(policyAddress).
        uint256 count;
    }

    struct StoredEvidenceRecord {
        // Slot 0 bit layout coupled to SLOT0_* constants, _storeEvidence, _returnEvidenceContext, and _fillEvidenceAvailability:
        // [0..47] packageId | [48..95] disclosurePolicyId | [96..143] lastLifecycleRecordId | [144..191] replacementEvidenceId
        // [192..199] status | [200..207] isCorrection | [208..215] authorityEqualsSubject | [216..223] defaultTypeSlot | [224..231] usesDefaultSubject
        // SLOT0_FAST_MASK includes isCorrection so review/correction receipts always route to the slow path.
        uint48 packageId;
        uint48 disclosurePolicyId;
        uint48 lastLifecycleRecordId;
        uint48 replacementEvidenceId;
        AVACoreTypes.EvidenceStatus status;
        bool isCorrection;
        bool authorityEqualsSubject;
        uint8 defaultTypeSlot;
        bool usesDefaultSubject;
        bytes32 commitment;
        bytes32 evidenceTypeHash;
        bytes32 subjectId;
        bytes32 authorityId;
        string uri;
        address registeredBy;
        uint64 registeredAt;
    }

    struct StoredEvidenceLifecycleRecord {
        // Packed write in recordEvidenceLifecycle depends on this slot/bit layout.
        uint64 evidenceId;
        uint64 replacementEvidenceId;
        uint64 createdAt;
        AVACoreTypes.EvidenceLifecycleKind kind;
        bool sameAuthorityAsEvidence;
        bool sameActorAsEvidence;
        bytes32 authorityId;
        bytes32 reasonHash;
        string uri;
        address createdBy;
    }

    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVADisclosurePolicyRegistry public immutable DISCLOSURE_REGISTRY;

    mapping(uint256 => StoredEvidenceRecord) private evidenceRecords;
    mapping(uint256 => PackageScope) private packageScopes;
    mapping(uint256 => StoredEvidenceLifecycleRecord) private lifecycleRecords;
    mapping(uint256 => CorrectionEvidenceAdmission) public correctionEvidenceAdmissions;
    mapping(uint256 => address) public reviewEvidenceRegistryById;
    mapping(uint256 => uint256) public reviewEvidenceCaseIdById;
    mapping(address => mapping(bytes32 => bool)) public usedSignedEvidenceNonces;
    uint256 public nextEvidenceId = 1;
    uint256 public nextLifecycleRecordId = 1;

    event EvidenceRegistered(
        uint256 indexed evidenceId,
        bytes32 indexed appId,
        uint256 indexed packageId,
        bytes32 subjectId,
        bytes32 commitment,
        bytes32 evidenceTypeHash,
        address registeredBy
    );
    event EvidenceLifecycleRecorded(
        uint256 indexed lifecycleRecordId,
        uint256 indexed evidenceId,
        AVACoreTypes.EvidenceLifecycleKind indexed kind,
        AVACoreTypes.EvidenceStatus toStatus,
        bytes32 authorityId,
        address createdBy
    );
    event CorrectionEvidenceAdmitted(
        uint256 indexed evidenceId,
        uint256 indexed historicalPackageId,
        uint256 indexed admissionPackageId,
        bytes32 authorityId,
        bytes32 decisionHash
    );
    event SignedEvidenceRegistered(
        uint256 indexed evidenceId, address indexed signer, address indexed submitter, bytes32 nonce
    );
    event SignedEvidenceNonceCancelled(address indexed signer, bytes32 indexed nonce);

    constructor(
        AVAAuthorityMatrix authorityMatrix_,
        AVAIdentityRegistry identityRegistry_,
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVADisclosurePolicyRegistry disclosureRegistry_
    ) {
        if (
            !AVACoreTypes.hasContractCode(address(authorityMatrix_))
                || !AVACoreTypes.hasContractCode(address(identityRegistry_))
                || !AVACoreTypes.hasContractCode(address(rulePackageRegistry_))
                || !AVACoreTypes.hasContractCode(address(disclosureRegistry_))
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (
            address(authorityMatrix_.IDENTITY_REGISTRY()) != address(identityRegistry_)
                || address(authorityMatrix_.APPLICATION_REGISTRY())
                    != address(rulePackageRegistry_.APPLICATION_REGISTRY())
                || address(rulePackageRegistry_.AUTHORITY_MATRIX()) != address(authorityMatrix_)
                || address(disclosureRegistry_.AUTHORITY_MATRIX()) != address(authorityMatrix_)
        ) {
            revert AVACoreTypes.InvalidState(0);
        }
        AUTHORITY_MATRIX = authorityMatrix_;
        IDENTITY_REGISTRY = identityRegistry_;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
        DISCLOSURE_REGISTRY = disclosureRegistry_;
    }

    function registerEvidence(EvidenceRegistrationInput calldata input) external returns (uint256 evidenceId) {
        return _registerEvidence(input, msg.sender);
    }

    struct RegistrationCache {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        address app;
        address evPolicy;
        address discPolicy;
        address actor;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 subjectId;
        uint256 disclosureId;
    }

    /// @notice The caller registers each item under its own authority and policy checks in one transaction.
    function registerEvidencePair(EvidenceRegistrationInput calldata first, EvidenceRegistrationInput calldata second)
        external
        returns (uint256 firstId, uint256 secondId)
    {
        RegistrationCache memory cache;
        _validateCachedRegistration(cache, first, msg.sender);
        firstId = _finalizeOrdinaryRegistration(first, cache.app, cache.evPolicy, cache.discPolicy, msg.sender);
        _validateCachedRegistration(cache, second, msg.sender);
        secondId = _finalizeOrdinaryRegistration(second, cache.app, cache.evPolicy, cache.discPolicy, msg.sender);
    }

    function domainSeparator() public view returns (bytes32) {
        return _computeDomainSeparator();
    }

    function _computeDomainSeparator() private view returns (bytes32 separator) {
        bytes32 typeHash = EIP712_DOMAIN_TYPEHASH;
        bytes32 nameHash = EIP712_NAME_HASH;
        bytes32 versionHash = EIP712_VERSION_HASH;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typeHash)
            mstore(add(ptr, 0x20), nameHash)
            mstore(add(ptr, 0x40), versionHash)
            mstore(add(ptr, 0x60), chainid())
            mstore(add(ptr, 0x80), address())
            separator := keccak256(ptr, 0xa0)
        }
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
        return (hex"0f", "AVA Evidence Registry", "1", block.chainid, address(this), bytes32(0), new uint256[](0));
    }

    function signedEvidenceDigest(
        EvidenceRegistrationInput calldata input,
        address signer,
        uint64 deadline,
        bytes32 nonce
    ) public view returns (bytes32) {
        return _signedEvidenceDigest(domainSeparator(), input, signer, deadline, nonce);
    }

    function _signedEvidenceDigest(
        bytes32 domainSep,
        EvidenceRegistrationInput calldata input,
        address signer,
        uint64 deadline,
        bytes32 nonce
    ) private pure returns (bytes32 digest) {
        bytes32 typehash = SIGNED_EVIDENCE_TYPEHASH;
        bytes32 uriHash = keccak256(bytes(input.uri));
        bytes32 appId = input.appId;
        bytes32 workflowKey = input.workflowKey;
        uint256 packageId = input.packageId;
        bytes32 roleKey = input.roleKey;
        bytes32 subjectId = input.subjectId;
        bytes32 commitment = input.commitment;
        bytes32 evidenceTypeHash = input.evidenceTypeHash;
        uint256 disclosurePolicyId = input.disclosurePolicyId;
        bytes32 authorityId = input.authorityId;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, typehash)
            mstore(add(ptr, 0x20), appId)
            mstore(add(ptr, 0x40), workflowKey)
            mstore(add(ptr, 0x60), packageId)
            mstore(add(ptr, 0x80), roleKey)
            mstore(add(ptr, 0xa0), subjectId)
            mstore(add(ptr, 0xc0), commitment)
            mstore(add(ptr, 0xe0), evidenceTypeHash)
            mstore(add(ptr, 0x100), disclosurePolicyId)
            mstore(add(ptr, 0x120), authorityId)
            mstore(add(ptr, 0x140), uriHash)
            mstore(add(ptr, 0x160), signer)
            mstore(add(ptr, 0x180), deadline)
            mstore(add(ptr, 0x1a0), nonce)
            digest := keccak256(ptr, 0x1c0)
            mstore(ptr, "\x19\x01")
            mstore(add(ptr, 0x02), domainSep)
            mstore(add(ptr, 0x22), digest)
            digest := keccak256(ptr, 0x42)
        }
    }

    struct SignedEvidenceRegistrationItem {
        EvidenceRegistrationInput input;
        address signer;
        uint64 deadline;
        bytes32 nonce;
        bytes signature;
    }

    uint256 public constant MAX_SIGNED_EVIDENCE_BATCH = 20;

    /// @notice Allows a signer to cancel an unused signed evidence registration nonce before relay/materialization.
    function cancelSignedEvidenceNonce(bytes32 nonce) external {
        if (nonce == bytes32(0)) revert AVACoreTypes.EmptyValue();
        if (usedSignedEvidenceNonces[msg.sender][nonce]) revert AVACoreTypes.InvalidState(0);
        usedSignedEvidenceNonces[msg.sender][nonce] = true;
        emit SignedEvidenceNonceCancelled(msg.sender, nonce);
    }

    /// @notice Materializes an EIP-712/ERC-1271 signed off-chain evidence registration into an official evidenceId.
    /// @dev Enforces strict current authority, active rule package, policy validation, deadline, and one-use nonce (CEI).
    function registerSignedEvidence(
        EvidenceRegistrationInput calldata input,
        address signer,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata signature
    ) external returns (uint256 evidenceId) {
        _requireValidSignedEnvelope(signer, deadline, nonce);
        _requireRegistrationAuthority(input, signer);
        (address app, address evPolicy, address discPolicy) =
            _activeOrdinaryModules(input.appId, input.workflowKey, input.packageId);
        return _completeSignedEvidenceRegistration(
            domainSeparator(), input, signer, deadline, nonce, signature, app, evPolicy, discPolicy
        );
    }

    /// @notice Batch-materializes up to MAX_SIGNED_EVIDENCE_BATCH signed evidence registrations.
    function registerSignedEvidenceBatch(SignedEvidenceRegistrationItem[] calldata items)
        external
        returns (uint256[] memory evidenceIds)
    {
        uint256 len = items.length;
        if (len == 0 || len > MAX_SIGNED_EVIDENCE_BATCH) revert AVACoreTypes.InvalidState(len);
        evidenceIds = new uint256[](len);
        bytes32 domainSep = domainSeparator();
        RegistrationCache memory cache;
        for (uint256 i; i < len;) {
            SignedEvidenceRegistrationItem calldata item = items[i];
            EvidenceRegistrationInput calldata input = item.input;
            address signer = item.signer;
            _requireValidSignedEnvelope(signer, item.deadline, item.nonce);
            _validateCachedRegistration(cache, input, signer);
            evidenceIds[i] = _completeSignedEvidenceRegistration(
                domainSep,
                input,
                signer,
                item.deadline,
                item.nonce,
                item.signature,
                cache.app,
                cache.evPolicy,
                cache.discPolicy
            );
            unchecked {
                ++i;
            }
        }
    }

    function _validateCachedRegistration(
        RegistrationCache memory cache,
        EvidenceRegistrationInput calldata input,
        address actor
    ) private view {
        _requireNonEmptyRegistrationInput(input);
        bool appChanged = input.appId != cache.appId;
        if (appChanged) {
            cache.subjectId = bytes32(0);
            cache.disclosureId = 0;
        }
        if (
            appChanged || actor != cache.actor || input.roleKey != cache.roleKey
                || input.authorityId != cache.authorityId
        ) {
            AUTHORITY_MATRIX.requireAuthorisedSubject(
                actor, input.appId, input.roleKey, AVACoreTypes.ACTION_REGISTER_EVIDENCE, input.authorityId
            );
            cache.actor = actor;
            cache.roleKey = input.roleKey;
            cache.authorityId = input.authorityId;
            if (cache.subjectId == bytes32(0)) cache.subjectId = input.authorityId;
        }
        if (input.subjectId != input.authorityId && input.subjectId != cache.subjectId) {
            IDENTITY_REGISTRY.requireActiveSubjectReference(input.subjectId, input.appId);
            cache.subjectId = input.subjectId;
        }
        if (input.disclosurePolicyId != cache.disclosureId) {
            DISCLOSURE_REGISTRY.requireActivePolicyReference(input.disclosurePolicyId, input.appId);
            cache.disclosureId = input.disclosurePolicyId;
        }
        if (appChanged || input.workflowKey != cache.workflowKey || input.packageId != cache.packageId) {
            (cache.app, cache.evPolicy, cache.discPolicy) =
                _activeOrdinaryModules(input.appId, input.workflowKey, input.packageId);
            cache.workflowKey = input.workflowKey;
            cache.packageId = input.packageId;
        }
        if (appChanged) cache.appId = input.appId;
    }

    function _finalizeOrdinaryRegistration(
        EvidenceRegistrationInput calldata input,
        address app,
        address evPolicy,
        address discPolicy,
        address actor
    ) private returns (uint256) {
        _validateRegistrationPolicies(input, app, evPolicy, discPolicy, input.packageId, actor);
        return _storeEvidence(input, actor);
    }

    function _requireValidSignedEnvelope(address signer, uint64 deadline, bytes32 nonce) private view {
        if (signer == address(0) || nonce == bytes32(0) || deadline < block.timestamp) {
            revert AVACoreTypes.InvalidState(0);
        }
        if (usedSignedEvidenceNonces[signer][nonce]) revert AVACoreTypes.InvalidState(0);
    }

    function _isValidSignatureNow(address signer, bytes32 digest, bytes calldata signature)
        private
        view
        returns (bool ok)
    {
        uint256 sigLen = signature.length;
        if (sigLen == 65 || sigLen == 64) {
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly ("memory-safe") {
                r := calldataload(signature.offset)
                let word1 := calldataload(add(signature.offset, 0x20))
                switch sigLen
                case 65 {
                    s := word1
                    v := byte(0, calldataload(add(signature.offset, 0x40)))
                }
                default {
                    s := and(word1, 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
                    v := add(shr(255, word1), 27)
                }
            }
            if (
                uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
                    && (v == 27 || v == 28)
            ) {
                address recovered = ecrecover(digest, v, r, s);
                if (recovered != address(0) && recovered == signer) return true;
            }
        }
        assembly ("memory-safe") {
            if extcodesize(signer) {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0x1626ba7e))
                mstore(add(ptr, 0x04), digest)
                mstore(add(ptr, 0x24), 0x40)
                mstore(add(ptr, 0x44), sigLen)
                let padded := and(add(sigLen, 31), not(31))
                if padded {
                    mstore(add(ptr, add(0x44, padded)), 0)
                    calldatacopy(add(ptr, 0x64), signature.offset, sigLen)
                }
                mstore(0x00, 0)
                let callOk := staticcall(gas(), signer, ptr, add(0x64, padded), 0x00, 0x20)
                ok := and(
                    and(callOk, iszero(lt(returndatasize(), 0x20))),
                    eq(mload(0x00), shl(224, 0x1626ba7e))
                )
            }
        }
    }

    function _completeSignedEvidenceRegistration(
        bytes32 domainSep,
        EvidenceRegistrationInput calldata input,
        address signer,
        uint64 deadline,
        bytes32 nonce,
        bytes calldata signature,
        address app,
        address evPolicy,
        address discPolicy
    ) private returns (uint256 evidenceId) {
        usedSignedEvidenceNonces[signer][nonce] = true;
        bytes32 digest = _signedEvidenceDigest(domainSep, input, signer, deadline, nonce);
        if (!_isValidSignatureNow(signer, digest, signature)) {
            revert AVACoreTypes.NotAuthorised(signer, AVACoreTypes.ACTION_REGISTER_EVIDENCE);
        }
        _validateRegistrationPolicies(input, app, evPolicy, discPolicy, input.packageId, signer);
        evidenceId = _storeEvidence(input, signer);
        emit SignedEvidenceRegistered(evidenceId, signer, msg.sender, nonce);
    }

    function _registerEvidence(EvidenceRegistrationInput calldata input, address actor)
        private
        returns (uint256 evidenceId)
    {
        _requireRegistrationAuthority(input, actor);
        (address app, address evPolicy, address discPolicy) =
            _activeOrdinaryModules(input.appId, input.workflowKey, input.packageId);
        return _finalizeOrdinaryRegistration(input, app, evPolicy, discPolicy, actor);
    }

    /// @notice Admits new decision support without reopening ordinary historical registration.
    /// @dev Both rule versions approve reception; the receipt can only support correction procedures.
    function registerCorrectionEvidence(
        EvidenceRegistrationInput calldata input,
        uint256 admissionPackageId,
        bytes32 reasonHash
    ) external returns (uint256 evidenceId) {
        _requireRegistrationAuthority(input, msg.sender);
        (bool allowed,) =
            AUTHORITY_MATRIX.permissionState(input.appId, input.roleKey, ACTION_REGISTER_CORRECTION_EVIDENCE);
        if (!allowed) revert AVACoreTypes.NotAuthorised(msg.sender, ACTION_REGISTER_CORRECTION_EVIDENCE);
        if (reasonHash == bytes32(0) || input.packageId == admissionPackageId) revert AVACoreTypes.EmptyValue();
        bytes32[] memory keys = new bytes32[](4);
        keys[0] = AVACapabilityKeys.APPLICATION;
        keys[1] = AVACapabilityKeys.EVIDENCE_POLICY;
        keys[2] = AVACapabilityKeys.DISCLOSURE_POLICY;
        keys[3] = AVACapabilityKeys.AUTHORITY_POLICY;
        EvidenceRegistrationModules[] memory pkgs = new EvidenceRegistrationModules[](2);
        for (uint256 i; i < 2;) {
            uint256 pkgId = i == 0 ? input.packageId : admissionPackageId;
            pkgs[i] = _correctionModules(input, pkgId, i == 1, keys);
            unchecked {
                ++i;
            }
        }
        if (
            pkgs[0].rulePackage.version >= pkgs[1].rulePackage.version
                || pkgs[0].rulePackage.compatibilityKey != pkgs[1].rulePackage.compatibilityKey
        ) revert AVACoreTypes.InvalidState(admissionPackageId);
        bytes32 decisionHash = keccak256(
            abi.encode(
                ACTION_REGISTER_CORRECTION_EVIDENCE, block.chainid, address(this), input, admissionPackageId, reasonHash
            )
        );
        for (uint256 i; i < 2;) {
            EvidenceRegistrationModules memory modules = pkgs[i];
            _validateRegistrationPolicies(
                input,
                address(modules.application),
                address(modules.evidencePolicy),
                address(modules.disclosurePolicy),
                modules.rulePackage.packageId,
                msg.sender
            );
            unchecked {
                ++i;
            }
        }
        for (uint256 i; i < 2;) {
            _validateAdmissionAuthority(input, pkgs[i], decisionHash);
            unchecked {
                ++i;
            }
        }
        evidenceId = _storeEvidence(input, msg.sender);
        correctionEvidenceAdmissions[evidenceId] = CorrectionEvidenceAdmission({
            admissionPackageId: admissionPackageId, reasonHash: reasonHash, decisionHash: decisionHash
        });
        emit CorrectionEvidenceAdmitted(
            evidenceId, input.packageId, admissionPackageId, input.authorityId, decisionHash
        );
    }

    function isCorrectionEvidence(uint256 evidenceId) external view returns (bool) {
        return evidenceRecords[evidenceId].isCorrection;
    }

    /// @notice Purpose-bound support for the Core's independent review, including a vetoed historical package.
    /// @dev No ordinary registration, formation, support or correction path may consume this receipt.
    function registerReviewEvidence(
        EvidenceRegistrationInput calldata input,
        IAVACorrectionReview registry,
        uint256 caseId
    ) external returns (uint256 id) {
        if (!AVACoreTypes.hasContractCode(address(registry))) revert AVACoreTypes.InvalidState(caseId);
        (bytes32 appId, bytes32 workflowKey, uint256 packageId) = registry.canRegisterEvidence(
            caseId, msg.sender, input.roleKey, input.authorityId
        );
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, input.appId, input.roleKey, AVACoreTypes.ACTION_REVIEW_CORRECTION, input.authorityId
        );
        if (
            input.appId != appId || input.workflowKey == bytes32(0) || input.workflowKey != workflowKey
                || input.packageId != packageId || input.subjectId != input.authorityId
                || input.commitment == bytes32(0) || input.evidenceTypeHash == bytes32(0)
        ) revert AVACoreTypes.InvalidState(caseId);
        (bytes32 packageAppId, bytes32 packageWorkflowKey) = RULE_PACKAGE_REGISTRY.getPackageScope(input.packageId);
        if (packageAppId != input.appId || packageWorkflowKey != input.workflowKey) {
            revert AVACoreTypes.InvalidState(caseId);
        }
        // The authorised canonical subject is active in this app, and equals input.subjectId above.
        DISCLOSURE_REGISTRY.requireActivePolicyReference(input.disclosurePolicyId, input.appId);
        id = _storeEvidence(input, msg.sender);
        reviewEvidenceRegistryById[id] = address(registry);
        reviewEvidenceCaseIdById[id] = caseId;
    }

    function _requireNonEmptyRegistrationInput(EvidenceRegistrationInput calldata input) private pure {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.packageId == 0
                || input.roleKey == bytes32(0) || input.subjectId == bytes32(0) || input.commitment == bytes32(0)
                || input.evidenceTypeHash == bytes32(0) || input.disclosurePolicyId == 0
                || input.authorityId == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
    }

    function _requireRegistrationAuthority(EvidenceRegistrationInput calldata input, address actor) private view {
        _requireNonEmptyRegistrationInput(input);
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            actor, input.appId, input.roleKey, AVACoreTypes.ACTION_REGISTER_EVIDENCE, input.authorityId
        );
        if (input.subjectId != input.authorityId) {
            IDENTITY_REGISTRY.requireActiveSubjectReference(input.subjectId, input.appId);
        }
        DISCLOSURE_REGISTRY.requireActivePolicyReference(input.disclosurePolicyId, input.appId);
    }

    function _validateRegistrationPolicies(
        EvidenceRegistrationInput calldata input,
        address application,
        address evidencePolicy,
        address disclosurePolicy,
        uint256 packageId,
        address actor
    ) private view {
        bool isCorrection = msg.sig == this.registerCorrectionEvidence.selector;
        bytes32 appId = input.appId;
        bytes32 workflowKey = input.workflowKey;
        bytes32 roleKey = input.roleKey;
        bytes32 subjectId = input.subjectId;
        bytes32 evidenceTypeHash = input.evidenceTypeHash;
        uint256 disclosurePolicyId = input.disclosurePolicyId;
        bytes32 authorityId = input.authorityId;
        bytes32 actionKey = isCorrection ? ACTION_REGISTER_CORRECTION_EVIDENCE : AVACoreTypes.ACTION_REGISTER_EVIDENCE;
        uint256 stageWord = uint256(isCorrection ? AVACoreTypes.Stage.Verification : AVACoreTypes.Stage.Attribution);
        uint256 targetId = isCorrection ? input.packageId : 0;
        bytes4 evSel = IAVAApplicationModule.validateEvidence.selector;
        bytes4 discSel = IAVADisclosurePolicyModule.validateDisclosure.selector;
        assembly ("memory-safe") {
            function callOrRevert(target, p, len) {
                if iszero(staticcall(gas(), target, p, len, 0, 0)) {
                    let rsize := returndatasize()
                    returndatacopy(p, 0, rsize)
                    revert(p, rsize)
                }
            }
            let ptr := mload(0x40)
            // Common tail of prefix across EvidenceContext and DisclosureContext: workflowKey, packageId.
            mstore(add(ptr, 0x24), workflowKey)
            mstore(add(ptr, 0x44), packageId)

            // 1. application.validateEvidence and evidencePolicy.validateEvidence (0x124)
            mstore(ptr, evSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0x64), roleKey)
            mstore(add(ptr, 0x84), subjectId)
            mstore(add(ptr, 0xa4), evidenceTypeHash)
            mstore(add(ptr, 0xc4), disclosurePolicyId)
            mstore(add(ptr, 0xe4), authorityId)
            mstore(add(ptr, 0x104), actor)
            callOrRevert(application, ptr, 0x124)
            callOrRevert(evidencePolicy, ptr, 0x124)

            // 2. disclosurePolicy.validateDisclosure (0x1c4): reuses 0x24..0x44.
            mstore(ptr, discSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0x64), actionKey)
            mstore(add(ptr, 0x84), roleKey)
            mstore(add(ptr, 0xa4), stageWord)
            mstore(add(ptr, 0xc4), 0)
            mstore(add(ptr, 0xe4), subjectId)
            mstore(add(ptr, 0x104), disclosurePolicyId)
            mstore(add(ptr, 0x124), targetId)
            mstore(add(ptr, 0x144), 0)
            mstore(add(ptr, 0x164), evidenceTypeHash)
            mstore(add(ptr, 0x184), authorityId)
            mstore(add(ptr, 0x1a4), actor)
            callOrRevert(disclosurePolicy, ptr, 0x1c4)
        }
    }

    function _validateAdmissionAuthority(
        EvidenceRegistrationInput calldata input,
        EvidenceRegistrationModules memory modules,
        bytes32 decisionHash
    ) private view {
        modules.authorityPolicy
            .validateAuthority(
                IAVAAuthorityPolicyModule.AuthorityContext({
                    appId: input.appId,
                    workflowKey: input.workflowKey,
                    packageId: modules.rulePackage.packageId,
                    actionKey: ACTION_REGISTER_CORRECTION_EVIDENCE,
                    roleKey: input.roleKey,
                    stage: AVACoreTypes.Stage.Verification,
                    objectTypeKey: bytes32(0),
                    targetId: input.packageId,
                    targetSubjectId: input.subjectId,
                    authorityId: input.authorityId,
                    decisionHash: decisionHash,
                    actor: msg.sender
                })
            );
    }

    function _storeEvidence(EvidenceRegistrationInput calldata input, address actor)
        private
        returns (uint256 evidenceId)
    {
        bool isReview = msg.sig == this.registerReviewEvidence.selector;
        bool isCorrection = isReview || msg.sig == this.registerCorrectionEvidence.selector;
        uint8 defaultTypeSlot;
        bool usesDefaultSubject;
        PackageScope storage scope = packageScopes[input.packageId];
        if (scope.appId == bytes32(0)) {
            scope.appId = input.appId;
            scope.workflowKey = input.workflowKey;
        }
        if (!isReview) {
            bytes32 evType = input.evidenceTypeHash;
            bytes32 defaultType = scope.defaultEvidenceTypeHash;
            if (defaultType == bytes32(0)) {
                scope.defaultEvidenceTypeHash = evType;
                defaultTypeSlot = 1;
            } else if (defaultType == evType) {
                defaultTypeSlot = 1;
            } else {
                bytes32 secondType = scope.secondEvidenceTypeHash;
                if (secondType == bytes32(0)) {
                    scope.secondEvidenceTypeHash = evType;
                    defaultTypeSlot = 2;
                } else if (secondType == evType) {
                    defaultTypeSlot = 2;
                }
            }
            bytes32 subj = input.subjectId;
            bytes32 defaultSubj = scope.defaultSubjectId;
            if (defaultSubj == bytes32(0)) {
                scope.defaultSubjectId = subj;
                usesDefaultSubject = true;
            } else if (defaultSubj == subj) {
                usesDefaultSubject = true;
            }
        }
        evidenceId = nextEvidenceId++;
        if ((input.packageId | input.disclosurePolicyId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        StoredEvidenceRecord storage record = evidenceRecords[evidenceId];
        bool sameAuthority = input.authorityId == input.subjectId;
        uint256 slot0 = uint256(uint48(input.packageId))
            | (uint256(uint48(input.disclosurePolicyId)) << SLOT0_DISCLOSURE_SHIFT)
            | (uint256(AVACoreTypes.EvidenceStatus.Active) << SLOT0_STATUS_SHIFT)
            | (isCorrection ? (uint256(1) << SLOT0_CORRECTION_SHIFT) : 0)
            | (sameAuthority ? (uint256(1) << SLOT0_AUTH_EQ_SUBJ_SHIFT) : 0)
            | (uint256(defaultTypeSlot) << SLOT0_TYPE_SLOT_SHIFT)
            | (usesDefaultSubject ? (uint256(1) << SLOT0_DEFAULT_SUBJ_SHIFT) : 0);
        uint256 slot6 = uint256(uint160(actor)) | (uint256(uint64(block.timestamp)) << 160);
        assembly ("memory-safe") {
            sstore(record.slot, slot0)
            sstore(add(record.slot, 6), slot6)
        }
        if (defaultTypeSlot == 0) record.evidenceTypeHash = input.evidenceTypeHash;
        if (!usesDefaultSubject) record.subjectId = input.subjectId;
        record.commitment = input.commitment;
        if (!sameAuthority) record.authorityId = input.authorityId;
        if (bytes(input.uri).length != 0) record.uri = input.uri;
        emit EvidenceRegistered(
            evidenceId,
            input.appId,
            input.packageId,
            input.subjectId,
            input.commitment,
            input.evidenceTypeHash,
            actor
        );
    }

    function _activeOrdinaryModules(bytes32 appId, bytes32 workflowKey, uint256 packageId)
        private
        view
        returns (address application, address evidencePolicy, address disclosurePolicy)
    {
        return RULE_PACKAGE_REGISTRY.getActiveVerifiedEvidenceModules(appId, workflowKey, packageId);
    }

    function _correctionModules(
        EvidenceRegistrationInput calldata input,
        uint256 packageId,
        bool active,
        bytes32[] memory keys
    ) private view returns (EvidenceRegistrationModules memory modules) {
        AVACoreRulePackageRegistry.VerifiedPackageContext memory rulePackage;
        address[] memory addresses;
        if (active) {
            (rulePackage, addresses) =
                RULE_PACKAGE_REGISTRY.getActiveVerifiedModulesCompact(input.appId, input.workflowKey, packageId, keys);
        } else {
            (rulePackage, addresses) = RULE_PACKAGE_REGISTRY.getVerifiedModulesCompact(packageId, keys);
            if (rulePackage.appId != input.appId || rulePackage.workflowKey != input.workflowKey) {
                revert AVACoreTypes.InvalidState(packageId);
            }
        }
        modules = EvidenceRegistrationModules({
            rulePackage: rulePackage,
            application: IAVAApplicationModule(addresses[0]),
            evidencePolicy: IAVAEvidencePolicyModule(addresses[1]),
            disclosurePolicy: IAVADisclosurePolicyModule(addresses[2]),
            authorityPolicy: IAVAAuthorityPolicyModule(addresses[3])
        });
    }

    function recordEvidenceLifecycle(
        uint256 evidenceId,
        bytes32 roleKey,
        bytes32 authorityId,
        AVACoreTypes.EvidenceLifecycleKind kind,
        uint256 replacementEvidenceId,
        bytes32 reasonHash,
        string calldata uri
    ) external returns (uint256 lifecycleRecordId) {
        StoredEvidenceRecord storage evidence = _evidenceStorage(evidenceId);
        if (
            roleKey == bytes32(0) || authorityId == bytes32(0) || kind == AVACoreTypes.EvidenceLifecycleKind.None
                || reasonHash == bytes32(0) || evidence.status != AVACoreTypes.EvidenceStatus.Active
        ) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        (bytes32 appId, bytes32 workflowKey, bytes32 evidenceTypeHash, bytes32 subjectId) =
            _evidenceScopeTypeAndSubject(evidence);
        bool isReview = _isReviewEvidence(evidenceId, evidence);
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender,
            appId,
            roleKey,
            isReview ? AVACoreTypes.ACTION_REVIEW_CORRECTION : AVACoreTypes.ACTION_RECORD_EVIDENCE_LIFECYCLE,
            authorityId
        );
        if (isReview && msg.sender != evidence.registeredBy) {
            revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_REVIEW_CORRECTION);
        }
        AVACoreTypes.EvidenceStatus toStatus = _statusForLifecycleKind(kind);
        if (kind == AVACoreTypes.EvidenceLifecycleKind.Supersede) {
            if (isReview) revert AVACoreTypes.InvalidState(replacementEvidenceId);
            _requireCompatibleReplacement(
                evidenceId, evidence, evidenceTypeHash, subjectId, replacementEvidenceId
            );
        } else if (replacementEvidenceId != 0) {
            revert AVACoreTypes.InvalidState(replacementEvidenceId);
        }
        if (!isReview) {
            uint256 evPackageId = evidence.packageId;
            address lifecycleModule =
                RULE_PACKAGE_REGISTRY.getModule(evPackageId, AVACapabilityKeys.EVIDENCE_LIFECYCLE);
            bytes4 lcSel = IAVAEvidenceLifecycleModule.validateEvidenceLifecycle.selector;
            uint256 disclosurePolicyId = evidence.disclosurePolicyId;
            uint256 fromStatusWord = uint256(AVACoreTypes.EvidenceStatus.Active);
            uint256 toStatusWord = uint8(toStatus);
            uint256 kindWord = uint8(kind);
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, lcSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0x24), workflowKey)
                mstore(add(ptr, 0x44), evPackageId)
                mstore(add(ptr, 0x64), evidenceId)
                mstore(add(ptr, 0x84), evidenceTypeHash)
                mstore(add(ptr, 0xa4), subjectId)
                mstore(add(ptr, 0xc4), disclosurePolicyId)
                mstore(add(ptr, 0xe4), fromStatusWord)
                mstore(add(ptr, 0x104), toStatusWord)
                mstore(add(ptr, 0x124), kindWord)
                mstore(add(ptr, 0x144), replacementEvidenceId)
                mstore(add(ptr, 0x164), roleKey)
                mstore(add(ptr, 0x184), authorityId)
                mstore(add(ptr, 0x1a4), reasonHash)
                mstore(add(ptr, 0x1c4), caller())
                if iszero(staticcall(gas(), lifecycleModule, ptr, 0x1e4, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }

        lifecycleRecordId = nextLifecycleRecordId++;
        if (evidenceId > type(uint64).max || (lifecycleRecordId | replacementEvidenceId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        bytes32 evAuthorityId = evidence.authorityEqualsSubject ? subjectId : evidence.authorityId;
        bool sameAuth = authorityId == evAuthorityId;
        bool sameActor = msg.sender == evidence.registeredBy;
        StoredEvidenceLifecycleRecord storage record = lifecycleRecords[lifecycleRecordId];
        uint256 lcSlot0 = uint256(uint64(evidenceId))
            | (uint256(uint64(replacementEvidenceId)) << 64)
            | (uint256(uint64(block.timestamp)) << 128)
            | (uint256(uint8(kind)) << 192)
            | (sameAuth ? (uint256(1) << 200) : 0)
            | (sameActor ? (uint256(1) << 208) : 0);
        assembly ("memory-safe") {
            sstore(record.slot, lcSlot0)
        }
        if (!sameAuth) record.authorityId = authorityId;
        record.reasonHash = reasonHash;
        if (bytes(uri).length != 0) record.uri = uri;
        if (!sameActor) record.createdBy = msg.sender;
        evidence.status = toStatus;
        evidence.lastLifecycleRecordId = uint48(lifecycleRecordId);
        if (replacementEvidenceId != 0) evidence.replacementEvidenceId = uint48(replacementEvidenceId);
        emit EvidenceLifecycleRecorded(lifecycleRecordId, evidenceId, kind, toStatus, authorityId, msg.sender);
    }

    function getEvidence(uint256 evidenceId) external view returns (AVACoreTypes.EvidenceRecord memory) {
        StoredEvidenceRecord storage evidence = _evidenceStorage(evidenceId);
        (bytes32 appId, bytes32 workflowKey, bytes32 evidenceTypeHash, bytes32 subjectId) =
            _evidenceScopeTypeAndSubject(evidence);
        return AVACoreTypes.EvidenceRecord({
            id: evidenceId,
            appId: appId,
            workflowKey: workflowKey,
            packageId: evidence.packageId,
            commitment: evidence.commitment,
            evidenceTypeHash: evidenceTypeHash,
            subjectId: subjectId,
            disclosurePolicyId: evidence.disclosurePolicyId,
            authorityId: evidence.authorityEqualsSubject ? subjectId : evidence.authorityId,
            uri: evidence.uri,
            registeredBy: evidence.registeredBy,
            status: evidence.status,
            lastLifecycleRecordId: evidence.lastLifecycleRecordId,
            replacementEvidenceId: evidence.replacementEvidenceId,
            registeredAt: evidence.registeredAt
        });
    }

    function getEvidenceReference(uint256 evidenceId) external view returns (EvidenceReference memory evidenceRef) {
        assembly ("memory-safe") {
            if iszero(1) { pop(evidenceRef) }
        }
        _returnEvidenceContext(evidenceId);
    }

    /// @notice Fixed-layout evidence validation context for Core policy and governed-object validation.
    function getEvidenceValidationContext(uint256 evidenceId)
        external
        view
        returns (
            bytes32 appId,
            bytes32 workflowKey,
            uint256 packageId,
            bytes32 evidenceTypeHash,
            bytes32 subjectId,
            uint256 disclosurePolicyId,
            AVACoreTypes.EvidenceStatus status,
            bool isCorrection,
            bool isReview
        )
    {
        assembly ("memory-safe") {
            if iszero(1) {
                pop(appId)
                pop(workflowKey)
                pop(packageId)
                pop(evidenceTypeHash)
                pop(subjectId)
                pop(disclosurePolicyId)
                pop(status)
                pop(isCorrection)
                pop(isReview)
            }
        }
        _returnEvidenceContext(evidenceId);
    }

    function _returnEvidenceContext(uint256 evidenceId) private view {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        bool validationOnly = msg.sig == this.getEvidenceValidationContext.selector;
        assembly ("memory-safe") {
            mstore(0x00, evidenceId)
            mstore(0x20, evidenceRecords.slot)
            let evSlot := keccak256(0x00, 0x40)
            let packed := sload(evSlot)
            let packageId := and(packed, SLOT0_ID_MASK)
            if iszero(packageId) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, evidenceId)
                revert(0x00, 0x24)
            }
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            let evidenceTypeHash
            let typeSlot := and(shr(SLOT0_TYPE_SLOT_SHIFT, packed), 0xff)
            switch typeSlot
            case 0 { evidenceTypeHash := sload(add(evSlot, 2)) }
            default { evidenceTypeHash := sload(add(scopeSlot, add(1, typeSlot))) }
            let subjectId
            switch and(shr(SLOT0_DEFAULT_SUBJ_SHIFT, packed), 0xff)
            case 0 { subjectId := sload(add(evSlot, 3)) }
            default { subjectId := sload(add(scopeSlot, 4)) }
            let out := mload(0x40)
            let retSize := 0x180
            switch validationOnly
            case 1 {
                let isCorrection := iszero(iszero(and(shr(SLOT0_CORRECTION_SHIFT, packed), 0xff)))
                let isReview := 0
                if isCorrection {
                    mstore(0x00, evidenceId)
                    mstore(0x20, reviewEvidenceRegistryById.slot)
                    isReview := iszero(iszero(sload(keccak256(0x00, 0x40))))
                }
                mstore(out, sload(scopeSlot))
                mstore(add(out, 0x20), sload(add(scopeSlot, 1)))
                mstore(add(out, 0x40), packageId)
                mstore(add(out, 0x60), evidenceTypeHash)
                mstore(add(out, 0x80), subjectId)
                mstore(add(out, 0xa0), and(shr(SLOT0_DISCLOSURE_SHIFT, packed), SLOT0_ID_MASK))
                mstore(add(out, 0xc0), and(shr(SLOT0_STATUS_SHIFT, packed), 0xff))
                mstore(add(out, 0xe0), isCorrection)
                mstore(add(out, 0x100), isReview)
                retSize := 0x120
            }
            default {
                let authorityId := subjectId
                if iszero(and(shr(SLOT0_AUTH_EQ_SUBJ_SHIFT, packed), 0xff)) {
                    authorityId := sload(add(evSlot, 4))
                }
                mstore(out, evidenceId)
                mstore(add(out, 0x20), sload(scopeSlot))
                mstore(add(out, 0x40), sload(add(scopeSlot, 1)))
                mstore(add(out, 0x60), packageId)
                mstore(add(out, 0x80), sload(add(evSlot, 1)))
                mstore(add(out, 0xa0), evidenceTypeHash)
                mstore(add(out, 0xc0), subjectId)
                mstore(add(out, 0xe0), and(shr(SLOT0_DISCLOSURE_SHIFT, packed), SLOT0_ID_MASK))
                mstore(add(out, 0x100), authorityId)
                mstore(add(out, 0x120), and(shr(SLOT0_STATUS_SHIFT, packed), 0xff))
                mstore(add(out, 0x140), and(shr(SLOT0_LIFECYCLE_SHIFT, packed), SLOT0_ID_MASK))
                mstore(add(out, 0x160), and(shr(SLOT0_REPLACEMENT_SHIFT, packed), SLOT0_ID_MASK))
            }
            return(out, retSize)
        }
    }

    function getEvidenceLifecycleRecord(uint256 lifecycleRecordId)
        external
        view
        returns (AVACoreTypes.EvidenceLifecycleRecord memory)
    {
        StoredEvidenceLifecycleRecord storage record = lifecycleRecords[lifecycleRecordId];
        if (record.evidenceId == 0) revert AVACoreTypes.UnknownReference(lifecycleRecordId);
        StoredEvidenceRecord storage evidence = evidenceRecords[record.evidenceId];
        (bytes32 appId,,, bytes32 subjectId) = _evidenceScopeTypeAndSubject(evidence);
        bytes32 authorityId = record.sameAuthorityAsEvidence
            ? (evidence.authorityEqualsSubject ? subjectId : evidence.authorityId)
            : record.authorityId;
        address createdBy = record.sameActorAsEvidence ? evidence.registeredBy : record.createdBy;
        return AVACoreTypes.EvidenceLifecycleRecord({
            id: lifecycleRecordId,
            evidenceId: record.evidenceId,
            appId: appId,
            packageId: evidence.packageId,
            kind: record.kind,
            fromStatus: AVACoreTypes.EvidenceStatus.Active,
            toStatus: _statusForLifecycleKind(record.kind),
            replacementEvidenceId: record.replacementEvidenceId,
            authorityId: authorityId,
            reasonHash: record.reasonHash,
            uri: record.uri,
            createdBy: createdBy,
            createdAt: record.createdAt
        });
    }

    function requireUsableEvidenceReferenceForPackage(uint256 evidenceId, uint256 packageId)
        external
        view
        returns (
            bytes32 appId,
            bytes32 workflowKey,
            uint256 receiptPackageId,
            bytes32 subjectId,
            uint256 disclosurePolicyId
        )
    {
        (appId, workflowKey, subjectId, disclosurePolicyId) = _usableEvidence(evidenceId, packageId, true);
        return (appId, workflowKey, packageId, subjectId, disclosurePolicyId);
    }

    function requireUsableCorrectionEvidenceReferenceForPackage(uint256 evidenceId, uint256 packageId)
        external
        view
        returns (bytes32, bytes32, uint256, bytes32, uint256)
    {
        (bytes32 appId, bytes32 workflowKey, bytes32 subjectId, uint256 disclosurePolicyId) =
            _usableEvidence(evidenceId, packageId, false);
        return (appId, workflowKey, packageId, subjectId, disclosurePolicyId);
    }

    /// @notice Exact historical correction support, with scope, purpose and current subject checks together.
    function requireCorrectionSupport(uint256 evidenceId, uint256 packageId, bytes32 appId, bytes32 workflowKey)
        external
        view
        returns (bytes32 subjectId)
    {
        (bytes32 evAppId, bytes32 evWorkflowKey, bytes32 evSubjectId,) = _usableEvidence(evidenceId, packageId, false);
        if (evAppId != appId || evWorkflowKey != workflowKey) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        subjectId = evSubjectId;
    }

    /// @notice Current eligibility of an evidence record under a verified rule package.
    /// @dev Unavailable evidence returns false; invalid references, package identity mismatches,
    /// and unexpected policy failures revert.
    function isEvidenceAvailableForPackage(uint256 evidenceId, uint256 packageId) external view returns (bool) {
        StoredEvidenceRecord storage evidence = evidenceRecords[evidenceId];
        uint256 slot0;
        assembly ("memory-safe") {
            slot0 := sload(evidence.slot)
        }
        uint256 recPackageId = slot0 & SLOT0_ID_MASK;
        if (recPackageId == 0 || recPackageId != packageId) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        // Verify the complete package outside the catch; availability never masks identity drift.
        address policy = _verifiedEvidencePolicy(packageId);
        if (((slot0 >> SLOT0_CORRECTION_SHIFT) & 0xff) != 0 && reviewEvidenceRegistryById[evidenceId] != address(0)) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        if (((slot0 >> SLOT0_STATUS_SHIFT) & 0xff) != uint256(AVACoreTypes.EvidenceStatus.Active)) return false;
        (bytes32 appId, bytes32 workflowKey, bytes32 evidenceTypeHash, bytes32 subjectId) =
            _evidenceScopeTypeAndSubjectFromSlot0(evidence, packageId, slot0);
        if (!_isSubjectActive(subjectId)) return false;
        return _callEvidenceUse(
            policy,
            appId,
            workflowKey,
            packageId,
            subjectId,
            evidenceId,
            evidenceTypeHash,
            (slot0 >> SLOT0_DISCLOSURE_SHIFT) & SLOT0_ID_MASK,
            true
        );
    }

    /// @notice Batch equivalent of requireUsableEvidenceReferenceForPackage, verifying each distinct package once per call.
    function requireUsableEvidenceReferencesForPackages(uint256[] calldata evidenceIds, uint256[] calldata packageIds)
        external
        view
        returns (
            bytes32[] memory appIds,
            bytes32[] memory workflowKeys,
            uint256[] memory receiptPackageIds,
            bytes32[] memory subjectIds,
            uint256[] memory disclosurePolicyIds
        )
    {
        uint256 len = evidenceIds.length;
        if (len != packageIds.length) revert AVACoreTypes.InvalidState(0);
        if (len == 0) return (appIds, workflowKeys, receiptPackageIds, subjectIds, disclosurePolicyIds);
        appIds = new bytes32[](len);
        workflowKeys = new bytes32[](len);
        receiptPackageIds = new uint256[](len);
        subjectIds = new bytes32[](len);
        disclosurePolicyIds = new uint256[](len);
        PolicyCache memory policyCache;
        uint256 lastPackageId;
        address lastPolicy;
        bytes32 lastAppId;
        bytes32 lastWorkflowKey;
        bytes32 lastDefaultTypeHash;
        bytes32 lastSecondTypeHash;
        bytes32 lastDefaultSubjectId;
        bytes32 lastSubjectId;
        bytes memory callBuf = AVACoreCallHelpers.initEvidenceUseCallBuf();
        uint256 callData;
        assembly ("memory-safe") {
            callData := add(callBuf, 0x20)
        }
        for (uint256 i; i < len;) {
            uint256 evidenceId = evidenceIds[i];
            uint256 packageId = packageIds[i];
            StoredEvidenceRecord storage evidence = evidenceRecords[evidenceId];
            uint256 slot0;
            assembly ("memory-safe") {
                slot0 := sload(evidence.slot)
            }
            uint256 recPackageId = slot0 & SLOT0_ID_MASK;
            if (recPackageId == 0 || recPackageId != packageId) revert AVACoreTypes.InvalidState(evidenceId);
            if (packageId != lastPackageId) {
                lastPolicy = _cachedEvidencePolicy(policyCache, packageId, lastPackageId, lastPolicy, len);
                PackageScope storage scope = packageScopes[packageId];
                lastAppId = scope.appId;
                lastWorkflowKey = scope.workflowKey;
                lastDefaultTypeHash = scope.defaultEvidenceTypeHash;
                lastSecondTypeHash = bytes32(0);
                lastDefaultSubjectId = scope.defaultSubjectId;
                lastPackageId = packageId;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x04), lastAppId)
                    mstore(add(callData, 0x24), lastWorkflowKey)
                    mstore(add(callData, 0x44), packageId)
                }
            }
            if (
                ((slot0 >> SLOT0_STATUS_SHIFT) & 0xff) != uint256(AVACoreTypes.EvidenceStatus.Active)
                    || ((slot0 >> SLOT0_CORRECTION_SHIFT) & 0xff) != 0
            ) {
                revert AVACoreTypes.InvalidState(evidenceId);
            }
            uint256 disclosurePolicyId = (slot0 >> SLOT0_DISCLOSURE_SHIFT) & SLOT0_ID_MASK;
            bytes32 subjectId = ((slot0 >> SLOT0_DEFAULT_SUBJ_SHIFT) & 0xff) != 0 ? lastDefaultSubjectId : evidence.subjectId;
            if (subjectId != lastSubjectId) {
                if (!_isSubjectActive(subjectId)) revert AVACoreTypes.UnknownReference(uint256(subjectId));
                lastSubjectId = subjectId;
            }
            uint256 typeSlot = (slot0 >> SLOT0_TYPE_SLOT_SHIFT) & 0xff;
            bytes32 evTypeHash;
            if (typeSlot == 1) {
                evTypeHash = lastDefaultTypeHash;
            } else if (typeSlot == 2) {
                if (lastSecondTypeHash == bytes32(0)) {
                    lastSecondTypeHash = packageScopes[packageId].secondEvidenceTypeHash;
                }
                evTypeHash = lastSecondTypeHash;
            } else {
                evTypeHash = evidence.evidenceTypeHash;
            }
            bool ok;
            assembly ("memory-safe") {
                mstore(add(callData, 0x104), subjectId)
                mstore(add(callData, 0x124), evidenceId)
                mstore(add(callData, 0x144), evTypeHash)
                mstore(add(callData, 0x164), disclosurePolicyId)
                ok := staticcall(gas(), lastPolicy, callData, 0x1e4, 0, 0)
            }
            if (!ok) AVACoreCallHelpers.revertUnlessUnavailable(evidenceId, false);
            appIds[i] = lastAppId;
            workflowKeys[i] = lastWorkflowKey;
            receiptPackageIds[i] = packageId;
            subjectIds[i] = subjectId;
            disclosurePolicyIds[i] = disclosurePolicyId;
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Batch equivalent of isEvidenceAvailableForPackage, verifying each distinct package once per call.
    function areEvidenceAvailableForPackages(uint256[] calldata evidenceIds, uint256[] calldata packageIds)
        external
        view
        returns (bool[] memory available)
    {
        assembly ("memory-safe") {
            if iszero(1) { pop(available) }
        }
        _returnEvidenceAvailability(evidenceIds, packageIds);
    }

    /// @notice Compact bitmask equivalent of areEvidenceAvailableForPackages (bit i = word i >> 8, bit i & 255).
    function areEvidenceAvailableForPackagesBitmask(uint256[] calldata evidenceIds, uint256[] calldata packageIds)
        external
        view
        returns (uint256[] memory)
    {
        _returnEvidenceAvailability(evidenceIds, packageIds);
    }

    function _returnEvidenceAvailability(uint256[] calldata evidenceIds, uint256[] calldata packageIds) private view {
        bool bitmask = msg.sig == this.areEvidenceAvailableForPackagesBitmask.selector;
        uint256 len = evidenceIds.length;
        if (len != packageIds.length) revert AVACoreTypes.InvalidState(0);
        uint256 outPtr;
        uint256 outData;
        uint256 outSize;
        uint256 evOffset;
        uint256 pkgOffset;
        assembly ("memory-safe") {
            evOffset := evidenceIds.offset
            pkgOffset := packageIds.offset
            outPtr := mload(0x40)
            outData := add(outPtr, 0x40)
            let outLen := len
            if bitmask {
                outLen := shr(8, add(len, 255))
            }
            let dataBytes := shl(5, outLen)
            outSize := add(0x40, dataBytes)
            mstore(outPtr, 0x20)
            mstore(add(outPtr, 0x20), outLen)
            mstore(0x40, add(outPtr, outSize))
            if len {
                calldatacopy(outData, calldatasize(), dataBytes)
            }
        }
        if (len != 0) {
            _fillEvidenceAvailability(len, bitmask, evOffset, pkgOffset, outData);
        }
        assembly ("memory-safe") {
            return(outPtr, outSize)
        }
    }

    function _fillEvidenceAvailability(
        uint256 len,
        bool bitmask,
        uint256 evOffset,
        uint256 pkgOffset,
        uint256 outData
    ) private view {
        PolicyCache memory policyCache;
        uint256 lastPackageId;
        address lastPolicy;
        bytes32 lastAppId;
        bytes32 lastWorkflowKey;
        bytes32 lastDefaultTypeHash;
        bytes32 lastSecondTypeHash;
        bytes32 lastDefaultSubjectId;
        bytes32 lastSubjectId;
        bool lastSubjectActive;
        bytes32 bufTypeHash;
        bytes memory callBuf = AVACoreCallHelpers.initEvidenceUseCallBuf();
        uint256 callData;
        assembly ("memory-safe") {
            callData := add(callBuf, 0x20)
        }
        for (uint256 i; i < len;) {
            if (
                lastPackageId != 0 && lastSubjectActive && lastDefaultSubjectId == lastSubjectId
                    && lastDefaultTypeHash == bufTypeHash
            ) {
                uint256 fastExpected = lastPackageId | SLOT0_FAST_EXPECTED_FLAGS;
                uint256 fastMask = SLOT0_FAST_MASK;
                assembly ("memory-safe") {
                    let wIdx := shr(8, i)
                    let wPtr := add(outData, shl(5, wIdx))
                    let curWord := 0
                    if bitmask { curWord := mload(wPtr) }
                    for {} lt(i, len) { i := add(i, 1) } {
                        let off := shl(5, i)
                        if iszero(eq(calldataload(add(pkgOffset, off)), lastPackageId)) { break }
                        let evidenceId := calldataload(add(evOffset, off))
                        mstore(0x00, evidenceId)
                        mstore(0x20, evidenceRecords.slot)
                        let packed := sload(keccak256(0x00, 0x40))
                        if iszero(eq(and(packed, fastMask), fastExpected)) { break }
                        mstore(add(callData, 0x124), evidenceId)
                        mstore(add(callData, 0x164), and(shr(SLOT0_DISCLOSURE_SHIFT, packed), SLOT0_ID_MASK))
                        if iszero(staticcall(gas(), lastPolicy, callData, 0x1e4, 0, 0)) { break }
                        switch bitmask
                        case 0 { mstore(add(outData, off), 1) }
                        default {
                            let nextWIdx := shr(8, i)
                            if iszero(eq(nextWIdx, wIdx)) {
                                mstore(wPtr, curWord)
                                wIdx := nextWIdx
                                wPtr := add(outData, shl(5, wIdx))
                                curWord := mload(wPtr)
                            }
                            curWord := or(curWord, shl(and(i, 255), 1))
                        }
                    }
                    if bitmask { mstore(wPtr, curWord) }
                }
                if (i >= len) break;
            }
            uint256 evidenceId;
            uint256 packageId;
            uint256 evSlot;
            uint256 packed;
            assembly ("memory-safe") {
                let off := shl(5, i)
                evidenceId := calldataload(add(evOffset, off))
                packageId := calldataload(add(pkgOffset, off))
                mstore(0x00, evidenceId)
                mstore(0x20, evidenceRecords.slot)
                evSlot := keccak256(0x00, 0x40)
                packed := sload(evSlot)
            }
            uint256 recPackageId = packed & SLOT0_ID_MASK;
            if (recPackageId == 0 || recPackageId != packageId) {
                revert AVACoreTypes.InvalidState(evidenceId);
            }
            // Verify each distinct package outside the catch; availability never masks identity drift.
            if (packageId != lastPackageId) {
                lastPolicy = _cachedEvidencePolicy(policyCache, packageId, lastPackageId, lastPolicy, len);
                PackageScope storage scope = packageScopes[packageId];
                lastAppId = scope.appId;
                lastWorkflowKey = scope.workflowKey;
                lastDefaultTypeHash = scope.defaultEvidenceTypeHash;
                lastSecondTypeHash = bytes32(0);
                lastDefaultSubjectId = scope.defaultSubjectId;
                lastPackageId = packageId;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x04), lastAppId)
                    mstore(add(callData, 0x24), lastWorkflowKey)
                    mstore(add(callData, 0x44), packageId)
                }
            }
            if (((packed >> SLOT0_CORRECTION_SHIFT) & 0xff) != 0 && reviewEvidenceRegistryById[evidenceId] != address(0)) {
                revert AVACoreTypes.InvalidState(evidenceId);
            }
            if (((packed >> SLOT0_STATUS_SHIFT) & 0xff) != uint256(AVACoreTypes.EvidenceStatus.Active)) {
                unchecked {
                    ++i;
                }
                continue;
            }
            bytes32 subjectId;
            if (((packed >> SLOT0_DEFAULT_SUBJ_SHIFT) & 0xff) != 0) {
                subjectId = lastDefaultSubjectId;
            } else {
                assembly ("memory-safe") {
                    subjectId := sload(add(evSlot, 3))
                }
            }
            if (subjectId != lastSubjectId) {
                lastSubjectActive = _isSubjectActive(subjectId);
                lastSubjectId = subjectId;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x104), subjectId)
                }
            }
            if (!lastSubjectActive) {
                unchecked {
                    ++i;
                }
                continue;
            }
            uint256 typeSlot = (packed >> SLOT0_TYPE_SLOT_SHIFT) & 0xff;
            bytes32 evidenceTypeHash;
            if (typeSlot == 1) {
                evidenceTypeHash = lastDefaultTypeHash;
            } else if (typeSlot == 2) {
                if (lastSecondTypeHash == bytes32(0)) {
                    lastSecondTypeHash = packageScopes[packageId].secondEvidenceTypeHash;
                }
                evidenceTypeHash = lastSecondTypeHash;
            } else {
                assembly ("memory-safe") {
                    evidenceTypeHash := sload(add(evSlot, 2))
                }
            }
            if (evidenceTypeHash != bufTypeHash) {
                bufTypeHash = evidenceTypeHash;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x144), evidenceTypeHash)
                }
            }
            bool ok;
            assembly ("memory-safe") {
                mstore(add(callData, 0x124), evidenceId)
                mstore(add(callData, 0x164), and(shr(SLOT0_DISCLOSURE_SHIFT, packed), SLOT0_ID_MASK))
                ok := staticcall(gas(), lastPolicy, callData, 0x1e4, 0, 0)
                if ok {
                    switch bitmask
                    case 0 { mstore(add(outData, shl(5, i)), 1) }
                    default {
                        let wPtr := add(outData, shl(5, shr(8, i)))
                        mstore(wPtr, or(mload(wPtr), shl(and(i, 255), 1)))
                    }
                }
            }
            if (!ok) {
                AVACoreCallHelpers.revertUnlessUnavailable(evidenceId, true);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _isSubjectActive(bytes32 subjectId) private view returns (bool) {
        return AVACoreCallHelpers.isSubjectActive(IDENTITY_REGISTRY, subjectId);
    }

    function _verifiedEvidencePolicy(uint256 packageId) private view returns (address policy) {
        policy = RULE_PACKAGE_REGISTRY.getModule(packageId, AVACapabilityKeys.EVIDENCE_POLICY);
    }

    function _cachedEvidencePolicy(
        PolicyCache memory cache,
        uint256 packageId,
        uint256 lastPackageId,
        address lastPolicy,
        uint256 len
    ) private view returns (address policy) {
        if (lastPackageId == 0) return _verifiedEvidencePolicy(packageId);
        uint256[] memory entries = cache.entries;
        uint256 cacheCount = cache.count;
        if (entries.length == 0) {
            entries = new uint256[](len);
            entries[0] = (lastPackageId << 160) | uint256(uint160(lastPolicy));
            cache.entries = entries;
            cacheCount = 1;
        } else {
            for (uint256 j; j < cacheCount;) {
                uint256 entry = entries[j];
                if ((entry >> 160) == packageId) return address(uint160(entry));
                unchecked {
                    ++j;
                }
            }
        }
        policy = _verifiedEvidencePolicy(packageId);
        entries[cacheCount] = (packageId << 160) | uint256(uint160(policy));
        unchecked {
            cache.count = cacheCount + 1;
        }
    }

    function _callEvidenceUse(
        address policy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 subjectId,
        uint256 evidenceId,
        bytes32 evidenceTypeHash,
        uint256 disclosurePolicyId,
        bool catchUnavailable
    ) private view returns (bool available) {
        available = AVACoreCallHelpers.validateEvidenceUse(
            policy, appId, workflowKey, packageId, subjectId, evidenceId, evidenceTypeHash, disclosurePolicyId
        );
        if (!available) {
            AVACoreCallHelpers.revertUnlessUnavailable(evidenceId, catchUnavailable);
        }
    }

    function _usableEvidence(uint256 evidenceId, uint256 packageId, bool rejectCorrection)
        private
        view
        returns (bytes32 appId, bytes32 workflowKey, bytes32 subjectId, uint256 disclosurePolicyId)
    {
        StoredEvidenceRecord storage evidence = evidenceRecords[evidenceId];
        uint256 slot0;
        assembly ("memory-safe") {
            slot0 := sload(evidence.slot)
        }
        uint256 recPackageId = slot0 & SLOT0_ID_MASK;
        if (recPackageId == 0 || recPackageId != packageId) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        address policy = _verifiedEvidencePolicy(packageId);
        bool isCorrection = ((slot0 >> SLOT0_CORRECTION_SHIFT) & 0xff) != 0;
        if (
            ((slot0 >> SLOT0_STATUS_SHIFT) & 0xff) != uint256(AVACoreTypes.EvidenceStatus.Active)
                || (
                    rejectCorrection
                        ? isCorrection
                        : (isCorrection && reviewEvidenceRegistryById[evidenceId] != address(0))
                )
        ) revert AVACoreTypes.InvalidState(evidenceId);
        bytes32 evidenceTypeHash;
        (appId, workflowKey, evidenceTypeHash, subjectId) =
            _evidenceScopeTypeAndSubjectFromSlot0(evidence, packageId, slot0);
        if (!_isSubjectActive(subjectId)) revert AVACoreTypes.UnknownReference(uint256(subjectId));
        disclosurePolicyId = (slot0 >> SLOT0_DISCLOSURE_SHIFT) & SLOT0_ID_MASK;
        _callEvidenceUse(
            policy,
            appId,
            workflowKey,
            packageId,
            subjectId,
            evidenceId,
            evidenceTypeHash,
            disclosurePolicyId,
            false
        );
    }

    function _evidenceScopeTypeAndSubject(StoredEvidenceRecord storage evidence)
        private
        view
        returns (bytes32 appId, bytes32 workflowKey, bytes32 evidenceTypeHash, bytes32 subjectId)
    {
        uint256 slot0;
        assembly ("memory-safe") {
            slot0 := sload(evidence.slot)
        }
        return _evidenceScopeTypeAndSubjectFromSlot0(evidence, slot0 & SLOT0_ID_MASK, slot0);
    }

    function _evidenceScopeTypeAndSubjectFromSlot0(
        StoredEvidenceRecord storage evidence,
        uint256 packageId,
        uint256 slot0
    ) private view returns (bytes32 appId, bytes32 workflowKey, bytes32 evidenceTypeHash, bytes32 subjectId) {
        PackageScope storage scope = packageScopes[packageId];
        appId = scope.appId;
        workflowKey = scope.workflowKey;
        uint256 typeSlot = (slot0 >> SLOT0_TYPE_SLOT_SHIFT) & 0xff;
        evidenceTypeHash = typeSlot == 1
            ? scope.defaultEvidenceTypeHash
            : (typeSlot == 2 ? scope.secondEvidenceTypeHash : evidence.evidenceTypeHash);
        subjectId = ((slot0 >> SLOT0_DEFAULT_SUBJ_SHIFT) & 0xff) != 0 ? scope.defaultSubjectId : evidence.subjectId;
    }

    function requireEvidenceReferenceForPackage(uint256 evidenceId, uint256 packageId)
        external
        view
        returns (
            bytes32 appId,
            bytes32 workflowKey,
            uint256 receiptPackageId,
            bytes32 subjectId,
            uint256 disclosurePolicyId
        )
    {
        StoredEvidenceRecord storage evidence = evidenceRecords[evidenceId];
        if (evidence.packageId == 0 || evidence.packageId != packageId) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        (appId, workflowKey,, subjectId) = _evidenceScopeTypeAndSubject(evidence);
        return (appId, workflowKey, packageId, subjectId, evidence.disclosurePolicyId);
    }

    function _evidenceStorage(uint256 evidenceId) private view returns (StoredEvidenceRecord storage evidence) {
        evidence = evidenceRecords[evidenceId];
        if (evidence.packageId == 0) revert AVACoreTypes.UnknownReference(evidenceId);
    }

    function _isReviewEvidence(uint256 evidenceId, StoredEvidenceRecord storage evidence) private view returns (bool) {
        return evidence.isCorrection && reviewEvidenceRegistryById[evidenceId] != address(0);
    }

    function _requireCompatibleReplacement(
        uint256 evidenceId,
        StoredEvidenceRecord storage evidence,
        bytes32 evidenceTypeHash,
        bytes32 evidenceSubjectId,
        uint256 replacementEvidenceId
    ) private view {
        if (replacementEvidenceId == evidenceId) revert AVACoreTypes.InvalidState(replacementEvidenceId);
        StoredEvidenceRecord storage replacement = evidenceRecords[replacementEvidenceId];
        if (
            replacement.status != AVACoreTypes.EvidenceStatus.Active
                || replacement.packageId != evidence.packageId
                || replacement.disclosurePolicyId != evidence.disclosurePolicyId
                || replacement.isCorrection != evidence.isCorrection
                || _isReviewEvidence(replacementEvidenceId, replacement)
        ) {
            revert AVACoreTypes.InvalidState(replacementEvidenceId);
        }
        (,, bytes32 replTypeHash, bytes32 replSubjectId) = _evidenceScopeTypeAndSubject(replacement);
        if (replTypeHash != evidenceTypeHash || replSubjectId != evidenceSubjectId) {
            revert AVACoreTypes.InvalidState(replacementEvidenceId);
        }
    }

    function _statusForLifecycleKind(AVACoreTypes.EvidenceLifecycleKind kind)
        private
        pure
        returns (AVACoreTypes.EvidenceStatus)
    {
        if (kind == AVACoreTypes.EvidenceLifecycleKind.Revoke) return AVACoreTypes.EvidenceStatus.Revoked;
        if (kind == AVACoreTypes.EvidenceLifecycleKind.Expire) return AVACoreTypes.EvidenceStatus.Expired;
        return AVACoreTypes.EvidenceStatus.Superseded;
    }
}
