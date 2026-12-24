// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IAVAApplicationModule} from "../interfaces/IAVAApplicationModule.sol";
import {AVAAuthorityMatrix} from "./AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "./AVACapabilityKeys.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVACoreRulePackageRegistry} from "./AVACoreRulePackageRegistry.sol";
import {AVADisclosurePolicyRegistry} from "./AVADisclosurePolicyRegistry.sol";
import {AVAIdentityRegistry} from "./AVAIdentityRegistry.sol";
import {IAVACorrectionReview} from "./interfaces/IAVACorrectionReview.sol";
import {ECDSA} from "../vendor/openzeppelin-v4.9.6/utils/cryptography/ECDSA.sol";
import {SignatureChecker} from "../vendor/openzeppelin-v4.9.6/utils/cryptography/SignatureChecker.sol";
import {
    IAVAEvidencePolicyModule,
    IAVAEvidenceLifecycleModule,
    IAVADisclosurePolicyModule,
    IAVAAuthorityPolicyModule
} from "./interfaces/IAVACoreRuleModules.sol";

contract AVAEvidenceRegistry {
    bytes32 public constant ACTION_REGISTER_CORRECTION_EVIDENCE = keccak256("ava.core.register-correction-evidence.v1");
    bytes32 public constant ACTION_REQUIRE_USABLE_EVIDENCE = keccak256("ava.core.require-usable-evidence.v1");
    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("AVA Evidence Registry");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 private constant SIGNED_EVIDENCE_TYPEHASH = keccak256(
        "SignedEvidenceRegistration(bytes32 appId,bytes32 workflowKey,uint256 packageId,bytes32 roleKey,bytes32 subjectId,bytes32 commitment,bytes32 evidenceTypeHash,uint256 disclosurePolicyId,bytes32 authorityId,string uri,address signer,uint64 deadline,bytes32 nonce)"
    );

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

    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 defaultEvidenceTypeHash;
        bytes32 secondEvidenceTypeHash;
        bytes32 defaultSubjectId;
    }

    struct PolicyCache {
        uint256[] packages;
        address[] policies;
        uint256 count;
    }

    struct StoredEvidenceRecord {
        uint48 packageId;
        uint48 disclosurePolicyId;
        uint48 lastLifecycleRecordId;
        uint48 replacementEvidenceId;
        AVACoreTypes.EvidenceStatus status;
        bool isCorrection;
        bool authorityEqualsSubject;
        bool hasCustomScope;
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
    mapping(uint256 => PackageScope) private customEvidenceScopes;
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
        }
        return ECDSA.toTypedDataHash(domainSep, digest);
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
        if (!SignatureChecker.isValidSignatureNow(signer, digest, signature)) {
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
        EvidenceRegistrationModules memory historical = _correctionModules(input, input.packageId, false);
        EvidenceRegistrationModules memory admission = _correctionModules(input, admissionPackageId, true);
        if (
            historical.rulePackage.version >= admission.rulePackage.version
                || historical.rulePackage.compatibilityKey != admission.rulePackage.compatibilityKey
        ) revert AVACoreTypes.InvalidState(admissionPackageId);
        bytes32 decisionHash = keccak256(
            abi.encode(
                ACTION_REGISTER_CORRECTION_EVIDENCE, block.chainid, address(this), input, admissionPackageId, reasonHash
            )
        );
        _validateRegistrationPolicies(
            input,
            address(historical.application),
            address(historical.evidencePolicy),
            address(historical.disclosurePolicy),
            historical.rulePackage.packageId,
            msg.sender
        );
        _validateRegistrationPolicies(
            input,
            address(admission.application),
            address(admission.evidencePolicy),
            address(admission.disclosurePolicy),
            admission.rulePackage.packageId,
            msg.sender
        );
        _validateAdmissionAuthority(input, historical, decisionHash);
        _validateAdmissionAuthority(input, admission, decisionHash);
        evidenceId = _storeEvidence(input, msg.sender);
        evidenceRecords[evidenceId].isCorrection = true;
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
        StoredEvidenceRecord storage rec = evidenceRecords[id];
        rec.isCorrection = true;
        PackageScope storage scope = packageScopes[input.packageId];
        if (scope.appId != input.appId || scope.workflowKey != input.workflowKey) {
            rec.hasCustomScope = true;
            PackageScope storage custom = customEvidenceScopes[id];
            custom.appId = input.appId;
            custom.workflowKey = input.workflowKey;
        }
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
        IAVAApplicationModule.EvidenceContext memory context = IAVAApplicationModule.EvidenceContext({
            appId: input.appId,
            workflowKey: input.workflowKey,
            packageId: packageId,
            roleKey: input.roleKey,
            subjectId: input.subjectId,
            evidenceTypeHash: input.evidenceTypeHash,
            disclosurePolicyId: input.disclosurePolicyId,
            authorityId: input.authorityId,
            actor: actor
        });
        IAVAApplicationModule(application).validateEvidence(context);
        IAVAEvidencePolicyModule(evidencePolicy).validateEvidence(context);
        IAVADisclosurePolicyModule(disclosurePolicy)
            .validateDisclosure(
                IAVADisclosurePolicyModule.DisclosureContext({
                    appId: input.appId,
                    workflowKey: input.workflowKey,
                    packageId: packageId,
                    actionKey: isCorrection ? ACTION_REGISTER_CORRECTION_EVIDENCE : AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                    roleKey: input.roleKey,
                    stage: isCorrection ? AVACoreTypes.Stage.Verification : AVACoreTypes.Stage.Attribution,
                    objectTypeKey: bytes32(0),
                    subjectId: input.subjectId,
                    disclosurePolicyId: input.disclosurePolicyId,
                    targetId: isCorrection ? input.packageId : 0,
                    evidenceId: 0,
                    evidenceTypeHash: input.evidenceTypeHash,
                    authorityId: input.authorityId,
                    actor: actor
                })
            );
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
        uint8 defaultTypeSlot;
        bool usesDefaultSubject;
        if (msg.sig != this.registerReviewEvidence.selector) {
            PackageScope storage scope = packageScopes[input.packageId];
            bytes32 evType = input.evidenceTypeHash;
            if (scope.appId == bytes32(0)) {
                scope.appId = input.appId;
                scope.workflowKey = input.workflowKey;
                scope.defaultEvidenceTypeHash = evType;
                defaultTypeSlot = 1;
            } else if (scope.defaultEvidenceTypeHash == evType) {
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
        if (input.packageId == 0 || (input.packageId | input.disclosurePolicyId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        StoredEvidenceRecord storage record = evidenceRecords[evidenceId];
        record.packageId = uint48(input.packageId);
        record.disclosurePolicyId = uint48(input.disclosurePolicyId);
        bool sameAuthority = input.authorityId == input.subjectId;
        record.status = AVACoreTypes.EvidenceStatus.Active;
        record.authorityEqualsSubject = sameAuthority;
        if (defaultTypeSlot != 0) {
            record.defaultTypeSlot = defaultTypeSlot;
        } else {
            record.evidenceTypeHash = input.evidenceTypeHash;
        }
        if (usesDefaultSubject) {
            record.usesDefaultSubject = true;
        } else {
            record.subjectId = input.subjectId;
        }
        record.commitment = input.commitment;
        if (!sameAuthority) record.authorityId = input.authorityId;
        if (bytes(input.uri).length != 0) record.uri = input.uri;
        record.registeredBy = actor;
        record.registeredAt = uint64(block.timestamp);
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

    function _correctionModules(EvidenceRegistrationInput calldata input, uint256 packageId, bool active)
        private
        view
        returns (EvidenceRegistrationModules memory modules)
    {
        bytes32[] memory keys = new bytes32[](4);
        keys[0] = AVACapabilityKeys.APPLICATION;
        keys[1] = AVACapabilityKeys.EVIDENCE_POLICY;
        keys[2] = AVACapabilityKeys.DISCLOSURE_POLICY;
        keys[3] = AVACapabilityKeys.AUTHORITY_POLICY;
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
            _evidenceScopeTypeAndSubject(evidenceId, evidence);
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, appId, roleKey, AVACoreTypes.ACTION_RECORD_EVIDENCE_LIFECYCLE, authorityId
        );
        AVACoreTypes.EvidenceStatus toStatus = _statusForLifecycleKind(kind);
        if (kind == AVACoreTypes.EvidenceLifecycleKind.Supersede) {
            _requireCompatibleReplacement(
                evidenceId, evidence, appId, workflowKey, evidenceTypeHash, subjectId, replacementEvidenceId
            );
        } else if (replacementEvidenceId != 0) {
            revert AVACoreTypes.InvalidState(replacementEvidenceId);
        }
        uint256 evPackageId = evidence.packageId;
        IAVAEvidenceLifecycleModule(
                RULE_PACKAGE_REGISTRY.getModule(evPackageId, AVACapabilityKeys.EVIDENCE_LIFECYCLE)
            )
            .validateEvidenceLifecycle(
                IAVAEvidenceLifecycleModule.EvidenceLifecycleContext({
                    appId: appId,
                    workflowKey: workflowKey,
                    packageId: evPackageId,
                    evidenceId: evidenceId,
                    evidenceTypeHash: evidenceTypeHash,
                    subjectId: subjectId,
                    disclosurePolicyId: evidence.disclosurePolicyId,
                    fromStatus: AVACoreTypes.EvidenceStatus.Active,
                    toStatus: toStatus,
                    kind: kind,
                    replacementEvidenceId: replacementEvidenceId,
                    roleKey: roleKey,
                    authorityId: authorityId,
                    reasonHash: reasonHash,
                    actor: msg.sender
                })
            );

        lifecycleRecordId = nextLifecycleRecordId++;
        if (evidenceId > type(uint64).max || (lifecycleRecordId | replacementEvidenceId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        bytes32 evAuthorityId = evidence.authorityEqualsSubject ? subjectId : evidence.authorityId;
        bool sameAuth = authorityId == evAuthorityId;
        bool sameActor = msg.sender == evidence.registeredBy;
        StoredEvidenceLifecycleRecord storage record = lifecycleRecords[lifecycleRecordId];
        record.evidenceId = uint64(evidenceId);
        if (replacementEvidenceId != 0) record.replacementEvidenceId = uint64(replacementEvidenceId);
        record.createdAt = uint64(block.timestamp);
        record.kind = kind;
        record.sameAuthorityAsEvidence = sameAuth;
        record.sameActorAsEvidence = sameActor;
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
            _evidenceScopeTypeAndSubject(evidenceId, evidence);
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

    /// @notice Fixed-layout evidence validation context for Core policy and object validation hot paths.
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
            let packageId := and(packed, 0xffffffffffff)
            if iszero(packageId) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, evidenceId)
                revert(0x00, 0x24)
            }
            let scopeSlot
            switch and(shr(216, packed), 0xff)
            case 0 {
                mstore(0x00, packageId)
                mstore(0x20, packageScopes.slot)
                scopeSlot := keccak256(0x00, 0x40)
            }
            default {
                mstore(0x00, evidenceId)
                mstore(0x20, customEvidenceScopes.slot)
                scopeSlot := keccak256(0x00, 0x40)
            }
            let evidenceTypeHash
            let typeSlot := and(shr(224, packed), 0xff)
            switch typeSlot
            case 0 { evidenceTypeHash := sload(add(evSlot, 2)) }
            default { evidenceTypeHash := sload(add(scopeSlot, add(1, typeSlot))) }
            let subjectId
            switch and(shr(232, packed), 0xff)
            case 0 { subjectId := sload(add(evSlot, 3)) }
            default { subjectId := sload(add(scopeSlot, 4)) }
            let out := mload(0x40)
            if validationOnly {
                let isCorrection := iszero(iszero(and(shr(200, packed), 0xff)))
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
                mstore(add(out, 0xa0), and(shr(48, packed), 0xffffffffffff))
                mstore(add(out, 0xc0), and(shr(192, packed), 0xff))
                mstore(add(out, 0xe0), isCorrection)
                mstore(add(out, 0x100), isReview)
                return(out, 0x120)
            }
            let authorityId := subjectId
            if iszero(and(shr(208, packed), 0xff)) {
                authorityId := sload(add(evSlot, 4))
            }
            mstore(out, evidenceId)
            mstore(add(out, 0x20), sload(scopeSlot))
            mstore(add(out, 0x40), sload(add(scopeSlot, 1)))
            mstore(add(out, 0x60), packageId)
            mstore(add(out, 0x80), sload(add(evSlot, 1)))
            mstore(add(out, 0xa0), evidenceTypeHash)
            mstore(add(out, 0xc0), subjectId)
            mstore(add(out, 0xe0), and(shr(48, packed), 0xffffffffffff))
            mstore(add(out, 0x100), authorityId)
            mstore(add(out, 0x120), and(shr(192, packed), 0xff))
            mstore(add(out, 0x140), and(shr(96, packed), 0xffffffffffff))
            mstore(add(out, 0x160), and(shr(144, packed), 0xffffffffffff))
            return(out, 0x180)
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
        (bytes32 appId,,, bytes32 subjectId) = _evidenceScopeTypeAndSubject(record.evidenceId, evidence);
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
        StoredEvidenceRecord storage evidence;
        (evidence, appId, workflowKey, subjectId) = _usableEvidence(evidenceId, packageId);
        if (evidence.isCorrection) revert AVACoreTypes.InvalidState(evidenceId);
        return (appId, workflowKey, packageId, subjectId, evidence.disclosurePolicyId);
    }

    function requireUsableCorrectionEvidenceReferenceForPackage(uint256 evidenceId, uint256 packageId)
        external
        view
        returns (bytes32, bytes32, uint256, bytes32, uint256)
    {
        (StoredEvidenceRecord storage evidence, bytes32 appId, bytes32 workflowKey, bytes32 subjectId) =
            _usableEvidence(evidenceId, packageId);
        if (_isReviewEvidence(evidenceId, evidence)) revert AVACoreTypes.InvalidState(evidenceId);
        return (appId, workflowKey, packageId, subjectId, evidence.disclosurePolicyId);
    }

    /// @notice Exact historical correction support, with scope, purpose and current subject checks together.
    function requireCorrectionSupport(uint256 evidenceId, uint256 packageId, bytes32 appId, bytes32 workflowKey)
        external
        view
        returns (bytes32 subjectId)
    {
        (StoredEvidenceRecord storage evidence, bytes32 evAppId, bytes32 evWorkflowKey, bytes32 evSubjectId) =
            _usableEvidence(evidenceId, packageId);
        if (evAppId != appId || evWorkflowKey != workflowKey || _isReviewEvidence(evidenceId, evidence)) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        subjectId = evSubjectId;
        IDENTITY_REGISTRY.requireActiveSubjectReference(subjectId, appId);
    }

    /// @notice Current eligibility of an evidence record under a verified rule package.
    /// @dev Unavailable evidence returns false; invalid references, package identity mismatches,
    /// and unexpected policy failures revert.
    function isEvidenceAvailableForPackage(uint256 evidenceId, uint256 packageId) external view returns (bool) {
        StoredEvidenceRecord storage evidence = evidenceRecords[evidenceId];
        if (evidence.packageId == 0 || evidence.packageId != packageId) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
        // Verify the complete package outside the catch; availability never masks identity drift.
        address policy = _verifiedEvidencePolicy(packageId);
        (bytes32 appId, bytes32 workflowKey, bytes32 evidenceTypeHash, bytes32 subjectId) =
            _evidenceScopeTypeAndSubject(evidenceId, evidence);
        if (
            evidence.status != AVACoreTypes.EvidenceStatus.Active || !_isSubjectActive(subjectId)
        ) return false;
        return _callEvidenceUse(
            policy,
            appId,
            workflowKey,
            packageId,
            subjectId,
            evidenceId,
            evidenceTypeHash,
            evidence.disclosurePolicyId,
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
        bytes memory callBuf = _initEvidenceUseCallBuf();
        uint256 callData;
        assembly ("memory-safe") {
            callData := add(callBuf, 0x20)
        }
        for (uint256 i; i < len;) {
            uint256 evidenceId = evidenceIds[i];
            uint256 packageId = packageIds[i];
            StoredEvidenceRecord storage evidence = evidenceRecords[evidenceId];
            uint256 recPackageId = evidence.packageId;
            uint256 disclosurePolicyId = evidence.disclosurePolicyId;
            if (
                recPackageId == 0 || recPackageId != packageId || evidence.status != AVACoreTypes.EvidenceStatus.Active
                    || evidence.isCorrection
            ) revert AVACoreTypes.InvalidState(evidenceId);
            if (packageId != lastPackageId) {
                lastPolicy = _cachedEvidencePolicy(policyCache, packageId, lastPackageId, lastPolicy, len);
                PackageScope storage scope = packageScopes[packageId];
                lastAppId = scope.appId;
                lastWorkflowKey = scope.workflowKey;
                lastDefaultTypeHash = scope.defaultEvidenceTypeHash;
                lastSecondTypeHash = scope.secondEvidenceTypeHash;
                lastDefaultSubjectId = scope.defaultSubjectId;
                lastPackageId = packageId;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x04), lastAppId)
                    mstore(add(callData, 0x24), lastWorkflowKey)
                    mstore(add(callData, 0x44), packageId)
                }
            }
            bytes32 subjectId = evidence.usesDefaultSubject ? lastDefaultSubjectId : evidence.subjectId;
            uint8 typeSlot = evidence.defaultTypeSlot;
            bytes32 evTypeHash =
                typeSlot == 1 ? lastDefaultTypeHash : (typeSlot == 2 ? lastSecondTypeHash : evidence.evidenceTypeHash);
            bool ok;
            assembly ("memory-safe") {
                mstore(add(callData, 0x104), subjectId)
                mstore(add(callData, 0x124), evidenceId)
                mstore(add(callData, 0x144), evTypeHash)
                mstore(add(callData, 0x164), disclosurePolicyId)
                ok := staticcall(gas(), lastPolicy, callData, 0x1e4, 0, 0)
            }
            if (!ok) _revertUnlessUnavailable(evidenceId, false);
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
            if iszero(len) { return(outPtr, 0x40) }
            mstore(0x40, add(outPtr, outSize))
            calldatacopy(outData, calldatasize(), dataBytes)
        }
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
        bool customScopeDirty;
        bytes memory callBuf = _initEvidenceUseCallBuf();
        uint256 callData;
        assembly ("memory-safe") {
            callData := add(callBuf, 0x20)
        }
        for (uint256 i; i < len;) {
            // Fast-path inner assembly loop when package, active default subject, and default type are already warmed.
            if (
                lastPackageId != 0 && lastSubjectActive && !customScopeDirty && lastDefaultSubjectId == lastSubjectId
                    && lastDefaultTypeHash == bufTypeHash
            ) {
                uint256 fastExpected =
                    lastPackageId | 0x0000010100000001000000000000000000000000000000000000000000000000;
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
                        if iszero(
                            eq(
                                and(
                                    packed,
                                    0x0000ffffff0000ff000000000000000000000000000000000000ffffffffffff
                                ),
                                fastExpected
                            )
                        ) { break }
                        mstore(add(callData, 0x124), evidenceId)
                        mstore(add(callData, 0x164), and(shr(48, packed), 0xffffffffffff))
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
            uint256 recPackageId = packed & 0xffffffffffff;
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
                lastSecondTypeHash = scope.secondEvidenceTypeHash;
                lastDefaultSubjectId = scope.defaultSubjectId;
                lastPackageId = packageId;
                customScopeDirty = false;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x04), lastAppId)
                    mstore(add(callData, 0x24), lastWorkflowKey)
                    mstore(add(callData, 0x44), packageId)
                }
            }
            if (((packed >> 192) & 0xff) != uint256(AVACoreTypes.EvidenceStatus.Active)) {
                unchecked {
                    ++i;
                }
                continue;
            }
            bytes32 subjectId;
            if (((packed >> 232) & 0xff) != 0) {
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
            uint256 typeSlot = (packed >> 224) & 0xff;
            bytes32 evidenceTypeHash;
            if (typeSlot == 1) {
                evidenceTypeHash = lastDefaultTypeHash;
            } else if (typeSlot == 2) {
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
            if (((packed >> 216) & 0xff) != 0) {
                PackageScope storage custom = customEvidenceScopes[evidenceId];
                bytes32 cApp = custom.appId;
                bytes32 cWf = custom.workflowKey;
                customScopeDirty = true;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x04), cApp)
                    mstore(add(callData, 0x24), cWf)
                }
            } else if (customScopeDirty) {
                customScopeDirty = false;
                assembly ("memory-safe") {
                    mstore(add(callData, 0x04), lastAppId)
                    mstore(add(callData, 0x24), lastWorkflowKey)
                }
            }
            bool ok;
            assembly ("memory-safe") {
                mstore(add(callData, 0x124), evidenceId)
                mstore(add(callData, 0x164), and(shr(48, packed), 0xffffffffffff))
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
                _revertUnlessUnavailable(evidenceId, true);
            }
            unchecked {
                ++i;
            }
        }
        assembly ("memory-safe") {
            return(outPtr, outSize)
        }
    }

    function _initEvidenceUseCallBuf() private pure returns (bytes memory callBuf) {
        callBuf = new bytes(0x1e4);
        bytes4 sel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 actionKey = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let data := add(callBuf, 0x20)
            mstore(data, sel)
            mstore(add(data, 0x64), actionKey)
            mstore(add(data, 0x184), activeStatus)
        }
    }

    function _revertUnlessUnavailable(uint256 evidenceId, bool catchUnavailable) private pure {
        bytes4 unavailSel = AVACoreTypes.EvidenceUnavailable.selector;
        assembly ("memory-safe") {
            let rsize := returndatasize()
            let matched := 0
            if and(catchUnavailable, eq(rsize, 0x24)) {
                returndatacopy(0x00, 0, 0x24)
                if and(
                    eq(and(mload(0x00), shl(224, 0xffffffff)), unavailSel),
                    eq(mload(0x04), evidenceId)
                ) {
                    matched := 1
                }
            }
            if iszero(matched) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
        }
    }

    function _isSubjectActive(bytes32 subjectId) private view returns (bool active) {
        address registry = address(IDENTITY_REGISTRY);
        bytes4 sel = AVAIdentityRegistry.getSubjectContext.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), subjectId)
            if iszero(staticcall(gas(), registry, ptr, 0x24, ptr, 0xa0)) {
                let rsize := returndatasize()
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if iszero(eq(returndatasize(), 0xa0)) { revert(0, 0) }
            active := iszero(iszero(mload(add(ptr, 0x80))))
        }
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
        uint256[] memory cachedPackages = cache.packages;
        address[] memory cachedPolicies = cache.policies;
        uint256 cacheCount = cache.count;
        if (cachedPackages.length == 0) {
            cachedPackages = new uint256[](len);
            cachedPolicies = new address[](len);
            cachedPackages[0] = lastPackageId;
            cachedPolicies[0] = lastPolicy;
            cache.packages = cachedPackages;
            cache.policies = cachedPolicies;
            cacheCount = 1;
        } else {
            for (uint256 j; j < cacheCount;) {
                if (cachedPackages[j] == packageId) return cachedPolicies[j];
                unchecked {
                    ++j;
                }
            }
        }
        policy = _verifiedEvidencePolicy(packageId);
        cachedPackages[cacheCount] = packageId;
        cachedPolicies[cacheCount] = policy;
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
        bytes4 evUseSel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 reqAction = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, calldatasize(), 0x1e4)
            mstore(ptr, evUseSel)
            mstore(add(ptr, 0x04), appId)
            mstore(add(ptr, 0x24), workflowKey)
            mstore(add(ptr, 0x44), packageId)
            mstore(add(ptr, 0x64), reqAction)
            mstore(add(ptr, 0x104), subjectId)
            mstore(add(ptr, 0x124), evidenceId)
            mstore(add(ptr, 0x144), evidenceTypeHash)
            mstore(add(ptr, 0x164), disclosurePolicyId)
            mstore(add(ptr, 0x184), activeStatus)
            available := staticcall(gas(), policy, ptr, 0x1e4, 0, 0)
        }
        if (!available) {
            _revertUnlessUnavailable(evidenceId, catchUnavailable);
        }
    }

    function _usableEvidence(uint256 evidenceId, uint256 packageId)
        private
        view
        returns (StoredEvidenceRecord storage evidence, bytes32 appId, bytes32 workflowKey, bytes32 subjectId)
    {
        evidence = evidenceRecords[evidenceId];
        if (
            evidence.packageId == 0 || evidence.packageId != packageId
                || evidence.status != AVACoreTypes.EvidenceStatus.Active
        ) revert AVACoreTypes.InvalidState(evidenceId);
        address policy = _verifiedEvidencePolicy(packageId);
        bytes32 evidenceTypeHash;
        (appId, workflowKey, evidenceTypeHash, subjectId) = _evidenceScopeTypeAndSubject(evidenceId, evidence);
        _callEvidenceUse(
            policy,
            appId,
            workflowKey,
            packageId,
            subjectId,
            evidenceId,
            evidenceTypeHash,
            evidence.disclosurePolicyId,
            false
        );
    }

    function _evidenceScopeTypeAndSubject(uint256 evidenceId, StoredEvidenceRecord storage evidence)
        private
        view
        returns (bytes32 appId, bytes32 workflowKey, bytes32 evidenceTypeHash, bytes32 subjectId)
    {
        PackageScope storage scope =
            evidence.hasCustomScope ? customEvidenceScopes[evidenceId] : packageScopes[evidence.packageId];
        appId = scope.appId;
        workflowKey = scope.workflowKey;
        uint8 typeSlot = evidence.defaultTypeSlot;
        evidenceTypeHash = typeSlot == 1
            ? scope.defaultEvidenceTypeHash
            : (typeSlot == 2 ? scope.secondEvidenceTypeHash : evidence.evidenceTypeHash);
        subjectId = evidence.usesDefaultSubject ? scope.defaultSubjectId : evidence.subjectId;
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
        (appId, workflowKey,, subjectId) = _evidenceScopeTypeAndSubject(evidenceId, evidence);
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
        bytes32 evidenceAppId,
        bytes32 evidenceWorkflowKey,
        bytes32 evidenceTypeHash,
        bytes32 evidenceSubjectId,
        uint256 replacementEvidenceId
    ) private view {
        if (replacementEvidenceId == evidenceId) revert AVACoreTypes.InvalidState(replacementEvidenceId);
        StoredEvidenceRecord storage replacement = evidenceRecords[replacementEvidenceId];
        if (
            replacement.packageId == 0 || replacement.status != AVACoreTypes.EvidenceStatus.Active
                || replacement.packageId != evidence.packageId
                || replacement.disclosurePolicyId != evidence.disclosurePolicyId
                || replacement.isCorrection != evidence.isCorrection || _isReviewEvidence(evidenceId, evidence)
                || _isReviewEvidence(replacementEvidenceId, replacement)
        ) {
            revert AVACoreTypes.InvalidState(replacementEvidenceId);
        }
        (bytes32 replAppId, bytes32 replWorkflowKey, bytes32 replTypeHash, bytes32 replSubjectId) =
            _evidenceScopeTypeAndSubject(replacementEvidenceId, replacement);
        if (
            replAppId != evidenceAppId || replWorkflowKey != evidenceWorkflowKey || replTypeHash != evidenceTypeHash
                || replSubjectId != evidenceSubjectId
        ) {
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
