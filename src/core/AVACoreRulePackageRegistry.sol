// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IAVARuleGovernance} from "./interfaces/IAVARuleGovernance.sol";

import {AVAApplicationRegistry} from "../AVAApplicationRegistry.sol";
import {IAVAApplicationModule} from "../interfaces/IAVAApplicationModule.sol";
import {IRuleModuleIdentity} from "../interfaces/IRuleModuleIdentity.sol";
import {AVAAuthorityMatrix} from "./AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "./AVACapabilityKeys.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";

contract AVACoreRulePackageRegistry {
    uint256 public constant MAX_CAPABILITIES_PER_PACKAGE = 64;
    bytes32 private constant MODULE_IDENTITY_FINGERPRINT_DOMAIN =
        keccak256("ava.core.rule-package.unique-module-fingerprint.v1");
    bytes32 private constant EXECUTION_APPROVAL_CAPABILITY = keccak256("ava.extension.request.execution-approval.v1");
    bytes private constant CANONICAL_CAPABILITY_KEYS =
        hex"02dcdbf8899b0ff1201be96580cd2e73a957cdcf3ff4c3969cc518363d67a3d5" // 1: STANDING_COMPUTATION
        hex"03a055ef813b03efbf29ba7a74cfdc1156c3ccb6b84dd9ce134c96739dbfd9bc" // 2: STANDING_ZK_CREDENTIAL
        hex"18bfb3f6b018275635547f82a50e12c27793d0b831993907fcf8480ff9a1f773" // 3: SETTLEMENT_RECEIPT
        hex"1a00e3d65476d48482246cd26dd70a6dc7177f7bc5caa8296d6b74a9b6c1e746" // 4: STANDING
        hex"21762cbf3a499189f3c5162f59340dedd23f0ccb2a94eef0a72fb85bc274d733" // 5: ALLOCATION
        hex"240c72cda9932aee39eb64093b88116f2a1eae84392dbb4fd8d166a2d3cd38f7" // 6: CONSEQUENCE
        hex"287538de0b9ef2f09de1b0221b4e916f44927ada38bea5ea5bcb0cf48f7066a1" // 7: EVIDENCE_POLICY
        hex"2d29dca02ab80183532ac959b9718dd4a49b08c22ae3ff8a641be0719e4b2a92" // 8: PRIVACY_PROOF
        hex"2fc202922a4e5201a1a638fc2615d4d659ad55c827df1f20e5bba26ceafac18e" // 9: PENALTY
        hex"3080410a09e319634843ea3a5b1b31a1c5eb49ea130df69c3bce4b1f0f950b30" // 10: TRANSITION_RULE
        hex"30a0eeb4742f15b5b5f45009279a9e2d821364ce05d76c1d7277a4f88fd1fbef" // 11: PRIORITY
        hex"439d82972e86780694ea9474e5a5a96e0d8f017c1f99ac69fe680b5955ef79a6" // 12: EVIDENCE_LIFECYCLE
        hex"5033a06bf072eb0926c921f1ab235edd0bbba27c3c5dc2fb919511b199e9d668" // 13: VERIFICATION
        hex"57165c042ea2a4b819b648c43d1dd77ebcf6a804b5c4b22f003dbce0706e8686" // 14: ATTRIBUTION
        hex"581ff73fd1e822c200eb677c9b997fc5b01ab13b583a50fd2e5b520fb815b322" // 15: ANTI_ABUSE
        hex"714b9cbe34eaba2967daca89ca34ca54179b0bb2ec09465b4fb5d82e8319c7a3" // 16: AUDIT_RECEIPT
        hex"725d31a4129eb080818977702039b3a10cf51b3e25714ea17fae3f5a51815fbc" // 17: DISCLOSURE_RECEIPT
        hex"8004a59876e5635381759b452765514bfabb7bb18fee464aa3387a2103b56deb" // 18: STANDING_PROVENANCE
        hex"81413cfdc134a5e04821c38376b13a8bf50340858ba610d1f9c2b6e2d0b74502" // 19: RESTORATION
        hex"8753f86d8cff7abf3dcbe00a1410171a195d8ce0886799df9e4cf2d36350bd17" // 20: PACKAGE_LIFECYCLE
        hex"877cdb5b1a42a65ea0374b2f3160a6d2b9e3c5d63593c2a30ef2e0ab937aae8c" // 21: CHALLENGE_POLICY
        hex"8b3c2c2c7d9f304f2ed8a3ace2558372eec29f7cb5b7a40affae079789f4cac5" // 22: FIELD_POLICY
        hex"95e4b8753f6b69347274501e13b807e762951f4ca6da5cec65d7845dc0597436" // 23: AUTHORITY_POLICY
        hex"9ec8140760357b3c4576e89fd666877c499a4a1f9da90a6c608f5260190ef961" // 24: REWARD
        hex"ae3e6ec1b52b95cde954fcf7e58e93d5a0c33ad7bcdeae33f71bf8d132899186" // 25: AUTHORITY_APPROVAL
        hex"c520532d73366e19d7886282698641abd413c6fecc23e65c09c48635d4302b60" // 26: STANDING_CREDENTIAL
        hex"e1b43fabb41e83dfe991e8719b935e0a83136883eff162fe3576b4fb5052800f" // 27: DISCLOSURE_POLICY
        hex"e551711221e1e0a130551e51f05db7a9c779330ed7e74bcd997ac45425ed9462" // 28: EXTERNAL_OPERATION
        hex"e9aecaf3c1b45424084a09b76b41fe75aa712fa926489247250330fa64dbc4f4" // 29: DECISION_SET
        hex"ecf22fe6c8237f14b8a04927edb78bb2ddbb8fc991dfc6e94098c4029badf4ff" // 30: APPLICATION
        hex"f784a315d3c86c2811836d0eb7e74118c5d2466cde03727988a58599a3fa7008" // 31: EXECUTION_APPROVAL_CAPABILITY
        hex"f9e16b634fd4e9cf3e40dfd9259370ec50ece5a42849d29e7c025168a713d180" // 32: PROCEDURE_REVIEW
        hex"fadf823fc5163c70657a9f7684f149f20a826a0ad8eba51624b55a4a8edf9b52" // 33: VALUE_EXECUTION
        hex"fb3adf6aa3b8104bafee50a586d48639b4a735e73505f86d1dde03b08717b428" // 34: RULE_REVISION
        hex"fc71747126deb18e747002ec602717bec1e1351108d5ba3aeac2f3b6f8b25049"; // 35: STANDING_ZK_PROOF

    uint256 private constant SHIFT_ALLOCATION = 28;
    uint256 private constant SHIFT_EVIDENCE_POLICY = 42;
    uint256 private constant SHIFT_TRANSITION_RULE = 63;
    uint256 private constant SHIFT_EVIDENCE_LIFECYCLE = 77;
    uint256 private constant SHIFT_VERIFICATION = 84;
    uint256 private constant SHIFT_ATTRIBUTION = 91;
    uint256 private constant SHIFT_ANTI_ABUSE = 98;
    uint256 private constant SHIFT_CHALLENGE_POLICY = 140;
    uint256 private constant SHIFT_FIELD_POLICY = 147;
    uint256 private constant SHIFT_AUTHORITY_POLICY = 154;
    uint256 private constant SHIFT_DISCLOSURE_POLICY = 182;
    uint256 private constant SHIFT_APPLICATION = 203;

    struct ModuleBinding {
        bytes32 capabilityKey;
        IRuleModuleIdentity module;
    }

    struct RulePackage {
        uint256 packageId;
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 modulesHash;
        bytes32 modulesIdentityHash;
        bytes32 modulesIdentityFingerprint;
        uint64 version;
        bytes32 compatibilityKey;
        string uri;
        bytes32 authorityId;
        address registeredBy;
        bool active;
    }

    /// @notice Fixed-size package context for contract-to-contract hot paths.
    /// @dev Full package metadata, including URI and registrar, remains available through getRulePackageById.
    struct VerifiedPackageContext {
        uint256 packageId;
        bytes32 appId;
        bytes32 workflowKey;
        uint64 version;
        bytes32 compatibilityKey;
        bytes32 authorityId;
    }

    /// @notice Fixed-layout module set used by recognised-state formation and transition hot paths.
    /// @dev The generic capability-key reader remains available for application and future extension capabilities.
    struct WorkflowPolicyModules {
        address application;
        address verification;
        address transitionRule;
        address evidencePolicy;
        address evidenceLifecycle;
        address disclosurePolicy;
        address authorityPolicy;
        address fieldPolicy;
        address antiAbusePolicy;
    }

    /// @notice Fixed-layout module set used by challenge policy validation hot paths.
    struct ChallengePolicyModules {
        address challengePolicy;
        address disclosurePolicy;
        address authorityPolicy;
        address antiAbusePolicy;
    }

    struct PackageRegistrationInput {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 authorityId;
        uint64 version;
        bytes32 compatibilityKey;
        string uri;
    }

    struct BindingCommitmentBuffer {
        address[] modules;
        bytes32[] identities;
        bytes32[] capabilities;
        address[] uniqueModules;
        bytes32[] uniqueIdentities;
        uint256 uniqueModuleCount;
    }

    struct BindingCommitments {
        bytes32 modulesHash;
        bytes32 modulesIdentityHash;
        bytes32 modulesIdentityFingerprint;
        uint256 uniqueModuleCount;
        uint256 packedModules;
        address applicationModule;
    }

    struct GovernanceBinding {
        address controller;
        bytes32 identityHash;
        uint256 bootstrapPackageId;
    }
    mapping(bytes32 => GovernanceBinding) private governanceByWorkflow;
    event RuleGovernanceSealed(
        bytes32 indexed appId,
        bytes32 indexed workflowKey,
        address indexed controller,
        uint256 bootstrapPackageId,
        bytes32 identityHash
    );

    struct WorkflowScope {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 compatibilityKey;
    }

    struct StoredRulePackage {
        address registeredBy;
        uint32 version;
        uint48 rootPackageId;
        bool active;
        bool sameAuthorityAsRoot;
        bytes32 modulesIdentityFingerprint;
        bytes32 authorityId;
        string uri;
    }

    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;

    mapping(uint256 => StoredRulePackage) private rulePackages;
    mapping(uint256 => WorkflowScope) private workflowScopes;
    mapping(uint256 => uint256) private canonicalModuleIndicesByPackage;
    mapping(uint256 => uint256) private packedCapabilityKeys0;
    mapping(uint256 => uint256) private packedCapabilityKeys1;
    mapping(uint256 => bytes32[]) private customCapabilityKeysByPackage;
    mapping(uint256 => mapping(bytes32 => IRuleModuleIdentity)) private moduleByPackageCapability;
    mapping(uint256 => IRuleModuleIdentity[]) private uniqueModulesByPackage;
    mapping(uint256 => uint256) private packedUniqueModules;
    mapping(address => uint16) private moduleIdByAddress;
    address[] private moduleById;
    mapping(bytes32 => uint256) private activePackageByApplicationWorkflow;
    uint256 public nextPackageId = 1;

    event RulePackageRegistered(
        uint256 indexed packageId,
        bytes32 indexed appId,
        bytes32 indexed workflowKey,
        bytes32 modulesHash,
        address registeredBy
    );
    event RulePackageIdentityBound(
        uint256 indexed packageId,
        bytes32 modulesIdentityHash,
        uint64 version,
        bytes32 compatibilityKey,
        bytes32 authorityId
    );
    event RulePackageVerificationBound(
        uint256 indexed packageId,
        bytes32 indexed modulesHash,
        bytes32 modulesIdentityFingerprint,
        uint256 uniqueModuleCount
    );
    event RulePackageSuperseded(
        bytes32 indexed appId,
        bytes32 indexed workflowKey,
        uint256 indexed previousPackageId,
        uint256 replacementPackageId,
        address supersededBy
    );
    event RulePackageCapabilityBound(uint256 indexed packageId, bytes32 indexed capabilityKey, address indexed module);

    constructor(AVAApplicationRegistry applicationRegistry_, AVAAuthorityMatrix authorityMatrix_) {
        if (
            !AVACoreTypes.hasContractCode(address(applicationRegistry_))
                || !AVACoreTypes.hasContractCode(address(authorityMatrix_))
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (address(authorityMatrix_.APPLICATION_REGISTRY()) != address(applicationRegistry_)) {
            revert AVACoreTypes.InvalidState(0);
        }
        APPLICATION_REGISTRY = applicationRegistry_;
        AUTHORITY_MATRIX = authorityMatrix_;
    }

    function registerRulePackage(PackageRegistrationInput calldata input, ModuleBinding[] calldata bindings)
        external
        returns (uint256 packageId)
    {
        bytes32 workflowPointerKey = _workflowKey(input.appId, input.workflowKey);
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.roleKey == bytes32(0)
                || input.authorityId == bytes32(0) || input.version != 1 || input.compatibilityKey == bytes32(0)
                || activePackageByApplicationWorkflow[workflowPointerKey] != 0
        ) {
            revert AVACoreTypes.InvalidState(0);
        }
        _requireRegistrar(input.appId, input.roleKey, input.authorityId);
        BindingCommitmentBuffer memory emptyPrecomputed;
        packageId = _storePackage(input, bindings, 0, emptyPrecomputed);
        activePackageByApplicationWorkflow[workflowPointerKey] = packageId;
    }

    function supersedeRulePackage(
        PackageRegistrationInput calldata input,
        uint256 previousPackageId,
        ModuleBinding[] calldata bindings
    ) external returns (uint256 packageId) {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.roleKey == bytes32(0)
                || input.authorityId == bytes32(0) || previousPackageId == 0
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        bytes32 pointerKey = _workflowKey(input.appId, input.workflowKey);
        GovernanceBinding storage governance = governanceByWorkflow[pointerKey];
        address controller = governance.controller;
        BindingCommitmentBuffer memory precomputed;
        if (controller == address(0)) {
            _requireRegistrar(input.appId, input.roleKey, input.authorityId);
        } else {
            if (
                msg.sender != controller
                    || IAVARuleGovernance(msg.sender).moduleIdentityHash() != governance.identityHash
            ) {
                revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_REGISTER_RULE_PACKAGE);
            }
            precomputed = _collectModuleIdentities(bindings);
            IAVARuleGovernance(msg.sender)
                .validateRuleRevision(_hashRevisionCommitment(input, previousPackageId, bindings, precomputed.identities));
        }
        if (activePackageByApplicationWorkflow[pointerKey] != previousPackageId) {
            revert AVACoreTypes.InvalidState(previousPackageId);
        }
        (StoredRulePackage storage previous, uint256 prevRootId,,,) = _verifyPackageCore(previousPackageId);
        if (
            input.version != uint64(previous.version) + 1
                || input.compatibilityKey != workflowScopes[prevRootId].compatibilityKey
        ) {
            revert AVACoreTypes.InvalidState(previousPackageId);
        }
        packageId = _storePackage(input, bindings, prevRootId, precomputed);
        activePackageByApplicationWorkflow[pointerKey] = packageId;
        emit RulePackageSuperseded(input.appId, input.workflowKey, previousPackageId, packageId, msg.sender);
    }

    /// @notice One-way enrollment of an explicitly accepted bootstrap. Administrators cannot unseal or replace it.
    function sealGovernance(
        bytes32 appId,
        bytes32 workflowKey,
        uint256 expectedPackageId,
        IAVARuleGovernance controller
    ) external {
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        bytes32 key = _workflowKey(appId, workflowKey);
        if (
            governanceByWorkflow[key].controller != address(0) || !AVACoreTypes.hasContractCode(address(controller))
                || controller.RULE_PACKAGE_REGISTRY() != address(this)
                || getActivePackageId(appId, workflowKey) != expectedPackageId
        ) revert AVACoreTypes.InvalidState(expectedPackageId);
        // Verify the actual bootstrap package as well as the controller's immutable code/config identity.
        _verifyPackageCore(expectedPackageId);
        controller.validateGovernanceEnrollment(appId, workflowKey, expectedPackageId);
        bytes32 identity = controller.moduleIdentityHash();
        if (identity == bytes32(0)) revert AVACoreTypes.EmptyValue();
        governanceByWorkflow[key] = GovernanceBinding({
            controller: address(controller), identityHash: identity, bootstrapPackageId: expectedPackageId
        });
        emit RuleGovernanceSealed(appId, workflowKey, address(controller), expectedPackageId, identity);
    }

    function governanceController(bytes32 appId, bytes32 workflowKey) external view returns (address) {
        return governanceByWorkflow[_workflowKey(appId, workflowKey)].controller;
    }

    function getGovernanceBinding(bytes32 appId, bytes32 workflowKey) external view returns (GovernanceBinding memory) {
        return governanceByWorkflow[_workflowKey(appId, workflowKey)];
    }

    /// @notice Exact prospective metadata, ordered module addresses and their current identities.
    function revisionCommitment(
        PackageRegistrationInput calldata input,
        uint256 previousPackageId,
        ModuleBinding[] calldata bindings
    ) public view returns (bytes32) {
        BindingCommitmentBuffer memory collected = _collectModuleIdentities(bindings);
        return _hashRevisionCommitment(input, previousPackageId, bindings, collected.identities);
    }

    function _collectModuleIdentities(ModuleBinding[] calldata bindings)
        private
        view
        returns (BindingCommitmentBuffer memory collected)
    {
        uint256 len = bindings.length;
        bytes32[] memory identities = new bytes32[](len);
        address[] memory uniqueModules = new address[](len);
        bytes32[] memory uniqueIdentities = new bytes32[](len);
        uint256 uniqueCount;
        for (uint256 i; i < len;) {
            IRuleModuleIdentity module = bindings[i].module;
            address moduleAddr = address(module);
            uint256 uniqueIndex = _findModule(uniqueModules, uniqueCount, moduleAddr);
            if (uniqueIndex == type(uint256).max) {
                bytes32 identity = module.moduleIdentityHash();
                identities[i] = identity;
                uniqueModules[uniqueCount] = moduleAddr;
                uniqueIdentities[uniqueCount] = identity;
                unchecked {
                    ++uniqueCount;
                }
            } else {
                identities[i] = uniqueIdentities[uniqueIndex];
            }
            unchecked {
                ++i;
            }
        }
        collected.identities = identities;
        collected.uniqueModules = uniqueModules;
        collected.uniqueIdentities = uniqueIdentities;
        collected.uniqueModuleCount = uniqueCount;
    }

    function _hashRevisionCommitment(
        PackageRegistrationInput calldata input,
        uint256 previousPackageId,
        ModuleBinding[] calldata bindings,
        bytes32[] memory identities
    ) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("ava.rule-revision.v1"),
                block.chainid,
                address(this),
                input,
                previousPackageId,
                bindings,
                identities
            )
        );
    }

    function getRulePackage(bytes32 appId, bytes32 workflowKey) external view returns (RulePackage memory) {
        return getRulePackageById(getActivePackageId(appId, workflowKey));
    }

    function getRulePackageById(uint256 packageId) public view returns (RulePackage memory rulePackage) {
        (
            StoredRulePackage storage stored,
            uint256 rootId,
            ,
            uint256 packedModules,
            uint256 modulesPtr,
            uint256 identitiesPtr,
            uint256 uniqueLen
        ) = _verifyPackage(packageId);
        rulePackage = _toRulePackage(packageId, stored, rootId, packedModules, modulesPtr, identitiesPtr, uniqueLen);
    }

    function getActivePackageId(bytes32 appId, bytes32 workflowKey) public view returns (uint256 packageId) {
        packageId = activePackageByApplicationWorkflow[_workflowKey(appId, workflowKey)];
        if (packageId == 0) revert AVACoreTypes.UnknownReference(uint256(workflowKey));
    }

    /// @notice Returns the immutable application and workflow scope for a registered package without calling modules.
    function getPackageScope(uint256 packageId) external view returns (bytes32 appId, bytes32 workflowKey) {
        if (packageId == 0 || packageId >= nextPackageId) revert AVACoreTypes.UnknownReference(packageId);
        WorkflowScope storage scope = workflowScopes[rulePackages[packageId].rootPackageId];
        return (scope.appId, scope.workflowKey);
    }

    /// @notice Returns true iff a registered package has verified module-identity or application-ID drift.
    /// @dev Unknown packages revert `UnknownReference(packageId)`. A failed module call bubbles its
    ///      revert data, and a successful call returning fewer than 32 bytes causes an empty revert;
    ///      neither failure establishes verified drift.
    function hasVerifiedPackageDrift(uint256 packageId) external view returns (bool drifted) {
        _verifyPackageCore(packageId);
        return false;
    }

    function getModule(uint256 packageId, bytes32 capabilityKey) external view returns (address module) {
        (,,, uint256 packedModules, uint256 modulesPtr) = _verifyPackageCore(packageId);
        module = _resolveModulePtr(packageId, packedModules, modulesPtr, capabilityKey);
        if (module == address(0)) revert AVACoreTypes.UnknownReference(packageId);
    }

    function getOptionalModule(uint256 packageId, bytes32 capabilityKey) external view returns (address module) {
        (,,, uint256 packedModules, uint256 modulesPtr) = _verifyPackageCore(packageId);
        module = _resolveModulePtr(packageId, packedModules, modulesPtr, capabilityKey);
    }

    /// @notice Returns a caller-selected module set after one complete package identity check.
    /// @dev Missing optional capabilities are returned as address(0); required-profile checks happen at registration.
    function getVerifiedModules(uint256 packageId, bytes32[] calldata capabilityKeys)
        external
        view
        returns (RulePackage memory rulePackage, address[] memory modules)
    {
        (
            StoredRulePackage storage stored,
            uint256 rootId,
            ,
            uint256 packedModules,
            uint256 modulesPtr,
            uint256 identitiesPtr,
            uint256 uniqueLen
        ) = _verifyPackage(packageId);
        rulePackage = _toRulePackage(packageId, stored, rootId, packedModules, modulesPtr, identitiesPtr, uniqueLen);
        uint256 capLen = capabilityKeys.length;
        modules = new address[](capLen);
        for (uint256 i; i < capLen;) {
            modules[i] = _resolveModulePtr(packageId, packedModules, modulesPtr, capabilityKeys[i]);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Returns fixed-size package context and caller-selected modules after one complete identity check.
    function getVerifiedModulesCompact(uint256 packageId, bytes32[] calldata capabilityKeys)
        external
        view
        returns (VerifiedPackageContext memory context, address[] memory modules)
    {
        assembly ("memory-safe") {
            if iszero(1) {
                pop(context)
                pop(modules)
            }
        }
        (
            StoredRulePackage storage stored,
            uint256 rootId,
            bytes32 appId,
            uint256 packedModules,
            uint256 modulesPtr
        ) = _verifyPackageCore(packageId);
        _returnCompactModules(packageId, stored, rootId, appId, packedModules, modulesPtr, capabilityKeys);
    }

    /// @notice Returns fixed-size package context after one complete identity check.
    function getVerifiedPackageContext(uint256 packageId)
        external
        view
        returns (VerifiedPackageContext memory context)
    {
        assembly ("memory-safe") {
            if iszero(1) { pop(context) }
        }
        _returnVerifiedPackageContext(packageId);
    }

    /// @notice Returns fixed-size package context and registrar after one complete identity check.
    function getVerifiedPackageContextWithRegistrar(uint256 packageId)
        external
        view
        returns (VerifiedPackageContext memory context, address registeredBy)
    {
        assembly ("memory-safe") {
            if iszero(1) {
                pop(context)
                pop(registeredBy)
            }
        }
        _returnVerifiedPackageContext(packageId);
    }

    function _returnVerifiedPackageContext(uint256 packageId) private view {
        (StoredRulePackage storage stored, uint256 rootId, bytes32 appId,,) = _verifyPackageCore(packageId);
        uint256 out = _writeVerifiedContext(packageId, stored, rootId, appId);
        address registeredBy = stored.registeredBy;
        bool withRegistrar = msg.sig == this.getVerifiedPackageContextWithRegistrar.selector;
        assembly ("memory-safe") {
            if withRegistrar {
                mstore(add(out, 0xc0), registeredBy)
                return(out, 0xe0)
            }
            return(out, 0xc0)
        }
    }

    function _writeVerifiedContext(
        uint256 packageId,
        StoredRulePackage storage stored,
        uint256 rootId,
        bytes32 appId
    ) private view returns (uint256 out) {
        WorkflowScope storage scope = workflowScopes[rootId];
        bytes32 workflowKey = scope.workflowKey;
        uint64 version = stored.version;
        bytes32 compatibilityKey = scope.compatibilityKey;
        bytes32 authorityId = _resolveAuthorityId(stored, rootId);
        assembly ("memory-safe") {
            out := mload(0x40)
            mstore(out, packageId)
            mstore(add(out, 0x20), appId)
            mstore(add(out, 0x40), workflowKey)
            mstore(add(out, 0x60), version)
            mstore(add(out, 0x80), compatibilityKey)
            mstore(add(out, 0xa0), authorityId)
            mstore(0x40, add(out, 0xc0))
        }
    }

    /// @notice Returns the canonical recognised-state policy layout after one complete package identity check.
    function getVerifiedWorkflowPolicyModules(uint256 packageId)
        external
        view
        returns (VerifiedPackageContext memory context, WorkflowPolicyModules memory modules)
    {
        (
            StoredRulePackage storage stored,
            uint256 rootId,
            bytes32 appId,
            uint256 packedModules,
            uint256 modulesPtr
        ) = _verifyPackageCore(packageId);
        uint256 out = _writeVerifiedContext(packageId, stored, rootId, appId);
        assembly ("memory-safe") {
            if iszero(1) {
                pop(context)
                pop(modules)
            }
            // Required core profile capabilities are guaranteed non-zero; optional ones check idx.
            mstore(add(out, 0xc0), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_APPLICATION, packedModules), 0x7f), 1)))))
            mstore(add(out, 0xe0), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_VERIFICATION, packedModules), 0x7f), 1)))))
            mstore(add(out, 0x100), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_TRANSITION_RULE, packedModules), 0x7f), 1)))))
            mstore(add(out, 0x120), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_EVIDENCE_POLICY, packedModules), 0x7f), 1)))))
            mstore(add(out, 0x140), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_EVIDENCE_LIFECYCLE, packedModules), 0x7f), 1)))))
            mstore(add(out, 0x160), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_DISCLOSURE_POLICY, packedModules), 0x7f), 1)))))
            mstore(add(out, 0x180), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_AUTHORITY_POLICY, packedModules), 0x7f), 1)))))
            let idx := and(shr(SHIFT_FIELD_POLICY, packedModules), 0x7f)
            let val := 0
            if idx { val := mload(add(modulesPtr, shl(5, sub(idx, 1)))) }
            mstore(add(out, 0x1a0), val)
            idx := and(shr(SHIFT_ANTI_ABUSE, packedModules), 0x7f)
            val := 0
            if idx { val := mload(add(modulesPtr, shl(5, sub(idx, 1)))) }
            mstore(add(out, 0x1c0), val)
            return(out, 0x1e0)
        }
    }

    /// @notice Returns the canonical challenge policy layout after one complete package identity check.
    function getVerifiedChallengePolicyModules(uint256 packageId)
        external
        view
        returns (VerifiedPackageContext memory context, ChallengePolicyModules memory modules)
    {
        (
            StoredRulePackage storage stored,
            uint256 rootId,
            bytes32 appId,
            uint256 packedModules,
            uint256 modulesPtr
        ) = _verifyPackageCore(packageId);
        uint256 out = _writeVerifiedContext(packageId, stored, rootId, appId);
        assembly ("memory-safe") {
            if iszero(1) {
                pop(context)
                pop(modules)
            }
            let idx := and(shr(SHIFT_CHALLENGE_POLICY, packedModules), 0x7f)
            let val := 0
            if idx { val := mload(add(modulesPtr, shl(5, sub(idx, 1)))) }
            mstore(add(out, 0xc0), val)
            mstore(add(out, 0xe0), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_DISCLOSURE_POLICY, packedModules), 0x7f), 1)))))
            mstore(add(out, 0x100), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_AUTHORITY_POLICY, packedModules), 0x7f), 1)))))
            idx := and(shr(SHIFT_ANTI_ABUSE, packedModules), 0x7f)
            val := 0
            if idx { val := mload(add(modulesPtr, shl(5, sub(idx, 1)))) }
            mstore(add(out, 0x120), val)
            return(out, 0x140)
        }
    }

    /// @notice Resolves modules only when the expected package is the active package for the application workflow.
    function getActiveVerifiedModulesCompact(
        bytes32 appId,
        bytes32 workflowKey,
        uint256 expectedPackageId,
        bytes32[] calldata capabilityKeys
    ) external view returns (VerifiedPackageContext memory context, address[] memory modules) {
        assembly ("memory-safe") {
            if iszero(1) {
                pop(context)
                pop(modules)
            }
        }
        if (activePackageByApplicationWorkflow[_workflowKey(appId, workflowKey)] != expectedPackageId) {
            revert AVACoreTypes.InvalidState(expectedPackageId);
        }
        (
            StoredRulePackage storage stored,
            uint256 rootId,
            bytes32 verifiedAppId,
            uint256 packedModules,
            uint256 modulesPtr
        ) = _verifyPackageCore(expectedPackageId);
        _returnCompactModules(expectedPackageId, stored, rootId, verifiedAppId, packedModules, modulesPtr, capabilityKeys);
    }

    /// @notice Resolves the fixed ordinary evidence registration modules for the active verified package.
    function getActiveVerifiedEvidenceModules(bytes32 appId, bytes32 workflowKey, uint256 expectedPackageId)
        external
        view
        returns (address application, address evidencePolicy, address disclosurePolicy)
    {
        if (activePackageByApplicationWorkflow[_workflowKey(appId, workflowKey)] != expectedPackageId) {
            revert AVACoreTypes.InvalidState(expectedPackageId);
        }
        (,,, uint256 packedModules, uint256 modulesPtr) = _verifyPackageCore(expectedPackageId);
        assembly ("memory-safe") {
            application := mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_APPLICATION, packedModules), 0x7f), 1))))
            evidencePolicy := mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_EVIDENCE_POLICY, packedModules), 0x7f), 1))))
            disclosurePolicy := mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_DISCLOSURE_POLICY, packedModules), 0x7f), 1))))
        }
    }

    /// @notice Resolves fixed-size package context and governed-object registration modules for the active verified package.
    function getActiveVerifiedObjectModules(bytes32 appId, bytes32 workflowKey, uint256 expectedPackageId)
        external
        view
        returns (
            VerifiedPackageContext memory context,
            address application,
            address attribution,
            address fieldPolicy,
            address antiAbusePolicy,
            address evidencePolicy
        )
    {
        if (activePackageByApplicationWorkflow[_workflowKey(appId, workflowKey)] != expectedPackageId) {
            revert AVACoreTypes.InvalidState(expectedPackageId);
        }
        (
            StoredRulePackage storage stored,
            uint256 rootId,
            bytes32 verifiedAppId,
            uint256 packedModules,
            uint256 modulesPtr
        ) = _verifyPackageCore(expectedPackageId);
        uint256 out = _writeVerifiedContext(expectedPackageId, stored, rootId, verifiedAppId);
        assembly ("memory-safe") {
            if iszero(1) {
                pop(context)
                pop(application)
                pop(attribution)
                pop(fieldPolicy)
                pop(antiAbusePolicy)
                pop(evidencePolicy)
            }
            mstore(add(out, 0xc0), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_APPLICATION, packedModules), 0x7f), 1)))))
            mstore(add(out, 0xe0), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_ATTRIBUTION, packedModules), 0x7f), 1)))))
            let idx := and(shr(SHIFT_FIELD_POLICY, packedModules), 0x7f)
            let val := 0
            if idx { val := mload(add(modulesPtr, shl(5, sub(idx, 1)))) }
            mstore(add(out, 0x100), val)
            idx := and(shr(SHIFT_ANTI_ABUSE, packedModules), 0x7f)
            val := 0
            if idx { val := mload(add(modulesPtr, shl(5, sub(idx, 1)))) }
            mstore(add(out, 0x120), val)
            mstore(add(out, 0x140), mload(add(modulesPtr, shl(5, sub(and(shr(SHIFT_EVIDENCE_POLICY, packedModules), 0x7f), 1)))))
            return(out, 0x160)
        }
    }

    function getCapabilityKeys(uint256 packageId) external view returns (bytes32[] memory keys) {
        _verifyPackageCore(packageId);
        return _decodeCapabilityKeys(packageId);
    }

    function _decodeCapabilityKeys(uint256 packageId) private view returns (bytes32[] memory keys) {
        uint256 packed0 = packedCapabilityKeys0[packageId];
        uint256 len = packed0 & 0x7f;
        keys = new bytes32[](len);
        uint256 packed1 = len > 41 ? packedCapabilityKeys1[packageId] : 0;
        bytes32[] storage customKeys = customCapabilityKeysByPackage[packageId];
        bytes memory capTable = CANONICAL_CAPABILITY_KEYS;
        uint256 customIdx;
        for (uint256 i; i < len;) {
            uint256 tag = i < 41 ? ((packed0 >> (7 + i * 6)) & 0x3f) : ((packed1 >> ((i - 41) * 6)) & 0x3f);
            if (tag == 0) {
                keys[i] = customKeys[customIdx];
                unchecked {
                    ++customIdx;
                }
            } else {
                keys[i] = _canonicalCapabilityKeyFromTable(capTable, tag);
            }
            unchecked {
                ++i;
            }
        }
    }

    function _storePackage(
        PackageRegistrationInput calldata input,
        ModuleBinding[] calldata bindings,
        uint256 rootPackageId,
        BindingCommitmentBuffer memory precomputed
    ) private returns (uint256 packageId) {
        APPLICATION_REGISTRY.requireApplicationReference(input.appId);
        if (bindings.length == 0) revert AVACoreTypes.EmptyValue();
        if (bindings.length > MAX_CAPABILITIES_PER_PACKAGE) revert AVACoreTypes.InvalidState(bindings.length);
        packageId = nextPackageId++;
        if (packageId > type(uint48).max || input.version > type(uint32).max) {
            revert AVACoreTypes.InvalidState(packageId);
        }
        BindingCommitments memory commitments = _storeBindings(packageId, bindings, precomputed);
        _requireExecutableCoreProfile(packageId, commitments.packedModules);
        _requireApplicationId(commitments.applicationModule, input.appId, packageId);
        uint256 resolvedRootId;
        bool sameAuthority;
        if (rootPackageId == 0) {
            resolvedRootId = packageId;
            workflowScopes[packageId] = WorkflowScope({
                appId: input.appId,
                workflowKey: input.workflowKey,
                compatibilityKey: input.compatibilityKey
            });
        } else {
            resolvedRootId = rootPackageId;
            sameAuthority = input.authorityId == rulePackages[rootPackageId].authorityId;
        }
        StoredRulePackage storage stored = rulePackages[packageId];
        stored.registeredBy = msg.sender;
        stored.version = uint32(input.version);
        stored.rootPackageId = uint48(resolvedRootId);
        stored.active = true;
        stored.sameAuthorityAsRoot = sameAuthority;
        stored.modulesIdentityFingerprint = commitments.modulesIdentityFingerprint;
        if (!sameAuthority) {
            stored.authorityId = input.authorityId;
        }
        if (bytes(input.uri).length != 0) {
            stored.uri = input.uri;
        }
        emit RulePackageRegistered(packageId, input.appId, input.workflowKey, commitments.modulesHash, msg.sender);
        emit RulePackageIdentityBound(
            packageId, commitments.modulesIdentityHash, input.version, input.compatibilityKey, input.authorityId
        );
        emit RulePackageVerificationBound(
            packageId, commitments.modulesHash, commitments.modulesIdentityFingerprint, commitments.uniqueModuleCount
        );
    }

    function _storeBindings(
        uint256 packageId,
        ModuleBinding[] calldata bindings,
        BindingCommitmentBuffer memory precomputed
    ) private returns (BindingCommitments memory commitments) {
        uint256 len = bindings.length;
        bool hasPrecomputed = precomputed.uniqueModuleCount != 0;
        BindingCommitmentBuffer memory buffer;
        if (hasPrecomputed) {
            buffer = precomputed;
            buffer.modules = new address[](len);
            buffer.capabilities = new bytes32[](len);
        } else {
            buffer = BindingCommitmentBuffer({
                modules: new address[](len),
                identities: new bytes32[](len),
                capabilities: new bytes32[](len),
                uniqueModules: new address[](len),
                uniqueIdentities: new bytes32[](len),
                uniqueModuleCount: 0
            });
        }
        uint256 packedModules;
        uint256 packedKeys0 = len;
        uint256 packedKeys1;
        for (uint256 i; i < len;) {
            bytes32 capabilityKey = bindings[i].capabilityKey;
            IRuleModuleIdentity module = bindings[i].module;
            if (capabilityKey == bytes32(0) || !AVACoreTypes.hasContractCode(address(module))) {
                revert AVACoreTypes.EmptyValue();
            }
            uint256 capId = _canonicalCapabilityId(capabilityKey);
            if (capId != 0) {
                if (((packedModules >> ((capId - 1) * 7)) & 0x7f) != 0) {
                    revert AVACoreTypes.InvalidState(packageId);
                }
                if (i < 41) {
                    packedKeys0 |= capId << (7 + i * 6);
                } else {
                    packedKeys1 |= capId << ((i - 41) * 6);
                }
            } else {
                if (address(moduleByPackageCapability[packageId][capabilityKey]) != address(0)) {
                    revert AVACoreTypes.InvalidState(packageId);
                }
                moduleByPackageCapability[packageId][capabilityKey] = module;
                customCapabilityKeysByPackage[packageId].push(capabilityKey);
            }
            buffer.capabilities[i] = capabilityKey;
            buffer.modules[i] = address(module);
            uint256 uniqueIndex = _findModule(buffer.uniqueModules, buffer.uniqueModuleCount, address(module));
            if (hasPrecomputed) {
                if (buffer.uniqueIdentities[uniqueIndex] == bytes32(0)) revert AVACoreTypes.InvalidState(packageId);
            } else {
                if (uniqueIndex == type(uint256).max) {
                    bytes32 identity = module.moduleIdentityHash();
                    if (identity == bytes32(0)) revert AVACoreTypes.InvalidState(packageId);
                    uniqueIndex = buffer.uniqueModuleCount++;
                    buffer.uniqueModules[uniqueIndex] = address(module);
                    buffer.uniqueIdentities[uniqueIndex] = identity;
                }
                buffer.identities[i] = buffer.uniqueIdentities[uniqueIndex];
            }
            if (capId != 0) {
                packedModules |= (uniqueIndex + 1) << ((capId - 1) * 7);
            }
            emit RulePackageCapabilityBound(packageId, capabilityKey, address(module));
            unchecked {
                ++i;
            }
        }
        _storeUniqueModules(packageId, buffer.uniqueModules, buffer.uniqueModuleCount);
        canonicalModuleIndicesByPackage[packageId] = packedModules;
        packedCapabilityKeys0[packageId] = packedKeys0;
        if (len > 41) {
            packedCapabilityKeys1[packageId] = packedKeys1;
        }
        commitments = BindingCommitments({
            modulesHash: keccak256(abi.encode(buffer.capabilities, buffer.modules)),
            modulesIdentityHash: keccak256(abi.encode(buffer.capabilities, buffer.identities)),
            modulesIdentityFingerprint: _moduleIdentityFingerprint(
                buffer.uniqueModules, buffer.uniqueIdentities, buffer.uniqueModuleCount
            ),
            uniqueModuleCount: buffer.uniqueModuleCount,
            packedModules: packedModules,
            applicationModule: _unpackCanonicalModule(packedModules, buffer.uniqueModules, SHIFT_APPLICATION)
        });
    }

    function _storeUniqueModules(uint256 packageId, address[] memory uniqueModules, uint256 count) private {
        if (count <= 15) {
            uint256 packed = count;
            uint256 tableLen = moduleById.length;
            bool canPack = true;
            for (uint256 i; i < count;) {
                address modAddr = uniqueModules[i];
                uint16 id = moduleIdByAddress[modAddr];
                if (id == 0) {
                    if (tableLen >= type(uint16).max) {
                        canPack = false;
                        break;
                    }
                    moduleById.push(modAddr);
                    unchecked {
                        ++tableLen;
                    }
                    id = uint16(tableLen);
                    moduleIdByAddress[modAddr] = id;
                }
                packed |= uint256(id) << (8 + i * 16);
                unchecked {
                    ++i;
                }
            }
            if (canPack) {
                packedUniqueModules[packageId] = packed;
                return;
            }
        }
        IRuleModuleIdentity[] storage fallbackModules = uniqueModulesByPackage[packageId];
        for (uint256 i; i < count;) {
            fallbackModules.push(IRuleModuleIdentity(uniqueModules[i]));
            unchecked {
                ++i;
            }
        }
    }

    function _verifyPackageCore(uint256 packageId)
        private
        view
        returns (
            StoredRulePackage storage rulePackage,
            uint256 rootId,
            bytes32 appId,
            uint256 packedModules,
            uint256 modulesPtr
        )
    {
        (rulePackage, rootId, appId, packedModules, modulesPtr,,) = _verifyPackage(packageId);
    }

    function _verifyPackage(uint256 packageId)
        private
        view
        returns (
            StoredRulePackage storage rulePackage,
            uint256 rootId,
            bytes32 appId,
            uint256 packedModules,
            uint256 modulesPtr,
            uint256 identitiesPtr,
            uint256 len
        )
    {
        bool collectIdentities = msg.sig == this.getRulePackageById.selector || msg.sig == this.getRulePackage.selector
            || msg.sig == this.getVerifiedModules.selector;
        rulePackage = rulePackages[packageId];
        if (!rulePackage.active) revert AVACoreTypes.UnknownReference(packageId);
        rootId = rulePackage.rootPackageId;
        appId = workflowScopes[rootId].appId;
        bytes32 expectedFingerprint = rulePackage.modulesIdentityFingerprint;
        packedModules = canonicalModuleIndicesByPackage[packageId];
        uint256 packedUnique = packedUniqueModules[packageId];
        uint256 dataSlot;
        uint256 shifted;
        bool isPacked = packedUnique != 0;
        if (isPacked) {
            len = packedUnique & 0xff;
            shifted = packedUnique >> 8;
            address[] storage table = moduleById;
            assembly ("memory-safe") {
                mstore(0x00, table.slot)
                dataSlot := keccak256(0x00, 0x20)
            }
        } else {
            IRuleModuleIdentity[] storage fallbackModules = uniqueModulesByPackage[packageId];
            len = fallbackModules.length;
            assembly ("memory-safe") {
                mstore(0x00, fallbackModules.slot)
                dataSlot := keccak256(0x00, 0x20)
            }
        }
        bytes32 fpDomain = MODULE_IDENTITY_FINGERPRINT_DOMAIN;
        bytes32 fingerprint = fpDomain;
        {
            bytes4 identitySelector = IRuleModuleIdentity.moduleIdentityHash.selector;
            bytes4 invalidStateSelector = AVACoreTypes.InvalidState.selector;
            bytes4 driftSelector = this.hasVerifiedPackageDrift.selector;
            assembly ("memory-safe") {
                let bytesLen := shl(5, len)
                modulesPtr := mload(0x40)
                let endPtr := add(modulesPtr, bytesLen)
                if collectIdentities {
                    identitiesPtr := endPtr
                    endPtr := add(endPtr, bytesLen)
                }
                mstore(0x40, endPtr)
                for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                    let module
                    switch isPacked
                    case 0 {
                        module := and(sload(add(dataSlot, i)), 0xffffffffffffffffffffffffffffffffffffffff)
                    }
                    default {
                        let id := and(shifted, 0xffff)
                        shifted := shr(16, shifted)
                        module := and(sload(add(dataSlot, sub(id, 1))), 0xffffffffffffffffffffffffffffffffffffffff)
                    }
                    let off := shl(5, i)
                    mstore(add(modulesPtr, off), module)
                    mstore(0x00, identitySelector)
                    let ok := staticcall(gas(), module, 0x00, 0x04, 0x00, 0x20)
                    if iszero(ok) {
                        returndatacopy(endPtr, 0, returndatasize())
                        revert(endPtr, returndatasize())
                    }
                    if lt(returndatasize(), 0x20) {
                        revert(0x00, 0x00)
                    }
                    let identity := mload(0x00)
                    if iszero(identity) {
                        if eq(shl(224, shr(224, calldataload(0))), driftSelector) {
                            mstore(0x00, 1)
                            return(0x00, 0x20)
                        }
                        mstore(0x00, invalidStateSelector)
                        mstore(0x04, packageId)
                        revert(0x00, 0x24)
                    }
                    if collectIdentities {
                        mstore(add(identitiesPtr, off), identity)
                    }
                    mstore(endPtr, fingerprint)
                    mstore(add(endPtr, 0x20), module)
                    mstore(add(endPtr, 0x40), identity)
                    fingerprint := keccak256(endPtr, 0x60)
                }
                mstore(endPtr, fpDomain)
                mstore(add(endPtr, 0x20), len)
                mstore(add(endPtr, 0x40), fingerprint)
                fingerprint := keccak256(endPtr, 0x60)
            }
        }
        if (fingerprint != expectedFingerprint) {
            if (msg.sig == this.hasVerifiedPackageDrift.selector) {
                assembly ("memory-safe") {
                    mstore(0x00, 1)
                    return(0x00, 0x20)
                }
            }
            revert AVACoreTypes.InvalidState(packageId);
        }
        address applicationAddr = _unpackCanonicalPtr(packedModules, modulesPtr, SHIFT_APPLICATION);
        _requireApplicationId(applicationAddr, appId, packageId);
    }

    function _requireApplicationId(address applicationAddr, bytes32 expectedAppId, uint256 packageId) private view {
        bytes4 selector = IAVAApplicationModule.applicationId.selector;
        bytes4 invalidStateSelector = AVACoreTypes.InvalidState.selector;
        bytes4 driftSelector = this.hasVerifiedPackageDrift.selector;
        assembly ("memory-safe") {
            mstore(0x00, selector)
            let ok := staticcall(gas(), applicationAddr, 0x00, 0x04, 0x00, 0x20)
            if iszero(ok) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if lt(returndatasize(), 0x20) {
                revert(0x00, 0x00)
            }
            if iszero(eq(mload(0x00), expectedAppId)) {
                if eq(shl(224, shr(224, calldataload(0))), driftSelector) {
                    mstore(0x00, 1)
                    return(0x00, 0x20)
                }
                mstore(0x00, invalidStateSelector)
                mstore(0x04, packageId)
                revert(0x00, 0x24)
            }
        }
    }

    function _returnCompactModules(
        uint256 packageId,
        StoredRulePackage storage stored,
        uint256 rootId,
        bytes32 appId,
        uint256 packedModules,
        uint256 modulesPtr,
        bytes32[] calldata capabilityKeys
    ) private view {
        uint256 out = _writeVerifiedContext(packageId, stored, rootId, appId);
        uint256 capLen = capabilityKeys.length;
        assembly ("memory-safe") {
            mstore(0x40, add(out, add(0x100, shl(5, capLen))))
            mstore(add(out, 0xc0), 0xe0)
            mstore(add(out, 0xe0), capLen)
        }
        uint256 elemPtr = out + 0x100;
        for (uint256 i; i < capLen;) {
            address modAddr = _resolveModulePtr(packageId, packedModules, modulesPtr, capabilityKeys[i]);
            assembly ("memory-safe") {
                mstore(elemPtr, modAddr)
                elemPtr := add(elemPtr, 0x20)
            }
            unchecked {
                ++i;
            }
        }
        assembly ("memory-safe") {
            return(out, add(0x100, shl(5, capLen)))
        }
    }

    function _resolveAuthorityId(StoredRulePackage storage stored, uint256 rootId) private view returns (bytes32) {
        return stored.sameAuthorityAsRoot ? rulePackages[rootId].authorityId : stored.authorityId;
    }

    function _moduleIdentityFingerprint(address[] memory modules, bytes32[] memory identities, uint256 length)
        private
        pure
        returns (bytes32 fingerprint)
    {
        fingerprint = MODULE_IDENTITY_FINGERPRINT_DOMAIN;
        for (uint256 i; i < length;) {
            fingerprint = _hash3(fingerprint, bytes32(uint256(uint160(modules[i]))), identities[i]);
            unchecked {
                ++i;
            }
        }
        fingerprint = _hash3(MODULE_IDENTITY_FINGERPRINT_DOMAIN, bytes32(length), fingerprint);
    }

    /// @dev Bit-identical to keccak256(abi.encode(a, b, c)) without advancing the free memory pointer.
    function _hash3(bytes32 a, bytes32 b, bytes32 c) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, a)
            mstore(add(ptr, 0x20), b)
            mstore(add(ptr, 0x40), c)
            digest := keccak256(ptr, 0x60)
        }
    }

    function _findModule(address[] memory modules, uint256 length, address module)
        private
        pure
        returns (uint256 index)
    {
        for (uint256 i; i < length;) {
            if (modules[i] == module) return i;
            unchecked {
                ++i;
            }
        }
        return type(uint256).max;
    }

    function _toRulePackage(
        uint256 packageId,
        StoredRulePackage storage stored,
        uint256 rootId,
        uint256 packedModules,
        uint256 modulesPtr,
        uint256 identitiesPtr,
        uint256 uniqueLen
    ) private view returns (RulePackage memory rulePackage) {
        uint256 packed0 = packedCapabilityKeys0[packageId];
        uint256 len = packed0 & 0x7f;
        uint256 packed1 = len > 41 ? packedCapabilityKeys1[packageId] : 0;
        bytes32[] storage customKeys = customCapabilityKeysByPackage[packageId];
        bytes memory capTable = CANONICAL_CAPABILITY_KEYS;
        uint256 bufPtr;
        uint256 capDst;
        uint256 modDst;
        uint256 idTmpDst;
        uint256 totalHashBytes;
        assembly ("memory-safe") {
            let arrBytes := shl(5, len)
            totalHashBytes := add(0x80, shl(1, arrBytes))
            bufPtr := mload(0x40)
            idTmpDst := add(bufPtr, totalHashBytes)
            mstore(0x40, add(idTmpDst, arrBytes))
            mstore(bufPtr, 0x40)
            mstore(add(bufPtr, 0x20), add(0x60, arrBytes))
            mstore(add(bufPtr, 0x40), len)
            capDst := add(bufPtr, 0x60)
            mstore(add(capDst, arrBytes), len)
            modDst := add(capDst, add(0x20, arrBytes))
        }
        uint256 customIdx;
        for (uint256 i; i < len;) {
            uint256 tag = i < 41 ? ((packed0 >> (7 + i * 6)) & 0x3f) : ((packed1 >> ((i - 41) * 6)) & 0x3f);
            bytes32 capKey;
            address modAddr;
            bytes32 modIdentity;
            if (tag != 0) {
                capKey = _canonicalCapabilityKeyFromTable(capTable, tag);
                uint256 uniqueIdx = ((packedModules >> ((tag - 1) * 7)) & 0x7f) - 1;
                assembly ("memory-safe") {
                    let uOff := shl(5, uniqueIdx)
                    modAddr := mload(add(modulesPtr, uOff))
                    modIdentity := mload(add(identitiesPtr, uOff))
                }
            } else {
                capKey = customKeys[customIdx];
                unchecked {
                    ++customIdx;
                }
                modAddr = address(moduleByPackageCapability[packageId][capKey]);
                assembly ("memory-safe") {
                    for { let u := 0 } lt(u, uniqueLen) { u := add(u, 1) } {
                        let uOff := shl(5, u)
                        if eq(mload(add(modulesPtr, uOff)), modAddr) {
                            modIdentity := mload(add(identitiesPtr, uOff))
                            break
                        }
                    }
                }
            }
            assembly ("memory-safe") {
                let off := shl(5, i)
                mstore(add(capDst, off), capKey)
                mstore(add(modDst, off), modAddr)
                mstore(add(idTmpDst, off), modIdentity)
            }
            unchecked {
                ++i;
            }
        }
        bytes32 modulesHash;
        bytes32 modulesIdentityHash;
        assembly ("memory-safe") {
            modulesHash := keccak256(bufPtr, totalHashBytes)
            mcopy(modDst, idTmpDst, shl(5, len))
            modulesIdentityHash := keccak256(bufPtr, totalHashBytes)
        }
        WorkflowScope storage scope = workflowScopes[rootId];
        rulePackage = RulePackage({
            packageId: packageId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            modulesHash: modulesHash,
            modulesIdentityHash: modulesIdentityHash,
            modulesIdentityFingerprint: stored.modulesIdentityFingerprint,
            version: stored.version,
            compatibilityKey: scope.compatibilityKey,
            uri: stored.uri,
            authorityId: _resolveAuthorityId(stored, rootId),
            registeredBy: stored.registeredBy,
            active: stored.active
        });
    }

    function _resolveModulePtr(
        uint256 packageId,
        uint256 packedModules,
        uint256 modulesPtr,
        bytes32 capabilityKey
    ) private view returns (address) {
        uint256 capId = _canonicalCapabilityId(capabilityKey);
        if (capId != 0) {
            return _unpackCanonicalPtr(packedModules, modulesPtr, (capId - 1) * 7);
        }
        return address(moduleByPackageCapability[packageId][capabilityKey]);
    }

    function _unpackCanonicalModule(uint256 packedModules, address[] memory uniqueModules, uint256 shift)
        private
        pure
        returns (address)
    {
        uint256 idxPlusOne = (packedModules >> shift) & 0x7f;
        if (idxPlusOne == 0) return address(0);
        return uniqueModules[idxPlusOne - 1];
    }

    function _unpackCanonicalPtr(uint256 packedModules, uint256 modulesPtr, uint256 shift)
        private
        pure
        returns (address modAddr)
    {
        uint256 idxPlusOne = (packedModules >> shift) & 0x7f;
        if (idxPlusOne != 0) {
            assembly ("memory-safe") {
                modAddr := mload(add(modulesPtr, shl(5, sub(idxPlusOne, 1))))
            }
        }
    }

    function _requireRegistrar(bytes32 appId, bytes32 roleKey, bytes32 authorityId) private view {
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, appId, roleKey, AVACoreTypes.ACTION_REGISTER_RULE_PACKAGE, authorityId
        );
    }

    function _requireExecutableCoreProfile(uint256 packageId, uint256 packedModules) private pure {
        if (
            ((packedModules >> SHIFT_APPLICATION) & 0x7f) == 0 || ((packedModules >> SHIFT_ATTRIBUTION) & 0x7f) == 0
                || ((packedModules >> SHIFT_VERIFICATION) & 0x7f) == 0
                || ((packedModules >> SHIFT_TRANSITION_RULE) & 0x7f) == 0
                || ((packedModules >> SHIFT_EVIDENCE_POLICY) & 0x7f) == 0
                || ((packedModules >> SHIFT_EVIDENCE_LIFECYCLE) & 0x7f) == 0
                || ((packedModules >> SHIFT_DISCLOSURE_POLICY) & 0x7f) == 0
                || ((packedModules >> SHIFT_AUTHORITY_POLICY) & 0x7f) == 0
                || ((packedModules >> SHIFT_ALLOCATION) & 0x7f) == 0
        ) revert AVACoreTypes.InvalidState(packageId);
    }

    function _canonicalCapabilityId(bytes32 key) private pure returns (uint256) {
        if (key < AVACapabilityKeys.STANDING_PROVENANCE) {
            if (key < AVACapabilityKeys.PENALTY) {
                if (key < AVACapabilityKeys.STANDING) {
                    if (key < AVACapabilityKeys.STANDING_ZK_CREDENTIAL) {
                        return key == AVACapabilityKeys.STANDING_COMPUTATION ? 1 : 0;
                    }
                    if (key == AVACapabilityKeys.STANDING_ZK_CREDENTIAL) return 2;
                    return key == AVACapabilityKeys.SETTLEMENT_RECEIPT ? 3 : 0;
                }
                if (key == AVACapabilityKeys.STANDING) return 4;
                if (key < AVACapabilityKeys.CONSEQUENCE) {
                    return key == AVACapabilityKeys.ALLOCATION ? 5 : 0;
                }
                if (key == AVACapabilityKeys.CONSEQUENCE) return 6;
                if (key == AVACapabilityKeys.EVIDENCE_POLICY) return 7;
                return key == AVACapabilityKeys.PRIVACY_PROOF ? 8 : 0;
            }
            if (key == AVACapabilityKeys.PENALTY) return 9;
            if (key < AVACapabilityKeys.VERIFICATION) {
                if (key < AVACapabilityKeys.PRIORITY) {
                    return key == AVACapabilityKeys.TRANSITION_RULE ? 10 : 0;
                }
                if (key == AVACapabilityKeys.PRIORITY) return 11;
                return key == AVACapabilityKeys.EVIDENCE_LIFECYCLE ? 12 : 0;
            }
            if (key == AVACapabilityKeys.VERIFICATION) return 13;
            if (key < AVACapabilityKeys.ANTI_ABUSE) {
                return key == AVACapabilityKeys.ATTRIBUTION ? 14 : 0;
            }
            if (key == AVACapabilityKeys.ANTI_ABUSE) return 15;
            if (key == AVACapabilityKeys.AUDIT_RECEIPT) return 16;
            return key == AVACapabilityKeys.DISCLOSURE_RECEIPT ? 17 : 0;
        }
        if (key == AVACapabilityKeys.STANDING_PROVENANCE) return 18;
        if (key < AVACapabilityKeys.DISCLOSURE_POLICY) {
            if (key < AVACapabilityKeys.FIELD_POLICY) {
                if (key < AVACapabilityKeys.PACKAGE_LIFECYCLE) {
                    return key == AVACapabilityKeys.RESTORATION ? 19 : 0;
                }
                if (key == AVACapabilityKeys.PACKAGE_LIFECYCLE) return 20;
                return key == AVACapabilityKeys.CHALLENGE_POLICY ? 21 : 0;
            }
            if (key == AVACapabilityKeys.FIELD_POLICY) return 22;
            if (key < AVACapabilityKeys.REWARD) {
                return key == AVACapabilityKeys.AUTHORITY_POLICY ? 23 : 0;
            }
            if (key == AVACapabilityKeys.REWARD) return 24;
            if (key == AVACapabilityKeys.AUTHORITY_APPROVAL) return 25;
            return key == AVACapabilityKeys.STANDING_CREDENTIAL ? 26 : 0;
        }
        if (key == AVACapabilityKeys.DISCLOSURE_POLICY) return 27;
        if (key < EXECUTION_APPROVAL_CAPABILITY) {
            if (key < AVACapabilityKeys.DECISION_SET) {
                return key == AVACapabilityKeys.EXTERNAL_OPERATION ? 28 : 0;
            }
            if (key == AVACapabilityKeys.DECISION_SET) return 29;
            return key == AVACapabilityKeys.APPLICATION ? 30 : 0;
        }
        if (key == EXECUTION_APPROVAL_CAPABILITY) return 31;
        if (key < AVACapabilityKeys.VALUE_EXECUTION) {
            return key == AVACapabilityKeys.PROCEDURE_REVIEW ? 32 : 0;
        }
        if (key == AVACapabilityKeys.VALUE_EXECUTION) return 33;
        if (key == AVACapabilityKeys.RULE_REVISION) return 34;
        return key == AVACapabilityKeys.STANDING_ZK_PROOF ? 35 : 0;
    }

    function _canonicalCapabilityKeyFromTable(bytes memory capTable, uint256 capId)
        private
        pure
        returns (bytes32 key)
    {
        if (capId == 0 || capId > 35) revert AVACoreTypes.InvalidState(capId);
        assembly ("memory-safe") {
            key := mload(add(add(capTable, 0x20), shl(5, sub(capId, 1))))
        }
    }

    function _workflowKey(bytes32 appId, bytes32 workflowKey) private pure returns (bytes32 key) {
        assembly ("memory-safe") {
            mstore(0x00, appId)
            mstore(0x20, workflowKey)
            key := keccak256(0x00, 0x40)
        }
    }
}
