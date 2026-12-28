// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAApplicationRegistry} from "../AVAApplicationRegistry.sol";
import {IAVAApplicationModule} from "../interfaces/IAVAApplicationModule.sol";
import {AVAAuthorityMatrix} from "./AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVAGovernedObjectValidation} from "./AVAGovernedObjectValidation.sol";
import {AVACorrectionRegistry} from "./AVACorrectionRegistry.sol";
import {AVACorrectionDeployment} from "./AVACorrectionDeployment.sol";
import {AVARecognitionDependencies} from "./AVARecognitionDependencies.sol";
import {IAVACorrectionReview} from "./interfaces/IAVACorrectionReview.sol";
import {AVACoreRulePackageRegistry} from "./AVACoreRulePackageRegistry.sol";
import {AVACoreTransitionRules} from "./AVACoreTransitionRules.sol";
import {AVADisclosurePolicyRegistry} from "./AVADisclosurePolicyRegistry.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";
import {AVAIdentityRegistry} from "./AVAIdentityRegistry.sol";
import {AVAWorkflowPolicyRouter} from "./AVAWorkflowPolicyRouter.sol";
import {IAVATransitionGuard} from "./interfaces/IAVATransitionGuard.sol";
import {IAVAPostTransitionHook} from "./interfaces/IAVAPostTransitionHook.sol";
import {IRuleModuleIdentity} from "../interfaces/IRuleModuleIdentity.sol";
import {
    IAVAAttributionModule,
    IAVAEvidencePolicyModule,
    IAVAFieldPolicyModule,
    IAVAAntiAbusePolicyModule
} from "./interfaces/IAVACoreRuleModules.sol";

contract AVAGovernanceKernel {
    struct SourceBoundTransitionInput {
        uint256 recognisedStateId;
        uint256 expectedTransitionId;
        uint256 decisionPackageId;
        uint256 sourceRecordId;
        uint256 decisionEvidenceReceiptId;
        uint256 disclosureTargetId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 actionKey;
        bytes32 decisionHash;
        AVACoreTypes.RecognisedStateStatus toStatus;
        AVACoreTypes.TransitionKind kind;
        bytes32 reasonHash;
        string reasonURI;
    }

    struct GovernedObjectInput {
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 roleKey;
        bytes32 objectTypeKey;
        bytes32 objectCommitment;
        uint256 parentObjectId;
        bytes32 subjectId;
        uint256 evidenceReceiptId;
        uint256 disclosurePolicyId;
        bytes32 metadataHash;
        bytes32 authorityId;
        string uri;
    }

    /// @notice Fixed-size governed-object context for extension and policy validation.
    struct GovernedObjectReference {
        uint256 id;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 objectTypeKey;
        bytes32 subjectId;
        uint256 parentObjectId;
        uint256 evidenceReceiptId;
        uint256 disclosurePolicyId;
    }

    /// @notice Fixed-size recognised-state context for extension and policy validation.
    /// @dev Full authority and provenance metadata remains available through getRecognisedState.
    struct RecognisedStateReference {
        uint256 id;
        uint256 governedObjectId;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        AVACoreTypes.Stage stage;
        AVACoreTypes.RecognisedStateStatus status;
        bytes32 subjectId;
        uint256 evidenceReceiptId;
        uint256 disclosurePolicyId;
        uint256 lastTransitionId;
    }

    /// @notice Fixed-size transition context without URI, actor, or timestamp audit metadata.
    struct RecognisedStateTransitionReference {
        uint256 id;
        uint256 recognisedStateId;
        uint256 governedObjectId;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        uint256 decisionPackageId;
        uint256 sourceRecordId;
        AVACoreTypes.RecognisedStateStatus fromStatus;
        AVACoreTypes.RecognisedStateStatus toStatus;
        AVACoreTypes.TransitionKind kind;
        uint256 evidenceReceiptId;
        uint256 decisionEvidenceReceiptId;
        bytes32 authorityId;
        bytes32 reasonHash;
    }

    struct RecognisedStateFormationInput {
        uint256 governedObjectId;
        bytes32 roleKey;
        bytes32 authorityId;
        AVACoreTypes.Stage stage;
        AVACoreTypes.RecognisedStateStatus status;
        bytes32 reasonHash;
        string reasonURI;
    }

    struct RecognisedStateTransitionInput {
        uint256 recognisedStateId;
        bytes32 roleKey;
        bytes32 authorityId;
        AVACoreTypes.RecognisedStateStatus toStatus;
        bytes32 reasonHash;
        string reasonURI;
    }

    struct TransitionWriteInput {
        AVACoreTypes.RecognisedStateStatus fromStatus;
        AVACoreTypes.RecognisedStateStatus toStatus;
        AVACoreTypes.TransitionKind kind;
        uint256 decisionPackageId;
        uint256 sourceRecordId;
        uint256 decisionEvidenceReceiptId;
        bytes32 authorityId;
        address actor;
        bytes32 reasonHash;
        string reasonURI;
    }

    struct ParentObjectContext {
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 objectTypeKey;
        bytes32 subjectId;
    }

    struct GovernedObjectModules {
        AVACoreRulePackageRegistry.VerifiedPackageContext rulePackage;
        IAVAApplicationModule application;
        IAVAAttributionModule attribution;
        IAVAFieldPolicyModule fieldPolicy;
        IAVAAntiAbusePolicyModule antiAbuse;
        IAVAEvidencePolicyModule evidencePolicy;
    }

    AVAApplicationRegistry private immutable APPLICATION_REGISTRY;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    AVADisclosurePolicyRegistry public immutable DISCLOSURE_REGISTRY;
    AVAWorkflowPolicyRouter public immutable POLICY_ROUTER;
    AVACorrectionRegistry public immutable CORRECTIONS;
    AVARecognitionDependencies public immutable DEPENDENCIES;
    // Packed slot/bit layout coupled to _resolvedBindingWord, _resolvedGuardWord, and inheritGovernedPackageBindings.
    struct StoredPackageBindings {
        address requester;
        uint40 inheritedFrom;
        uint40 rootBindingPkgId;
        bool useStarted;
        bool guardEqRequester;
        address guard;
        address hook;
        bytes32 requesterIdentity;
        bytes32 guardIdentity;
        bytes32 hookIdentity;
    }

    mapping(uint256 => StoredPackageBindings) private packageBindings;
    event GovernedPackageBindingsInherited(
        uint256 indexed previousPackageId, uint256 indexed replacementPackageId, address controller
    );
    // Slot index names the transaction-local reentrancy lock via EIP-1153 tload/tstore.
    uint256 private transitionEntered;

    // Slot order coupled to assembly sload reads (scopeSlot / scopeSlot + 1).
    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 defaultObjectTypeKey;
        bytes32 defaultReasonURI0;
        bytes32 defaultReasonURI1;
    }

    struct StoredGovernedObject {
        // Packed writes in _registerGovernedObject depend on this slot/bit layout.
        uint40 packageId;
        uint40 parentObjectId;
        uint40 evidenceReceiptId;
        uint40 disclosurePolicyId;
        uint40 verificationStateId;
        bool authorityEqualsSubject;
        bool metadataEqualsCommitment;
        bool hasDependencies;
        bool usesDefaultObjectType;
        bytes32 objectTypeKey;
        bytes32 objectCommitment;
        bytes32 subjectId;
        bytes32 metadataHash;
        string uri;
        bytes32 authorityId;
        address registeredBy;
        uint64 registeredAt;
    }

    // Immutable governed-object scope lives on governedObjects[governedObjectId];
    // provenance and latest authority live on transitions[firstTransitionId / lastTransitionId].
    // Packed write in _formRecognisedState depends on this slot/bit layout.
    struct StoredRecognisedState {
        uint40 governedObjectId;
        uint40 firstTransitionId;
        uint40 lastTransitionId;
        uint40 packageId;
        uint40 evidenceReceiptId;
        uint40 disclosurePolicyId;
        AVACoreTypes.Stage stage;
        AVACoreTypes.RecognisedStateStatus status;
    }

    mapping(uint256 => StoredGovernedObject) private governedObjects;
    mapping(uint256 => PackageScope) private packageScopes;
    mapping(bytes32 => uint256) private governedObjectIdByApplicationCommitment;
    mapping(uint256 => StoredRecognisedState) private recognisedStates;
    mapping(bytes32 => uint256) private recognisedStateIdByObjectStage;
    // Parent context is immutable after formation; only decision-specific history is stored here.
    // Packed writes in _writeTransition depend on this slot/bit layout.
    struct StoredTransition {
        uint48 recognisedStateId;
        uint48 decisionPackageId;
        uint48 decisionEvidenceReceiptId;
        uint48 createdAt;
        AVACoreTypes.RecognisedStateStatus fromStatus;
        AVACoreTypes.RecognisedStateStatus toStatus;
        AVACoreTypes.TransitionKind kind;
        bool sameAuthorityAsFirst;
        bool sameActorAsFirst;
        uint8 reasonURISlot;
        uint256 sourceRecordId;
        bytes32 authorityId;
        bytes32 reasonHash;
        string reasonURI;
        address createdBy;
        uint40 previousStateTransitionId;
    }

    mapping(uint256 => StoredTransition) private transitions;

    uint256 public nextGovernedObjectId = 1;
    uint256 public nextRecognisedStateId = 1;
    uint256 public nextTransitionId = 1;

    event GovernedObjectRegistered(
        uint256 indexed id,
        bytes32 indexed appId,
        bytes32 indexed objectTypeKey,
        bytes32 objectCommitment,
        uint256 parentObjectId,
        bytes32 subjectId,
        uint256 packageId,
        bytes32 authorityId,
        address registeredBy
    );
    event RecognisedStateFormed(
        uint256 indexed id,
        uint256 indexed governedObjectId,
        bytes32 indexed appId,
        uint256 packageId,
        AVACoreTypes.Stage stage,
        AVACoreTypes.RecognisedStateStatus status,
        uint256 transitionId,
        address createdBy
    );
    event RecognisedStateTransitioned(
        uint256 indexed transitionId,
        uint256 indexed recognisedStateId,
        bytes32 indexed appId,
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind kind,
        uint256 packageId,
        bytes32 authorityId,
        address createdBy
    );
    event SourceBoundTransitionRequesterBound(
        uint256 indexed packageId, address indexed requester, address indexed boundBy
    );
    event TransitionGuardBound(uint256 indexed packageId, address indexed guard, address indexed boundBy);
    event PostTransitionHookBound(uint256 indexed packageId, address indexed hook, address indexed boundBy);
    event RecognisedStateTransitionSourceBound(
        uint256 indexed transitionId, uint256 indexed decisionPackageId, uint256 indexed sourceRecordId
    );

    constructor(
        AVAAuthorityMatrix authorityMatrix_,
        AVAIdentityRegistry identityRegistry_,
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_,
        AVADisclosurePolicyRegistry disclosureRegistry_,
        AVAWorkflowPolicyRouter policyRouter_
    ) {
        if (
            !AVACoreTypes.hasContractCode(address(authorityMatrix_))
                || !AVACoreTypes.hasContractCode(address(identityRegistry_))
                || !AVACoreTypes.hasContractCode(address(rulePackageRegistry_))
                || !AVACoreTypes.hasContractCode(address(evidenceRegistry_))
                || !AVACoreTypes.hasContractCode(address(disclosureRegistry_))
                || !AVACoreTypes.hasContractCode(address(policyRouter_))
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        AVAApplicationRegistry appRegistry = rulePackageRegistry_.APPLICATION_REGISTRY();
        if (
            address(policyRouter_.RULE_PACKAGE_REGISTRY()) != address(rulePackageRegistry_)
                || address(policyRouter_.EVIDENCE_REGISTRY()) != address(evidenceRegistry_)
                || address(policyRouter_.DISCLOSURE_REGISTRY()) != address(disclosureRegistry_)
                || address(evidenceRegistry_.AUTHORITY_MATRIX()) != address(authorityMatrix_)
                || address(evidenceRegistry_.IDENTITY_REGISTRY()) != address(identityRegistry_)
        ) {
            revert AVACoreTypes.InvalidState(0);
        }
        APPLICATION_REGISTRY = appRegistry;
        AUTHORITY_MATRIX = authorityMatrix_;
        IDENTITY_REGISTRY = identityRegistry_;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
        EVIDENCE_REGISTRY = evidenceRegistry_;
        DISCLOSURE_REGISTRY = disclosureRegistry_;
        POLICY_ROUTER = policyRouter_;
        CORRECTIONS = AVACorrectionDeployment.deploy(this);
        DEPENDENCIES = new AVARecognitionDependencies(this, rulePackageRegistry_, evidenceRegistry_);
    }

    function sourceBoundTransitionRequesterByPackage(uint256) external view returns (address) {
        return address(uint160(_resolvedBindingWord(0)));
    }

    function governedBindingsInheritedFrom(uint256) external view returns (uint256) {
        uint256 packageId;
        assembly ("memory-safe") { packageId := calldataload(4) }
        return packageBindings[packageId].inheritedFrom;
    }

    function transitionGuardByPackage(uint256) external view returns (IAVATransitionGuard) {
        return IAVATransitionGuard(address(uint160(_resolvedGuardWord(false))));
    }

    function postTransitionHookByPackage(uint256) external view returns (IAVAPostTransitionHook) {
        return IAVAPostTransitionHook(address(uint160(_resolvedBindingWord(2))));
    }

    function sourceBoundTransitionRequesterIdentityByPackage(uint256) external view returns (bytes32) {
        return bytes32(_resolvedBindingWord(3));
    }

    function transitionGuardIdentityByPackage(uint256) external view returns (bytes32) {
        return bytes32(_resolvedGuardWord(true));
    }

    function postTransitionHookIdentityByPackage(uint256) external view returns (bytes32) {
        return bytes32(_resolvedBindingWord(5));
    }

    function recognisedStateUseStartedByPackage(uint256) external view returns (bool) {
        uint256 packageId;
        assembly ("memory-safe") { packageId := calldataload(4) }
        return packageBindings[packageId].useStarted;
    }

    function _resolvedBindingSlotFromCalldata() private view returns (uint256 bSlot, uint256 slot0) {
        assembly ("memory-safe") {
            mstore(0x00, calldataload(4))
            mstore(0x20, packageBindings.slot)
            bSlot := keccak256(0x00, 0x40)
            slot0 := sload(bSlot)
            let root := and(shr(200, slot0), 0xffffffffff)
            if root {
                mstore(0x00, root)
                mstore(0x20, packageBindings.slot)
                bSlot := keccak256(0x00, 0x40)
                slot0 := sload(bSlot)
            }
        }
    }

    function _resolvedBindingWord(uint256 fieldOffset) private view returns (uint256 word) {
        (uint256 bSlot, uint256 slot0) = _resolvedBindingSlotFromCalldata();
        assembly ("memory-safe") {
            switch fieldOffset
            case 0 { word := slot0 }
            default { word := sload(add(bSlot, fieldOffset)) }
        }
    }

    function _resolvedGuardWord(bool identity) private view returns (uint256 word) {
        (uint256 bSlot, uint256 slot0) = _resolvedBindingSlotFromCalldata();
        assembly ("memory-safe") {
            let eqReq := and(shr(248, slot0), 0xff)
            switch identity
            case 0 {
                switch eqReq
                case 0 { word := sload(add(bSlot, 1)) }
                default { word := slot0 }
            }
            default {
                switch eqReq
                case 0 { word := sload(add(bSlot, 4)) }
                default { word := sload(add(bSlot, 3)) }
            }
        }
    }

    function _resolvedBindings(uint256 packageId) private view returns (StoredPackageBindings storage b) {
        b = packageBindings[packageId];
        uint256 root = b.rootBindingPkgId;
        if (root != 0) b = packageBindings[root];
    }

    function bindSourceBoundTransitionRequester(uint256 packageId, address requester) external {
        StoredPackageBindings storage b = packageBindings[packageId];
        b.requesterIdentity = _preparePackageBinding(packageId, requester, b.requester, b.useStarted);
        b.requester = requester;
        emit SourceBoundTransitionRequesterBound(packageId, requester, msg.sender);
    }

    function bindTransitionGuard(uint256 packageId, address guard) external {
        StoredPackageBindings storage b = packageBindings[packageId];
        address existing = b.guardEqRequester ? b.requester : b.guard;
        bytes32 identity = _preparePackageBinding(packageId, guard, existing, b.useStarted);
        if (guard == b.requester && identity == b.requesterIdentity) {
            b.guardEqRequester = true;
        } else {
            b.guardIdentity = identity;
            b.guard = guard;
        }
        emit TransitionGuardBound(packageId, guard, msg.sender);
    }

    function bindPostTransitionHook(uint256 packageId, address hook) external {
        StoredPackageBindings storage b = packageBindings[packageId];
        b.hookIdentity = _preparePackageBinding(packageId, hook, b.hook, b.useStarted);
        b.hook = hook;
        emit PostTransitionHookBound(packageId, hook, msg.sender);
    }

    function _preparePackageBinding(uint256 packageId, address module, address existing, bool useStarted)
        private
        view
        returns (bytes32)
    {
        _requirePackageAdmin(packageId);
        if (!AVACoreTypes.hasContractCode(module) || existing != address(0) || useStarted) {
            revert AVACoreTypes.InvalidState(packageId);
        }
        return _moduleIdentity(module);
    }

    /// @notice Sealed revisions retain the bootstrap's correction wiring atomically before first use.
    function inheritGovernedPackageBindings(uint256 previousId, uint256 replacementId) external {
        AVACoreRulePackageRegistry reg = RULE_PACKAGE_REGISTRY;
        bytes4 prevSel = AVACoreRulePackageRegistry.getVerifiedPackageContext.selector;
        bytes4 replSel = AVACoreRulePackageRegistry.getVerifiedPackageContextWithRegistrar.selector;
        bytes4 bindSel = AVACoreRulePackageRegistry.getGovernanceBinding.selector;
        bytes4 activeSel = AVACoreRulePackageRegistry.getActivePackageId.selector;
        bytes4 idSel = IRuleModuleIdentity.moduleIdentityHash.selector;
        bool isInvalid = false;
        assembly ("memory-safe") {
            function staticCallOrRevert(target, p, inLen, minRet) {
                if iszero(staticcall(gas(), target, p, inLen, 0, 0)) {
                    returndatacopy(p, 0, returndatasize())
                    revert(p, returndatasize())
                }
                if lt(returndatasize(), minRet) { revert(0, 0) }
            }
            let ptr := mload(0x40)
            mstore(ptr, prevSel)
            mstore(add(ptr, 0x04), previousId)
            staticCallOrRevert(reg, ptr, 0x24, 0xc0)
            returndatacopy(ptr, 0x20, 0x60)
            let prevAppId := mload(ptr)
            let prevWorkflow := mload(add(ptr, 0x20))
            let prevVersion := mload(add(ptr, 0x40))

            mstore(ptr, replSel)
            mstore(add(ptr, 0x04), replacementId)
            staticCallOrRevert(reg, ptr, 0x24, 0xe0)
            returndatacopy(ptr, 0x20, 0x60)
            let replAppId := mload(ptr)
            let replWorkflow := mload(add(ptr, 0x20))
            let replVersion := mload(add(ptr, 0x40))
            returndatacopy(0x00, 0xc0, 0x20)
            let replRegistrar := and(mload(0x00), 0xffffffffffffffffffffffffffffffffffffffff)

            mstore(ptr, bindSel)
            mstore(add(ptr, 0x04), prevAppId)
            mstore(add(ptr, 0x24), prevWorkflow)
            staticCallOrRevert(reg, ptr, 0x44, 0x60)
            returndatacopy(ptr, 0, 0x40)
            let controller := and(mload(ptr), 0xffffffffffffffffffffffffffffffffffffffff)
            let bindingIdentity := mload(add(ptr, 0x20))

            isInvalid := or(gt(or(previousId, replacementId), 0xffffffffff), iszero(eq(controller, caller())))
            if iszero(isInvalid) {
                mstore(ptr, idSel)
                staticCallOrRevert(caller(), ptr, 0x04, 0x20)
                returndatacopy(0x00, 0, 0x20)
                let currentIdentity := mload(0x00)
                let expectedVersion := add(and(prevVersion, 0xffffffffffffffff), 1)
                isInvalid := or(
                    or(iszero(eq(bindingIdentity, currentIdentity)), iszero(eq(prevAppId, replAppId))),
                    or(
                        or(
                            iszero(eq(prevWorkflow, replWorkflow)),
                            iszero(eq(and(replVersion, 0xffffffffffffffff), expectedVersion))
                        ),
                        iszero(eq(replRegistrar, caller()))
                    )
                )
            }
            if iszero(isInvalid) {
                mstore(ptr, activeSel)
                mstore(add(ptr, 0x04), prevAppId)
                mstore(add(ptr, 0x24), prevWorkflow)
                staticCallOrRevert(reg, ptr, 0x44, 0x20)
                returndatacopy(0x00, 0, 0x20)
                isInvalid := iszero(eq(mload(0x00), replacementId))
            }
        }
        StoredPackageBindings storage replB = packageBindings[replacementId];
        uint256 replSlot0;
        assembly ("memory-safe") {
            replSlot0 := sload(replB.slot)
        }
        if (
            isInvalid || replSlot0 != 0 || replB.guard != address(0) || replB.hook != address(0)
        ) revert AVACoreTypes.InvalidState(replacementId);
        _requireStableModuleBindings(previousId);
        uint256 prevRoot = packageBindings[previousId].rootBindingPkgId;
        if (prevRoot == 0) prevRoot = previousId;
        uint256 nextSlot0 = (previousId << 160) | (prevRoot << 200);
        assembly ("memory-safe") {
            sstore(replB.slot, nextSlot0)
        }
        emit GovernedPackageBindingsInherited(previousId, replacementId, msg.sender);
    }

    function requireStablePackageBindings(uint256 packageId) public view {
        RULE_PACKAGE_REGISTRY.getVerifiedPackageContext(packageId);
        _requireStableModuleBindings(packageId);
    }

    function _requireStableModuleBindings(uint256 packageId) private view {
        StoredPackageBindings storage b = _resolvedBindings(packageId);
        address requester = b.requester;
        bytes32 reqId = bytes32(0);
        if (requester != address(0)) {
            reqId = b.requesterIdentity;
            _requireStableModule(requester, reqId);
        }
        if (!b.guardEqRequester) {
            address guard = b.guard;
            if (guard != address(0)) {
                bytes32 guardId = b.guardIdentity;
                if (guard != requester || guardId != reqId) _requireStableModule(guard, guardId);
            }
        }
        address hook = b.hook;
        if (hook != address(0)) _requireStableModule(hook, b.hookIdentity);
    }

    function _requirePackageAdmin(uint256 packageId) private view {
        AVACoreRulePackageRegistry.VerifiedPackageContext memory context =
            RULE_PACKAGE_REGISTRY.getVerifiedPackageContext(packageId);
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, context.appId);
        if (RULE_PACKAGE_REGISTRY.governanceController(context.appId, context.workflowKey) != address(0)) {
            revert AVACoreTypes.InvalidState(packageId);
        }
    }

    modifier nonReentrantTransition() {
        _enterTransition();
        _;
        _exitTransition();
    }

    function _enterTransition() private {
        uint256 entered;
        assembly ("memory-safe") {
            entered := tload(transitionEntered.slot)
        }
        if (entered != 0) revert AVACoreTypes.InvalidState(0);
        assembly ("memory-safe") {
            tstore(transitionEntered.slot, 1)
        }
    }

    function _exitTransition() private {
        assembly ("memory-safe") {
            tstore(transitionEntered.slot, 0)
        }
    }

    function registerGovernedObject(GovernedObjectInput calldata input) external returns (uint256 id) {
        return _registerGovernedObject(input);
    }

    function registerGovernedObjectWithDependencies(
        GovernedObjectInput calldata input,
        AVACoreTypes.SourceOccurrence[] calldata dependencies
    ) external returns (uint256 id) {
        id = _registerGovernedObject(input);
        DEPENDENCIES.bindForVerifiedObject(id, input.appId, dependencies);
    }

    function _registerGovernedObject(GovernedObjectInput calldata input) private returns (uint256 id) {
        _requireObjectInput(input);
        _requireAuthority(input.appId, input.roleKey, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, input.authorityId);

        GovernedObjectModules memory modules = _verifiedGovernedObjectModules(input);

        if (input.subjectId != input.authorityId) {
            IDENTITY_REGISTRY.requireActiveSubjectReference(input.subjectId, input.appId);
        }

        ParentObjectContext memory parent = _parentObjectContext(input.parentObjectId, input.appId, modules.rulePackage);

        bytes32 objectKey = _hash2(input.appId, input.objectCommitment);
        uint256 existingObjectId = governedObjectIdByApplicationCommitment[objectKey];
        if (existingObjectId != 0) revert AVACoreTypes.InvalidState(existingObjectId);

        AVAGovernedObjectValidation.validate(
            EVIDENCE_REGISTRY,
            modules.evidencePolicy,
            modules.application,
            modules.attribution,
            modules.fieldPolicy,
            modules.antiAbuse,
            IAVAApplicationModule.GovernedObjectContext({
                appId: input.appId,
                workflowKey: input.workflowKey,
                packageId: input.packageId,
                roleKey: input.roleKey,
                objectTypeKey: input.objectTypeKey,
                objectCommitment: input.objectCommitment,
                parentObjectId: input.parentObjectId,
                parentObjectTypeKey: parent.objectTypeKey,
                parentWorkflowKey: parent.workflowKey,
                parentPackageId: parent.packageId,
                parentSubjectId: parent.subjectId,
                subjectId: input.subjectId,
                evidenceReceiptId: input.evidenceReceiptId,
                disclosurePolicyId: input.disclosurePolicyId,
                metadataHash: input.metadataHash,
                authorityId: input.authorityId,
                actor: msg.sender
            })
        );

        id = nextGovernedObjectId++;
        if (
            (input.packageId | input.parentObjectId | input.evidenceReceiptId | input.disclosurePolicyId)
                > type(uint40).max
        ) {
            revert AVACoreTypes.InvalidState(id);
        }
        PackageScope storage scope = packageScopes[input.packageId];
        bool usesDefaultObjectType;
        if (scope.appId == bytes32(0)) {
            scope.appId = input.appId;
            scope.workflowKey = input.workflowKey;
            scope.defaultObjectTypeKey = input.objectTypeKey;
            usesDefaultObjectType = true;
        } else {
            usesDefaultObjectType = scope.defaultObjectTypeKey == input.objectTypeKey;
        }
        bool sameAuthority = input.authorityId == input.subjectId;
        bool sameMetadata = input.metadataHash == input.objectCommitment;
        bool hasDependencies = msg.sig == this.registerGovernedObjectWithDependencies.selector;
        StoredGovernedObject storage obj = governedObjects[id];
        uint256 objSlot0 = uint256(uint40(input.packageId))
            | (uint256(uint40(input.parentObjectId)) << 40)
            | (uint256(uint40(input.evidenceReceiptId)) << 80)
            | (uint256(uint40(input.disclosurePolicyId)) << 120)
            | (sameAuthority ? (uint256(1) << 200) : 0)
            | (sameMetadata ? (uint256(1) << 208) : 0)
            | (hasDependencies ? (uint256(1) << 216) : 0)
            | (usesDefaultObjectType ? (uint256(1) << 224) : 0);
        uint256 objSlot7 = uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160);
        assembly ("memory-safe") {
            sstore(obj.slot, objSlot0)
            sstore(add(obj.slot, 7), objSlot7)
        }
        if (!usesDefaultObjectType) obj.objectTypeKey = input.objectTypeKey;
        obj.objectCommitment = input.objectCommitment;
        obj.subjectId = input.subjectId;
        if (!sameMetadata) obj.metadataHash = input.metadataHash;
        if (bytes(input.uri).length != 0) obj.uri = input.uri;
        if (!sameAuthority) obj.authorityId = input.authorityId;
        governedObjectIdByApplicationCommitment[objectKey] = id;
        emit GovernedObjectRegistered(
            id,
            input.appId,
            input.objectTypeKey,
            input.objectCommitment,
            input.parentObjectId,
            input.subjectId,
            input.packageId,
            input.authorityId,
            msg.sender
        );
    }

    /// @notice Applies only the active independent review of a bound, accepted source case.
    /// @dev The review supplies the repair authority. This path appends a Voided transition directly,
    /// without re-entering the historical workflow's transition guard, policy or hook.
    function applyAuthorisedCorrection(uint256 reviewId) external nonReentrantTransition returns (uint256 id) {
        IAVACorrectionReview.SourceRepair memory repair = CORRECTIONS.sourceRepair(reviewId, msg.sender);
        StoredRecognisedState storage state = recognisedStates[repair.stateId];
        if (
            state.governedObjectId == 0 || state.lastTransitionId != repair.expectedTransitionId
                || !AVACoreTransitionRules.isChallengeTarget(state.status)
        ) {
            revert AVACoreTypes.InvalidState(repair.stateId);
        }
        AVACoreTypes.RecognisedStateStatus fromStatus = state.status;
        id = _writeTransition(
            repair.stateId,
            state,
            governedObjects[state.governedObjectId],
            TransitionWriteInput(
                fromStatus,
                AVACoreTypes.RecognisedStateStatus.Voided,
                AVACoreTypes.TransitionKind.AuthorisedRepair,
                repair.decisionPackageId,
                reviewId,
                repair.evidenceId,
                repair.authorityId,
                repair.actor,
                repair.reasonHash,
                ""
            )
        );
    }

    function formRecognisedState(RecognisedStateFormationInput calldata input)
        external
        nonReentrantTransition
        returns (uint256 id)
    {
        (id,) = _formRecognisedState(input, input.reasonHash, input.reasonURI);
    }

    /// @notice Atomically forms Provisional and advances to Challengeable as the same canonical actor.
    /// @dev Both steps retain their checks and history; vesting remains a separate operation.
    function formChallengeableState(
        RecognisedStateFormationInput calldata input,
        bytes32 challengeableReasonHash,
        string calldata challengeableReasonURI
    ) external nonReentrantTransition returns (uint256 id) {
        if (input.status != AVACoreTypes.RecognisedStateStatus.Provisional) {
            revert AVACoreTypes.EmptyValue();
        }
        bool combined;
        (id, combined) = _formRecognisedState(input, challengeableReasonHash, challengeableReasonURI);
        if (!combined) {
            _genericTransition(
                id,
                input.roleKey,
                input.authorityId,
                AVACoreTypes.RecognisedStateStatus.Challengeable,
                challengeableReasonHash,
                challengeableReasonURI
            );
        }
    }

    function _formRecognisedState(
        RecognisedStateFormationInput calldata input,
        bytes32 challengeableReasonHash,
        string calldata challengeableReasonURI
    ) private returns (uint256 id, bool combined) {
        if (
            input.roleKey == bytes32(0) || input.authorityId == bytes32(0) || input.stage == AVACoreTypes.Stage.None
                || input.reasonHash == bytes32(0) || !AVACoreTransitionRules.isInitialStatus(input.status)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        StoredGovernedObject storage obj = _governedObjectStorage(input.governedObjectId);
        uint256 packageId = obj.packageId;
        bool combineChallengeable =
            msg.sig == this.formChallengeableState.selector && _resolvedBindings(packageId).hook == address(0);
        if (combineChallengeable && challengeableReasonHash == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        PackageScope storage scope = packageScopes[packageId];
        bytes32 appId = scope.appId;
        bytes32 workflowKey = scope.workflowKey;
        bytes32 subjectId = obj.subjectId;
        uint256 evidenceReceiptId = obj.evidenceReceiptId;
        _requireAuthority(appId, input.roleKey, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, input.authorityId);
        if (combineChallengeable) {
            _requirePermission(appId, input.roleKey, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, msg.sender);
        }
        _requireObjectSubjectAndDependencies(
            input.governedObjectId, appId, subjectId, obj.hasDependencies, input.authorityId
        );

        bytes32 stateKey;
        bool isVerification = input.stage == AVACoreTypes.Stage.Verification;
        uint256 existingStateId;
        if (isVerification) {
            existingStateId = obj.verificationStateId;
        } else {
            stateKey = _hash2(bytes32(input.governedObjectId), bytes32(uint256(uint8(input.stage))));
            existingStateId = recognisedStateIdByObjectStage[stateKey];
        }
        if (existingStateId != 0) revert AVACoreTypes.InvalidState(existingStateId);
        uint256 disclosurePolicyId = obj.disclosurePolicyId;
        {
            AVAWorkflowPolicyRouter router = POLICY_ROUTER;
            bytes4 formSel = AVAWorkflowPolicyRouter.validateFormation.selector;
            bytes32 objTypeKey = obj.usesDefaultObjectType ? scope.defaultObjectTypeKey : obj.objectTypeKey;
            uint256 governedObjId = input.governedObjectId;
            bytes32 roleKey = input.roleKey;
            bytes32 authorityId = input.authorityId;
            uint256 stageWord = uint8(input.stage);
            uint256 statusWord = uint8(input.status);
            bytes32 reasonHash = input.reasonHash;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, formSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0x24), workflowKey)
                mstore(add(ptr, 0x44), packageId)
                mstore(add(ptr, 0x64), roleKey)
                mstore(add(ptr, 0x84), governedObjId)
                mstore(add(ptr, 0xa4), objTypeKey)
                mstore(add(ptr, 0xc4), subjectId)
                mstore(add(ptr, 0xe4), stageWord)
                mstore(add(ptr, 0x104), statusWord)
                mstore(add(ptr, 0x124), authorityId)
                mstore(add(ptr, 0x144), caller())
                mstore(add(ptr, 0x164), evidenceReceiptId)
                mstore(add(ptr, 0x184), disclosurePolicyId)
                mstore(add(ptr, 0x1a4), reasonHash)
                if iszero(staticcall(gas(), router, ptr, 0x1c4, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }

        StoredPackageBindings storage bindings = packageBindings[packageId];
        if (!bindings.useStarted) {
            bindings.useStarted = true;
        }
        id = nextRecognisedStateId++;
        if ((input.governedObjectId | id) > type(uint40).max) revert AVACoreTypes.InvalidState(id);
        StoredRecognisedState storage stateRecord = recognisedStates[id];
        uint256 stateWord = uint256(uint40(input.governedObjectId))
            | (uint256(uint40(packageId)) << 120)
            | (uint256(uint40(evidenceReceiptId)) << 160)
            | (uint256(uint40(disclosurePolicyId)) << 200)
            | (uint256(uint8(input.stage)) << 240)
            | (uint256(uint8(input.status)) << 248);
        assembly ("memory-safe") {
            sstore(stateRecord.slot, stateWord)
        }
        if (isVerification) {
            obj.verificationStateId = uint40(id);
        } else {
            recognisedStateIdByObjectStage[stateKey] = id;
        }
        uint256 transitionId = _writeTransition(
            id,
            stateRecord,
            obj,
            TransitionWriteInput({
                fromStatus: AVACoreTypes.RecognisedStateStatus.None,
                toStatus: input.status,
                kind: AVACoreTypes.TransitionKind.InitialFormation,
                decisionPackageId: packageId,
                sourceRecordId: 0,
                decisionEvidenceReceiptId: evidenceReceiptId,
                authorityId: input.authorityId,
                actor: msg.sender,
                reasonHash: input.reasonHash,
                reasonURI: input.reasonURI
            })
        );
        emit RecognisedStateFormed(
            id, input.governedObjectId, appId, packageId, input.stage, input.status, transitionId, msg.sender
        );
        if (combineChallengeable) {
            _applyTransition(
                id,
                stateRecord,
                obj,
                TransitionExecution({
                    roleKey: input.roleKey,
                    toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                    kind: AVACoreTypes.TransitionKind.Generic,
                    actionKey: AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE,
                    targetVersionId: transitionId,
                    decisionPackageId: packageId,
                    decisionEvidenceId: evidenceReceiptId,
                    sourceRecordId: 0,
                    disclosureTargetId: 0,
                    authorityId: input.authorityId,
                    actor: msg.sender,
                    reasonHash: challengeableReasonHash,
                    decisionHash: bytes32(0),
                    allowInactiveEvidence: false,
                    reasonURI: challengeableReasonURI
                })
            );
            combined = true;
        }
    }

    function transitionRecognisedState(RecognisedStateTransitionInput calldata input)
        external
        nonReentrantTransition
        returns (uint256 transitionId)
    {
        return _genericTransition(
            input.recognisedStateId,
            input.roleKey,
            input.authorityId,
            input.toStatus,
            input.reasonHash,
            input.reasonURI
        );
    }

    function _genericTransition(
        uint256 stateId,
        bytes32 roleKey,
        bytes32 authorityId,
        AVACoreTypes.RecognisedStateStatus toStatus,
        bytes32 reasonHash,
        string calldata reasonURI
    ) private returns (uint256 transitionId) {
        StoredRecognisedState storage state = _recognisedStateStorage(stateId);
        if (!AVACoreTransitionRules.isGenericTransition(state.status, toStatus)) {
            revert AVACoreTypes.InvalidState(stateId);
        }
        transitionId = _transition(stateId, state, roleKey, authorityId, toStatus, reasonHash, reasonURI);
    }

    function vestRecognisedState(RecognisedStateTransitionInput calldata input)
        external
        nonReentrantTransition
        returns (uint256 transitionId)
    {
        StoredRecognisedState storage state = _recognisedStateStorage(input.recognisedStateId);
        if (
            input.toStatus != AVACoreTypes.RecognisedStateStatus.Vested
                || !AVACoreTransitionRules.isVestingSource(state.status)
        ) {
            revert AVACoreTypes.InvalidState(input.recognisedStateId);
        }
        transitionId = _transition(
            input.recognisedStateId,
            state,
            input.roleKey,
            input.authorityId,
            input.toStatus,
            input.reasonHash,
            input.reasonURI
        );
    }

    function requestSourceBoundTransition(SourceBoundTransitionInput calldata input)
        external
        nonReentrantTransition
        returns (uint256 transitionId)
    {
        StoredRecognisedState storage state = _recognisedStateStorage(input.recognisedStateId);
        uint256 packageId = state.packageId;
        StoredPackageBindings storage b = _resolvedBindings(packageId);
        if (msg.sender != b.requester) {
            revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE);
        }
        _requireStableModule(msg.sender, b.requesterIdentity);
        if (
            input.expectedTransitionId == 0 || state.lastTransitionId != input.expectedTransitionId
                || input.decisionPackageId == 0 || input.sourceRecordId == 0 || input.decisionEvidenceReceiptId == 0
                || input.roleKey == bytes32(0) || input.authorityId == bytes32(0) || input.actionKey == bytes32(0)
                || input.decisionHash == bytes32(0) || input.reasonHash == bytes32(0)
                || !AVACoreTransitionRules.isSourceBoundTransition(state.status, input.toStatus, input.kind)
                || (input.kind == AVACoreTypes.TransitionKind.ChallengeCorrection
                    && input.actionKey != AVACoreTypes.ACTION_RESOLVE_CHALLENGE)
                || (input.kind == AVACoreTypes.TransitionKind.Restoration
                    && input.actionKey != AVACoreTypes.ACTION_APPLY_RESTORATION)
        ) {
            revert AVACoreTypes.InvalidState(input.recognisedStateId);
        }
        StoredGovernedObject storage obj = governedObjects[state.governedObjectId];
        // The pinned requester relays the decision. Authority and history belong to the deciding account.
        bytes32 appId = packageScopes[packageId].appId;
        AVAIdentityRegistry.SubjectContext memory authoritySubject =
            IDENTITY_REGISTRY.requireActiveSubjectContext(input.authorityId, appId);
        if (authoritySubject.roleKey != input.roleKey) {
            revert AVACoreTypes.SubjectMismatch(authoritySubject.roleKey, input.roleKey);
        }
        bytes32 authorityAction = input.actionKey;
        _requirePermission(appId, input.roleKey, authorityAction, authoritySubject.account);

        if (input.kind != AVACoreTypes.TransitionKind.ChallengeCorrection) {
            // A correction can target an old occurrence even when its original support is no longer usable;
            // immutable object subject/evidence bindings were verified at object registration.
            _requireObjectSubjectAndDependencies(
                state.governedObjectId, appId, obj.subjectId, obj.hasDependencies, input.authorityId
            );
        }
        transitionId = _applyTransition(
            input.recognisedStateId,
            state,
            obj,
            TransitionExecution({
                roleKey: input.roleKey,
                toStatus: input.toStatus,
                kind: input.kind,
                actionKey: authorityAction,
                targetVersionId: input.expectedTransitionId,
                decisionPackageId: input.decisionPackageId,
                decisionEvidenceId: input.decisionEvidenceReceiptId,
                sourceRecordId: input.sourceRecordId,
                disclosureTargetId: input.disclosureTargetId,
                authorityId: input.authorityId,
                actor: authoritySubject.account,
                reasonHash: input.reasonHash,
                decisionHash: input.decisionHash,
                allowInactiveEvidence: input.kind == AVACoreTypes.TransitionKind.ChallengeCorrection,
                reasonURI: input.reasonURI
            })
        );
    }

    function getGovernedObject(uint256 id) external view returns (AVACoreTypes.GovernedObjectRecord memory) {
        _returnGovernedObject(id);
    }

    function getGovernedObjectReference(uint256 id) external view returns (GovernedObjectReference memory objectRef) {
        assembly ("memory-safe") {
            if iszero(1) { pop(objectRef) }
        }
        _returnGovernedObject(id);
    }

    /// @notice Fixed-size object context and commitments, without URI or audit metadata.
    /// @dev Historical references do not establish current evidence or execution eligibility.
    function getGovernedObjectCommitmentReference(uint256 id)
        external
        view
        returns (GovernedObjectReference memory objectRef, bytes32 objectCommitment, bytes32 metadataHash)
    {
        assembly ("memory-safe") {
            if iszero(1) {
                pop(objectRef)
                pop(objectCommitment)
                pop(metadataHash)
            }
        }
        _returnGovernedObject(id);
    }

    function _returnGovernedObject(uint256 id) private view {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        bool full = msg.sig == this.getGovernedObject.selector;
        bool withCommitments = msg.sig == this.getGovernedObjectCommitmentReference.selector;
        uint256 out;
        uint256 retSize;
        uint256 strSlot;
        uint256 strDst;
        assembly ("memory-safe") {
            mstore(0x00, id)
            mstore(0x20, governedObjects.slot)
            let objSlot := keccak256(0x00, 0x40)
            let s0 := sload(objSlot)
            let packageId := and(s0, 0xffffffffff)
            if iszero(packageId) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            let objType
            switch and(shr(224, s0), 0xff)
            case 0 { objType := sload(add(objSlot, 1)) }
            default { objType := sload(add(scopeSlot, 2)) }
            let subjectId := sload(add(objSlot, 3))
            let parentObjectId := and(shr(40, s0), 0xffffffffff)
            let evidenceReceiptId := and(shr(80, s0), 0xffffffffff)
            let disclosurePolicyId := and(shr(120, s0), 0xffffffffff)
            let commitment
            let meta
            if or(full, withCommitments) {
                commitment := sload(add(objSlot, 2))
                meta := commitment
                if iszero(and(shr(208, s0), 0xff)) { meta := sload(add(objSlot, 4)) }
            }
            out := mload(0x40)
            let b := out
            if full {
                mstore(out, 0x20)
                b := add(out, 0x20)
            }
            mstore(b, id)
            mstore(add(b, 0x20), sload(scopeSlot))
            mstore(add(b, 0x40), sload(add(scopeSlot, 1)))
            mstore(add(b, 0x60), packageId)
            mstore(add(b, 0x80), objType)
            switch full
            case 0 {
                mstore(add(b, 0xa0), subjectId)
                mstore(add(b, 0xc0), parentObjectId)
                mstore(add(b, 0xe0), evidenceReceiptId)
                mstore(add(b, 0x100), disclosurePolicyId)
                retSize := 0x120
                if withCommitments {
                    mstore(add(b, 0x120), commitment)
                    mstore(add(b, 0x140), meta)
                    retSize := 0x160
                }
                mstore(0x40, add(out, retSize))
            }
            default {
                let auth := subjectId
                if iszero(and(shr(200, s0), 0xff)) { auth := sload(add(objSlot, 6)) }
                let s7 := sload(add(objSlot, 7))
                mstore(add(b, 0xa0), commitment)
                mstore(add(b, 0xc0), parentObjectId)
                mstore(add(b, 0xe0), subjectId)
                mstore(add(b, 0x100), evidenceReceiptId)
                mstore(add(b, 0x120), disclosurePolicyId)
                mstore(add(b, 0x140), meta)
                mstore(add(b, 0x160), 0x1e0)
                mstore(add(b, 0x180), auth)
                mstore(add(b, 0x1a0), and(s7, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(b, 0x1c0), and(shr(160, s7), 0xffffffffffffffff))
                strSlot := add(objSlot, 5)
                strDst := add(b, 0x1e0)
                mstore(0x40, strDst)
            }
        }
        if (full) {
            retSize = _writeStorageString(strSlot, strDst) - out;
        }
        assembly ("memory-safe") {
            return(out, retSize)
        }
    }

    function getGovernedObjectId(bytes32 appId, bytes32 objectCommitment) external view returns (uint256 id) {
        if (appId == bytes32(0) || objectCommitment == bytes32(0)) revert AVACoreTypes.EmptyValue();
        id = governedObjectIdByApplicationCommitment[_hash2(appId, objectCommitment)];
        if (id == 0) revert AVACoreTypes.UnknownReference(uint256(objectCommitment));
    }

    /// @notice Return the occurrence record at its current transition head.
    /// @dev authorityId is the latest transition's authority; earlier authorities are in the transition records.
    function getRecognisedState(uint256 id) external view returns (AVACoreTypes.RecognisedStateRecord memory) {
        _returnRecognisedState(id);
    }

    function getRecognisedStateReference(uint256 id) external view returns (RecognisedStateReference memory stateRef) {
        assembly ("memory-safe") {
            if iszero(1) { pop(stateRef) }
        }
        _returnRecognisedState(id);
    }

    function _returnRecognisedState(uint256 id) private view {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        bool full = msg.sig == this.getRecognisedState.selector;
        assembly ("memory-safe") {
            mstore(0x00, id)
            mstore(0x20, recognisedStates.slot)
            let stateWord := sload(keccak256(0x00, 0x40))
            let governedObjectId := and(stateWord, 0xffffffffff)
            if iszero(governedObjectId) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            let lastTransitionId := and(shr(80, stateWord), 0xffffffffff)
            let packageId := and(shr(120, stateWord), 0xffffffffff)
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            mstore(0x00, governedObjectId)
            mstore(0x20, governedObjects.slot)
            let objSlot := keccak256(0x00, 0x40)
            let out := mload(0x40)
            mstore(out, id)
            mstore(add(out, 0x20), governedObjectId)
            mstore(add(out, 0x40), sload(scopeSlot))
            mstore(add(out, 0x60), sload(add(scopeSlot, 1)))
            mstore(add(out, 0x80), packageId)
            mstore(add(out, 0xa0), and(shr(240, stateWord), 0xff))
            mstore(add(out, 0xc0), and(shr(248, stateWord), 0xff))
            mstore(add(out, 0xe0), sload(add(objSlot, 3)))
            mstore(add(out, 0x100), and(shr(160, stateWord), 0xffffffffff))
            mstore(add(out, 0x120), and(shr(200, stateWord), 0xffffffffff))
            let retSize := 0x160
            switch full
            case 0 {
                mstore(add(out, 0x140), lastTransitionId)
            }
            default {
                let firstTransitionId := and(shr(40, stateWord), 0xffffffffff)
                mstore(0x00, firstTransitionId)
                mstore(0x20, transitions.slot)
                let firstSlot := keccak256(0x00, 0x40)
                let first0 := sload(firstSlot)
                let authSlot := firstSlot
                if iszero(eq(firstTransitionId, lastTransitionId)) {
                    mstore(0x00, lastTransitionId)
                    mstore(0x20, transitions.slot)
                    let lastSlot := keccak256(0x00, 0x40)
                    if iszero(and(shr(216, sload(lastSlot)), 0xff)) {
                        authSlot := lastSlot
                    }
                }
                mstore(add(out, 0x140), sload(add(authSlot, 2)))
                mstore(add(out, 0x160), lastTransitionId)
                mstore(add(out, 0x180), and(sload(add(firstSlot, 5)), 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(out, 0x1a0), and(shr(144, first0), 0xffffffffffff))
                retSize := 0x1c0
            }
            return(out, retSize)
        }
    }

    /// @notice Lean dependency-verification state word and package scope without governedObjects subject lookup.
    function fetchSourceStateTuple(uint256 id)
        external
        view
        returns (uint256 stateWord, bytes32 appId, bytes32 workflowKey)
    {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, id)
            mstore(0x20, recognisedStates.slot)
            stateWord := sload(keccak256(0x00, 0x40))
            if iszero(and(stateWord, 0xffffffffff)) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            mstore(0x00, and(shr(120, stateWord), 0xffffffffff))
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            appId := sload(scopeSlot)
            workflowKey := sload(add(scopeSlot, 1))
        }
    }

    /// @notice Batched dependency-verification tuples (stateWord, appId, workflowKey per stateId),
    ///         caching packageScopes across consecutive states in the same package.
    function stateDependencyTupleBatch(uint256[] calldata stateIds) external view returns (uint256[] memory) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            let len := stateIds.length
            let idsOffset := stateIds.offset
            let out := mload(0x40)
            mstore(out, 0x20)
            mstore(add(out, 0x20), mul(len, 3))
            let dst := add(out, 0x40)
            let lastPkgId := 0
            let lastAppId := 0
            let lastWorkflowKey := 0
            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let id := calldataload(add(idsOffset, shl(5, i)))
                mstore(0x00, id)
                mstore(0x20, recognisedStates.slot)
                let stateWord := sload(keccak256(0x00, 0x40))
                if iszero(and(stateWord, 0xffffffffff)) {
                    mstore(0x00, unknownRefSelector)
                    mstore(0x04, id)
                    revert(0x00, 0x24)
                }
                let pkgId := and(shr(120, stateWord), 0xffffffffff)
                if iszero(eq(pkgId, lastPkgId)) {
                    mstore(0x00, pkgId)
                    mstore(0x20, packageScopes.slot)
                    let scopeSlot := keccak256(0x00, 0x40)
                    lastAppId := sload(scopeSlot)
                    lastWorkflowKey := sload(add(scopeSlot, 1))
                    lastPkgId := pkgId
                }
                mstore(dst, stateWord)
                mstore(add(dst, 0x20), lastAppId)
                mstore(add(dst, 0x40), lastWorkflowKey)
                dst := add(dst, 0x60)
            }
            return(out, sub(dst, out))
        }
    }

    /// @notice Return a recorded transition with its own authority and actor.
    /// @dev Occurrence identifiers and original evidence come from the state; decision package/evidence come from this transition.
    function getRecognisedStateTransition(uint256 id)
        external
        view
        returns (AVACoreTypes.RecognisedStateTransitionRecord memory)
    {
        _returnRecognisedStateTransition(id);
    }

    function getRecognisedStateTransitionReference(uint256 id)
        external
        view
        returns (RecognisedStateTransitionReference memory transitionRef)
    {
        assembly ("memory-safe") {
            if iszero(1) { pop(transitionRef) }
        }
        _returnRecognisedStateTransition(id);
    }

    /// @notice Return the compact per-state chain link for a recorded transition without dynamic strings.
    function getRecognisedStateTransitionLink(uint256 id)
        external
        view
        returns (
            uint256 recognisedStateId,
            uint256 previousStateTransitionId,
            AVACoreTypes.RecognisedStateStatus fromStatus,
            AVACoreTypes.RecognisedStateStatus toStatus,
            uint64 createdAt
        )
    {
        StoredTransition storage stored = transitions[id];
        recognisedStateId = stored.recognisedStateId;
        if (recognisedStateId == 0) revert AVACoreTypes.UnknownReference(id);
        previousStateTransitionId = stored.previousStateTransitionId;
        fromStatus = stored.fromStatus;
        toStatus = stored.toStatus;
        createdAt = stored.createdAt;
    }

    function _returnRecognisedStateTransition(uint256 id) private view {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        bool full = msg.sig == this.getRecognisedStateTransition.selector;
        uint256 out;
        uint256 strSlot;
        uint256 strDst;
        assembly ("memory-safe") {
            mstore(0x00, id)
            mstore(0x20, transitions.slot)
            let trSlot := keccak256(0x00, 0x40)
            let tr0 := sload(trSlot)
            let recognisedStateId := and(tr0, 0xffffffffffff)
            if iszero(recognisedStateId) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, id)
                revert(0x00, 0x24)
            }
            mstore(0x00, recognisedStateId)
            mstore(0x20, recognisedStates.slot)
            let stateWord := sload(keccak256(0x00, 0x40))
            let packageId := and(shr(120, stateWord), 0xffffffffff)
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            let sameAuth := and(shr(216, tr0), 0xff)
            let sameActor := and(full, and(shr(224, tr0), 0xff))
            let firstSlot := 0
            if or(sameAuth, sameActor) {
                mstore(0x00, and(shr(40, stateWord), 0xffffffffff))
                mstore(0x20, transitions.slot)
                firstSlot := keccak256(0x00, 0x40)
            }
            let authSlot := trSlot
            if sameAuth { authSlot := firstSlot }
            out := mload(0x40)
            let b := out
            if full {
                mstore(out, 0x20)
                b := add(out, 0x20)
            }
            mstore(b, id)
            mstore(add(b, 0x20), recognisedStateId)
            mstore(add(b, 0x40), and(stateWord, 0xffffffffff))
            mstore(add(b, 0x60), sload(scopeSlot))
            mstore(add(b, 0x80), sload(add(scopeSlot, 1)))
            mstore(add(b, 0xa0), packageId)
            mstore(add(b, 0xc0), and(shr(48, tr0), 0xffffffffffff))
            mstore(add(b, 0xe0), sload(add(trSlot, 1)))
            mstore(add(b, 0x100), and(shr(192, tr0), 0xff))
            mstore(add(b, 0x120), and(shr(200, tr0), 0xff))
            mstore(add(b, 0x140), and(shr(208, tr0), 0xff))
            mstore(add(b, 0x160), and(shr(160, stateWord), 0xffffffffff))
            mstore(add(b, 0x180), and(shr(96, tr0), 0xffffffffffff))
            mstore(add(b, 0x1a0), sload(add(authSlot, 2)))
            mstore(add(b, 0x1c0), sload(add(trSlot, 3)))
            switch full
            case 0 {
                mstore(0x40, add(out, 0x1e0))
            }
            default {
                let actorSlot := trSlot
                if sameActor { actorSlot := firstSlot }
                mstore(add(b, 0x1e0), 0x240)
                mstore(add(b, 0x200), and(sload(add(actorSlot, 5)), 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(b, 0x220), and(shr(144, tr0), 0xffffffffffff))
                let uriSlot := and(shr(232, tr0), 0xff)
                switch uriSlot
                case 0 { strSlot := add(trSlot, 4) }
                default { strSlot := add(scopeSlot, add(2, uriSlot)) }
                strDst := add(b, 0x240)
                mstore(0x40, strDst)
            }
        }
        uint256 retSize = full ? (_writeStorageString(strSlot, strDst) - out) : 0x1e0;
        assembly ("memory-safe") {
            return(out, retSize)
        }
    }

    function _writeStorageString(uint256 strSlot, uint256 dst) private view returns (uint256 endPtr) {
        assembly ("memory-safe") {
            let w := sload(strSlot)
            switch and(w, 1)
            case 0 {
                let len := shr(1, and(w, 0xff))
                mstore(dst, len)
                switch len
                case 0 { endPtr := add(dst, 0x20) }
                default {
                    mstore(add(dst, 0x20), and(w, not(0xff)))
                    endPtr := add(dst, 0x40)
                }
            }
            default {
                let len := shr(1, w)
                mstore(dst, len)
                let padded := and(add(len, 31), not(31))
                mstore(0x00, strSlot)
                let dataSlot := keccak256(0x00, 0x20)
                let writePtr := add(dst, 0x20)
                for { let off := 0 } lt(off, padded) { off := add(off, 0x20) } {
                    mstore(add(writePtr, off), sload(add(dataSlot, shr(5, off))))
                }
                endPtr := add(writePtr, padded)
            }
            mstore(0x40, endPtr)
        }
    }

    // Memory field order coupled to assembly calldata encoding in _applyTransition.
    struct TransitionExecution {
        bytes32 roleKey;
        AVACoreTypes.RecognisedStateStatus toStatus;
        AVACoreTypes.TransitionKind kind;
        bytes32 actionKey;
        uint256 targetVersionId;
        uint256 decisionPackageId;
        uint256 decisionEvidenceId;
        uint256 sourceRecordId;
        uint256 disclosureTargetId;
        bytes32 authorityId;
        address actor;
        bytes32 reasonHash;
        bytes32 decisionHash;
        bool allowInactiveEvidence;
        string reasonURI;
    }

    function _transition(
        uint256 stateId,
        StoredRecognisedState storage state,
        bytes32 roleKey,
        bytes32 authorityId,
        AVACoreTypes.RecognisedStateStatus toStatus,
        bytes32 reasonHash,
        string calldata reasonURI
    ) private returns (uint256 transitionId) {
        bool isVesting = msg.sig == this.vestRecognisedState.selector;
        bool isFreeze = !isVesting && toStatus == AVACoreTypes.RecognisedStateStatus.Frozen;
        AVACoreTypes.TransitionKind kind =
            isVesting ? AVACoreTypes.TransitionKind.Vesting : AVACoreTypes.TransitionKind.Generic;
        bytes32 actionKey =
            isVesting ? AVACoreTypes.ACTION_VEST_RECOGNISED_STATE : AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE;
        if (roleKey == bytes32(0) || authorityId == bytes32(0) || reasonHash == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        uint256 governedObjectId = state.governedObjectId;
        StoredGovernedObject storage obj = governedObjects[governedObjectId];
        uint256 packageId = state.packageId;
        bytes32 appId = packageScopes[packageId].appId;
        _requireAuthority(appId, roleKey, actionKey, authorityId);
        if (!isFreeze) {
            _requireObjectSubjectAndDependencies(
                governedObjectId, appId, obj.subjectId, obj.hasDependencies, authorityId
            );
        }

        transitionId = _applyTransition(
            stateId,
            state,
            obj,
            TransitionExecution({
                roleKey: roleKey,
                toStatus: toStatus,
                kind: kind,
                actionKey: actionKey,
                targetVersionId: state.lastTransitionId,
                decisionPackageId: packageId,
                decisionEvidenceId: state.evidenceReceiptId,
                sourceRecordId: 0,
                disclosureTargetId: 0,
                authorityId: authorityId,
                actor: msg.sender,
                reasonHash: reasonHash,
                decisionHash: bytes32(0),
                allowInactiveEvidence: isFreeze,
                reasonURI: reasonURI
            })
        );
    }

    function _applyTransition(
        uint256 stateId,
        StoredRecognisedState storage state,
        StoredGovernedObject storage obj,
        TransitionExecution memory exec
    ) private returns (uint256 transitionId) {
        AVACoreTypes.RecognisedStateStatus fromStatus = state.status;
        uint256 packageId = state.packageId;
        PackageScope storage scope = packageScopes[packageId];
        _validateTransitionGuard(stateId, packageId, fromStatus, exec.toStatus, exec.kind);
        {
            AVAWorkflowPolicyRouter router = POLICY_ROUTER;
            bytes4 trSel = AVAWorkflowPolicyRouter.validateTransition.selector;
            bytes32 appId = scope.appId;
            bytes32 workflowKey = scope.workflowKey;
            uint256 governedObjId = state.governedObjectId;
            bytes32 objTypeKey = obj.usesDefaultObjectType ? scope.defaultObjectTypeKey : obj.objectTypeKey;
            bytes32 subjectId = obj.subjectId;
            uint256 stageWord = uint8(state.stage);
            uint256 evidenceId = state.evidenceReceiptId;
            uint256 disclosurePolicyId = state.disclosurePolicyId;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, trSel)
                mstore(add(ptr, 0x04), appId)
                mstore(add(ptr, 0x24), workflowKey)
                mstore(add(ptr, 0x44), packageId)
                mstore(add(ptr, 0x64), mload(exec))
                mstore(add(ptr, 0x84), stateId)
                mstore(add(ptr, 0xa4), governedObjId)
                mstore(add(ptr, 0xc4), objTypeKey)
                mstore(add(ptr, 0xe4), subjectId)
                mstore(add(ptr, 0x104), stageWord)
                mstore(add(ptr, 0x124), and(fromStatus, 0xff))
                mstore(add(ptr, 0x144), and(mload(add(exec, 0x20)), 0xff))
                mstore(add(ptr, 0x164), and(mload(add(exec, 0x40)), 0xff))
                mstore(add(ptr, 0x184), mload(add(exec, 0x60)))
                mstore(add(ptr, 0x1a4), mload(add(exec, 0xe0)))
                mstore(add(ptr, 0x1c4), mload(add(exec, 0x120)))
                mstore(add(ptr, 0x1e4), and(mload(add(exec, 0x140)), 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 0x204), mload(add(exec, 0x60)))
                mstore(add(ptr, 0x224), evidenceId)
                mstore(add(ptr, 0x244), disclosurePolicyId)
                mstore(add(ptr, 0x264), mload(add(exec, 0x80)))
                mstore(add(ptr, 0x284), mload(add(exec, 0xa0)))
                mstore(add(ptr, 0x2a4), mload(add(exec, 0xc0)))
                mstore(add(ptr, 0x2c4), mload(add(exec, 0xe0)))
                mstore(add(ptr, 0x2e4), mload(add(exec, 0x100)))
                mstore(add(ptr, 0x304), mload(add(exec, 0x160)))
                mstore(add(ptr, 0x324), mload(add(exec, 0x180)))
                mstore(add(ptr, 0x344), iszero(iszero(mload(add(exec, 0x1a0)))))
                if iszero(staticcall(gas(), router, ptr, 0x364, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
            }
        }
        transitionId = _writeTransition(
            stateId,
            state,
            obj,
            TransitionWriteInput({
                fromStatus: fromStatus,
                toStatus: exec.toStatus,
                kind: exec.kind,
                decisionPackageId: exec.decisionPackageId,
                sourceRecordId: exec.sourceRecordId,
                decisionEvidenceReceiptId: exec.decisionEvidenceId,
                authorityId: exec.authorityId,
                actor: exec.actor,
                reasonHash: exec.reasonHash,
                reasonURI: exec.reasonURI
            })
        );
    }

    function _writeTransition(
        uint256 stateId,
        StoredRecognisedState storage state,
        StoredGovernedObject storage obj,
        TransitionWriteInput memory input
    ) private returns (uint256 transitionId) {
        transitionId = nextTransitionId++;
        if (
            transitionId > type(uint40).max
                || (stateId | input.decisionPackageId | input.decisionEvidenceReceiptId | block.timestamp)
                    > type(uint48).max
        ) {
            revert AVACoreTypes.InvalidState(transitionId);
        }
        uint256 firstTransitionId;
        uint256 prevTransitionId;
        uint256 packageId;
        {
            uint256 stateWord;
            assembly ("memory-safe") {
                stateWord := sload(state.slot)
            }
            firstTransitionId = (stateWord >> 40) & 0xffffffffff;
            prevTransitionId = (stateWord >> 80) & 0xffffffffff;
            packageId = (stateWord >> 120) & 0xffffffffff;
            uint256 nextStateWord = (stateWord & 0x00ffffffffffffffffffffffffffffffff0000000000ffffffffffffffffffff)
                | (firstTransitionId == 0 ? (transitionId << 40) : 0)
                | (transitionId << 80)
                | (uint256(uint8(input.toStatus)) << 248);
            assembly ("memory-safe") {
                sstore(state.slot, nextStateWord)
            }
        }
        bool sameAuthority;
        bool sameActor;
        if (firstTransitionId != 0) {
            StoredTransition storage firstTransition = transitions[firstTransitionId];
            sameAuthority = input.authorityId == firstTransition.authorityId;
            sameActor = input.actor == firstTransition.createdBy;
        }
        PackageScope storage scope = packageScopes[packageId];
        uint8 reasonURISlot;
        uint256 reasonURILen = bytes(input.reasonURI).length;
        if (reasonURILen != 0) {
            if (reasonURILen <= 31) {
                bytes32 packedURI;
                string memory uriMem = input.reasonURI;
                assembly ("memory-safe") {
                    let mask := not(sub(shl(mul(sub(32, reasonURILen), 8), 1), 1))
                    packedURI := or(and(mload(add(uriMem, 0x20)), mask), shl(1, reasonURILen))
                }
                bytes32 d0 = scope.defaultReasonURI0;
                if (d0 == bytes32(0)) {
                    scope.defaultReasonURI0 = packedURI;
                    reasonURISlot = 1;
                } else if (d0 == packedURI) {
                    reasonURISlot = 1;
                } else {
                    bytes32 d1 = scope.defaultReasonURI1;
                    if (d1 == bytes32(0)) {
                        scope.defaultReasonURI1 = packedURI;
                        reasonURISlot = 2;
                    } else if (d1 == packedURI) {
                        reasonURISlot = 2;
                    }
                }
            }
        }
        StoredTransition storage transitionRecord = transitions[transitionId];
        uint256 trSlot0 = uint256(uint48(stateId))
            | (uint256(uint48(input.decisionPackageId)) << 48)
            | (uint256(uint48(input.decisionEvidenceReceiptId)) << 96)
            | (uint256(uint48(block.timestamp)) << 144)
            | (uint256(uint8(input.fromStatus)) << 192)
            | (uint256(uint8(input.toStatus)) << 200)
            | (uint256(uint8(input.kind)) << 208)
            | (sameAuthority ? (uint256(1) << 216) : 0)
            | (sameActor ? (uint256(1) << 224) : 0)
            | (uint256(reasonURISlot) << 232);
        uint256 trSlot5 = (sameActor ? 0 : uint256(uint160(input.actor))) | (uint256(uint40(prevTransitionId)) << 160);
        assembly ("memory-safe") {
            sstore(transitionRecord.slot, trSlot0)
            sstore(add(transitionRecord.slot, 5), trSlot5)
        }
        if (!sameAuthority) transitionRecord.authorityId = input.authorityId;
        if (input.sourceRecordId != 0) transitionRecord.sourceRecordId = input.sourceRecordId;
        transitionRecord.reasonHash = input.reasonHash;
        if (reasonURILen != 0 && reasonURISlot == 0) transitionRecord.reasonURI = input.reasonURI;
        emit RecognisedStateTransitioned(
            transitionId,
            stateId,
            scope.appId,
            input.fromStatus,
            input.toStatus,
            input.kind,
            packageId,
            input.authorityId,
            input.actor
        );
        emit RecognisedStateTransitionSourceBound(transitionId, input.decisionPackageId, input.sourceRecordId);
        // An independently authorised repair records the transition without a historical domain callback.
        if (input.kind != AVACoreTypes.TransitionKind.AuthorisedRepair) {
            _callPostTransitionHook(stateId, state, obj, packageId, scope, transitionId, input);
        }
    }

    function _callPostTransitionHook(
        uint256 stateId,
        StoredRecognisedState storage state,
        StoredGovernedObject storage obj,
        uint256 packageId,
        PackageScope storage scope,
        uint256 transitionId,
        TransitionWriteInput memory input
    ) private {
        StoredPackageBindings storage b = _resolvedBindings(packageId);
        address hook = b.hook;
        if (hook == address(0)) return;
        _requireStableModule(hook, b.hookIdentity);
        IAVAPostTransitionHook(hook).onRecognisedStateTransition(
            IAVAPostTransitionHook.TransitionContext({
                appId: scope.appId,
                workflowKey: scope.workflowKey,
                packageId: packageId,
                governedObjectId: state.governedObjectId,
                recognisedStateId: stateId,
                transitionId: transitionId,
                subjectId: obj.subjectId,
                fromStatus: input.fromStatus,
                toStatus: input.toStatus,
                kind: input.kind
            })
        );
    }

    function _requireObjectInput(GovernedObjectInput calldata input) private pure {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.packageId == 0
                || input.roleKey == bytes32(0) || input.objectTypeKey == bytes32(0)
                || input.objectCommitment == bytes32(0) || input.subjectId == bytes32(0) || input.evidenceReceiptId == 0
                || input.disclosurePolicyId == 0 || input.metadataHash == bytes32(0) || input.authorityId == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
    }

    function _requireAuthority(bytes32 appId, bytes32 roleKey, bytes32 actionKey, bytes32 authorityId) private view {
        AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, appId, roleKey, actionKey, authorityId);
    }

    function _requirePermission(bytes32 appId, bytes32 roleKey, bytes32 actionKey, address account) private view {
        (bool allowed,) = AUTHORITY_MATRIX.permissionState(appId, roleKey, actionKey);
        if (!allowed) revert AVACoreTypes.NotAuthorised(account, actionKey);
    }

    function _verifiedGovernedObjectModules(GovernedObjectInput calldata input)
        private
        view
        returns (GovernedObjectModules memory modules)
    {
        (
            AVACoreRulePackageRegistry.VerifiedPackageContext memory rulePackage,
            address application,
            address attribution,
            address fieldPolicy,
            address antiAbuse,
            address evidencePolicy
        ) = RULE_PACKAGE_REGISTRY.getActiveVerifiedObjectModules(input.appId, input.workflowKey, input.packageId);
        modules = GovernedObjectModules({
            rulePackage: rulePackage,
            application: IAVAApplicationModule(application),
            attribution: IAVAAttributionModule(attribution),
            fieldPolicy: IAVAFieldPolicyModule(fieldPolicy),
            antiAbuse: IAVAAntiAbusePolicyModule(antiAbuse),
            evidencePolicy: IAVAEvidencePolicyModule(evidencePolicy)
        });
    }

    function _requireObjectSubjectAndDependencies(
        uint256 objectId,
        bytes32 appId,
        bytes32 subjectId,
        bool hasDependencies,
        bytes32 verifiedAuthorityId
    ) private view {
        if (subjectId != verifiedAuthorityId) {
            IDENTITY_REGISTRY.requireActiveSubjectReference(subjectId, appId);
        }
        if (hasDependencies) {
            DEPENDENCIES.requireCurrentForVerifiedObject(objectId, appId);
        }
    }

    function _validateTransitionGuard(
        uint256 stateId,
        uint256 packageId,
        AVACoreTypes.RecognisedStateStatus fromStatus,
        AVACoreTypes.RecognisedStateStatus toStatus,
        AVACoreTypes.TransitionKind kind
    ) private view {
        StoredPackageBindings storage b = _resolvedBindings(packageId);
        address guard = b.guardEqRequester ? b.requester : b.guard;
        if (guard == address(0)) return;
        if (!(b.guardEqRequester && msg.sig == this.requestSourceBoundTransition.selector)) {
            _requireStableModule(guard, b.guardEqRequester ? b.requesterIdentity : b.guardIdentity);
        }
        IAVATransitionGuard(guard).validateTransition(packageId, stateId, fromStatus, toStatus, kind);
    }

    function _moduleIdentity(address module) private view returns (bytes32 identityHash) {
        identityHash = IRuleModuleIdentity(module).moduleIdentityHash();
        if (identityHash == bytes32(0)) revert AVACoreTypes.InvalidState(0);
    }

    function _requireStableModule(address module, bytes32 expectedIdentityHash) private view {
        if (IRuleModuleIdentity(module).moduleIdentityHash() != expectedIdentityHash) {
            revert AVACoreTypes.InvalidState(0);
        }
    }

    function _governedObjectStorage(uint256 id) private view returns (StoredGovernedObject storage objectRecord) {
        objectRecord = governedObjects[id];
        if (objectRecord.packageId == 0) revert AVACoreTypes.UnknownReference(id);
    }

    function _recognisedStateStorage(uint256 id) private view returns (StoredRecognisedState storage state) {
        state = recognisedStates[id];
        if (state.governedObjectId == 0) revert AVACoreTypes.UnknownReference(id);
    }

    function _hash2(bytes32 a, bytes32 b) private pure returns (bytes32 hash) {
        assembly ("memory-safe") {
            mstore(0x00, a)
            mstore(0x20, b)
            hash := keccak256(0x00, 0x40)
        }
    }

    function _parentObjectContext(
        uint256 parentObjectId,
        bytes32 appId,
        AVACoreRulePackageRegistry.VerifiedPackageContext memory childPackage
    ) private view returns (ParentObjectContext memory context) {
        if (parentObjectId == 0) return context;
        StoredGovernedObject storage parent = _governedObjectStorage(parentObjectId);
        uint256 parentPkgId = parent.packageId;
        PackageScope storage parentScope = packageScopes[parentPkgId];
        bytes32 parentAppId = parentScope.appId;
        if (parentAppId != appId) revert AVACoreTypes.CrossApplicationReference(appId, parentAppId);
        bytes32 parentWorkflowKey = parentScope.workflowKey;
        if (parentPkgId != childPackage.packageId) {
            AVACoreRulePackageRegistry.VerifiedPackageContext memory parentPackage =
                RULE_PACKAGE_REGISTRY.getVerifiedPackageContext(parentPkgId);
            if (
                parentPackage.appId != parentAppId || parentPackage.workflowKey != parentWorkflowKey
                    || parentPackage.compatibilityKey != childPackage.compatibilityKey
            ) revert AVACoreTypes.InvalidState(parentObjectId);
        }
        context = ParentObjectContext({
            workflowKey: parentWorkflowKey,
            packageId: parentPkgId,
            objectTypeKey: parent.usesDefaultObjectType ? parentScope.defaultObjectTypeKey : parent.objectTypeKey,
            subjectId: parent.subjectId
        });
    }
}
