// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IAVAApplicationModule} from "../../interfaces/IAVAApplicationModule.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "../../core/AVACapabilityKeys.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVARecognitionDependencies} from "../../core/AVARecognitionDependencies.sol";
import {
    IAVAStandingPolicyModule,
    IAVAAllocationPolicyModule,
    IAVAConsequencePolicyModule,
    IAVAAntiAbusePolicyModule
} from "../../core/interfaces/IAVACoreRuleModules.sol";
import {IAVAStandingRevision} from "../standing/IAVAStandingRevision.sol";
import {IAVADownstreamRecordSource} from "./IAVADownstreamRecordSource.sol";

abstract contract AVADownstreamRecordBase {
    struct ValidationInput {
        uint256 recognisedStateId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 subjectId;
        uint256 evidenceId;
        bytes32 recordTypeKey;
        bytes32 actionKey;
        int256 value;
    }

    struct RecordModules {
        AVACoreRulePackageRegistry.VerifiedPackageContext rulePackage;
        IAVAApplicationModule application;
        IAVAAntiAbusePolicyModule antiAbuse;
        address recordPolicy;
    }

    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
    }

    struct StoredDownstreamRecord {
        // Packed writes in _storeRecord depend on this slot/bit layout.
        uint48 recognisedStateId;
        uint48 recognisedStateTransitionId;
        uint48 packageId;
        uint48 evidenceId;
        bool authorityEqualsSubject;
        bytes32 subjectId;
        bytes32 recordTypeKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        string uri;
        address registeredBy;
        uint64 registeredAt;
        int32 value;
    }

    AVAGovernanceKernel internal immutable _GOVERNANCE_KERNEL;
    AVARecognitionDependencies private immutable DEPENDENCIES;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    mapping(uint256 => PackageScope) internal packageScopes;

    constructor(
        AVAGovernanceKernel governanceKernel_,
        AVAAuthorityMatrix authorityMatrix_,
        AVAIdentityRegistry identityRegistry_,
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_
    ) {
        _requireContract(address(governanceKernel_));
        _requireContract(address(authorityMatrix_));
        _requireContract(address(identityRegistry_));
        _requireContract(address(rulePackageRegistry_));
        _requireContract(address(evidenceRegistry_));
        if (
            address(governanceKernel_.AUTHORITY_MATRIX()) != address(authorityMatrix_)
                || address(governanceKernel_.IDENTITY_REGISTRY()) != address(identityRegistry_)
                || address(governanceKernel_.RULE_PACKAGE_REGISTRY()) != address(rulePackageRegistry_)
                || address(governanceKernel_.EVIDENCE_REGISTRY()) != address(evidenceRegistry_)
                || address(authorityMatrix_.IDENTITY_REGISTRY()) != address(identityRegistry_)
        ) {
            revert AVACoreTypes.InvalidState(0);
        }
        _GOVERNANCE_KERNEL = governanceKernel_;
        DEPENDENCIES = governanceKernel_.DEPENDENCIES();
        AUTHORITY_MATRIX = authorityMatrix_;
        IDENTITY_REGISTRY = identityRegistry_;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
        EVIDENCE_REGISTRY = evidenceRegistry_;
    }

    function GOVERNANCE_KERNEL() external view virtual returns (AVAGovernanceKernel) {
        return _GOVERNANCE_KERNEL;
    }

    function _requireContract(address target) internal view {
        if (!AVACoreTypes.hasContractCode(target)) revert AVACoreTypes.EmptyValue();
    }

    function _validateRecord(ValidationInput memory input)
        internal
        view
        returns (AVAGovernanceKernel.RecognisedStateReference memory state)
    {
        if (
            input.recognisedStateId == 0 || input.roleKey == bytes32(0) || input.authorityId == bytes32(0)
                || input.subjectId == bytes32(0) || input.evidenceId == 0 || input.recordTypeKey == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        state = _GOVERNANCE_KERNEL.getRecognisedStateReference(input.recognisedStateId);
        if (state.stage != AVACoreTypes.Stage.Verification) revert AVACoreTypes.InvalidState(state.id);
        if (state.subjectId != input.subjectId) {
            revert AVACoreTypes.SubjectMismatch(state.subjectId, input.subjectId);
        }
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, state.appId, input.roleKey, input.actionKey, input.authorityId
        );
        RecordModules memory modules = _verifiedRecordModules(state.packageId);
        if (modules.rulePackage.appId != state.appId || modules.rulePackage.workflowKey != state.workflowKey) {
            revert AVACoreTypes.InvalidState(state.packageId);
        }
        // Immutable scope/subject/evidence/disclosure fields on RecognisedStateReference are inherited from the object in Core.
        bytes32 objectTypeKey = _GOVERNANCE_KERNEL.getGovernedObjectReference(state.governedObjectId).objectTypeKey;
        _requireAllowedStatus(state.status);
        bool downgradedOrVoided = state.status == AVACoreTypes.RecognisedStateStatus.Downgraded
            || state.status == AVACoreTypes.RecognisedStateStatus.Voided;
        if (!downgradedOrVoided) {
            DEPENDENCIES.requireCurrentForVerifiedObject(state.governedObjectId, state.appId);
        }
        if (input.evidenceId == state.evidenceReceiptId || downgradedOrVoided) {
            _requireEvidence(input.evidenceId, state, downgradedOrVoided);
        } else {
            _requireEvidencePair(state.evidenceReceiptId, input.evidenceId, state);
        }
        IAVAApplicationModule.DownstreamRecordContext memory context = IAVAApplicationModule.DownstreamRecordContext({
            appId: state.appId,
            workflowKey: state.workflowKey,
            packageId: state.packageId,
            actionKey: input.actionKey,
            roleKey: input.roleKey,
            recognisedStateId: state.id,
            governedObjectId: state.governedObjectId,
            objectTypeKey: objectTypeKey,
            subjectId: input.subjectId,
            evidenceReceiptId: input.evidenceId,
            recordTypeKey: input.recordTypeKey,
            authorityId: input.authorityId,
            actor: msg.sender
        });
        modules.application.validateDownstreamRecord(context);
        if (address(modules.antiAbuse) != address(0)) {
            modules.antiAbuse
                .validateAntiAbuse(
                    IAVAAntiAbusePolicyModule.AntiAbuseContext({
                        appId: state.appId,
                        workflowKey: state.workflowKey,
                        packageId: state.packageId,
                        actionKey: input.actionKey,
                        roleKey: input.roleKey,
                        targetId: state.id,
                        targetTypeKey: input.recordTypeKey,
                        actorSubjectId: input.authorityId,
                        targetSubjectId: input.subjectId,
                        authorityId: input.authorityId,
                        actor: msg.sender
                    })
                );
        }
        _validateRecordPolicy(modules.recordPolicy, context, input.value);
    }

    function _storeRecord(
        StoredDownstreamRecord storage stored,
        AVAGovernanceKernel.RecognisedStateReference memory state,
        uint256 evidenceId,
        bytes32 subjectId,
        bytes32 recordTypeKey,
        bytes32 authorityId,
        bytes32 reasonHash,
        string calldata uri,
        int32 value
    ) internal {
        if ((state.id | state.lastTransitionId | state.packageId | evidenceId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(state.id);
        }
        PackageScope storage scope = packageScopes[state.packageId];
        if (scope.appId == bytes32(0)) {
            scope.appId = state.appId;
            scope.workflowKey = state.workflowKey;
        }
        bool authEqSubject = authorityId == subjectId;
        uint256 slot0 = state.id | (state.lastTransitionId << 48) | (state.packageId << 96) | (evidenceId << 144)
            | (authEqSubject ? (uint256(1) << 192) : 0);
        uint256 slot6 = uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint32(value)) << 224);
        assembly ("memory-safe") {
            let s := stored.slot
            sstore(s, slot0)
            sstore(add(s, 6), slot6)
        }
        stored.subjectId = subjectId;
        stored.recordTypeKey = recordTypeKey;
        if (!authEqSubject) stored.authorityId = authorityId;
        stored.reasonHash = reasonHash;
        if (bytes(uri).length != 0) stored.uri = uri;
    }

    function _buildDownstreamSource(
        StoredDownstreamRecord storage record,
        uint256 id,
        bytes32 sourceTypeKey,
        uint256 units
    ) internal view returns (IAVADownstreamRecordSource.DownstreamSourceContext memory context) {
        uint256 stateId = record.recognisedStateId;
        if (stateId == 0) revert AVACoreTypes.UnknownReference(id);
        uint256 packageId = record.packageId;
        PackageScope storage scope = packageScopes[packageId];
        context = IAVADownstreamRecordSource.DownstreamSourceContext({
            id: id,
            sourceTypeKey: sourceTypeKey,
            recognisedStateId: stateId,
            recognisedStateTransitionId: record.recognisedStateTransitionId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: packageId,
            subjectId: record.subjectId,
            evidenceId: record.evidenceId,
            recordTypeKey: record.recordTypeKey,
            units: units
        });
    }

    function _recordCapabilityKey() internal pure virtual returns (bytes32);

    function _validateRecordPolicy(
        address recordPolicy,
        IAVAApplicationModule.DownstreamRecordContext memory context,
        int256 value
    ) internal view virtual;

    function _requireAllowedStatus(AVACoreTypes.RecognisedStateStatus status) internal pure virtual {
        if (
            status != AVACoreTypes.RecognisedStateStatus.Vested && status != AVACoreTypes.RecognisedStateStatus.Restored
                && status != AVACoreTypes.RecognisedStateStatus.Downgraded
                && status != AVACoreTypes.RecognisedStateStatus.Voided
        ) {
            revert AVACoreTypes.InvalidState(uint256(status));
        }
    }

    function _verifiedRecordModules(uint256 packageId) private view returns (RecordModules memory modules) {
        bytes32[] memory keys = new bytes32[](3);
        keys[0] = AVACapabilityKeys.APPLICATION;
        keys[1] = AVACapabilityKeys.ANTI_ABUSE;
        keys[2] = _recordCapabilityKey();
        (AVACoreRulePackageRegistry.VerifiedPackageContext memory rulePackage, address[] memory addresses) =
            RULE_PACKAGE_REGISTRY.getVerifiedModulesCompact(packageId, keys);
        if (addresses[2] == address(0)) revert AVACoreTypes.UnknownReference(packageId);
        modules = RecordModules({
            rulePackage: rulePackage,
            application: IAVAApplicationModule(addresses[0]),
            antiAbuse: IAVAAntiAbusePolicyModule(addresses[1]),
            recordPolicy: addresses[2]
        });
    }

    function _requireEvidence(
        uint256 evidenceId,
        AVAGovernanceKernel.RecognisedStateReference memory state,
        bool downgradedOrVoided
    ) private view {
        (bytes32 evAppId, bytes32 evWorkflowKey,, bytes32 evSubjectId, uint256 evDisclosureId) = downgradedOrVoided
            ? EVIDENCE_REGISTRY.requireUsableCorrectionEvidenceReferenceForPackage(evidenceId, state.packageId)
            : EVIDENCE_REGISTRY.requireUsableEvidenceReferenceForPackage(evidenceId, state.packageId);
        if (
            evAppId != state.appId || evWorkflowKey != state.workflowKey || evSubjectId != state.subjectId
                || evDisclosureId != state.disclosurePolicyId
        ) {
            revert AVACoreTypes.InvalidState(evidenceId);
        }
    }

    function _requireEvidencePair(
        uint256 firstEvidenceId,
        uint256 secondEvidenceId,
        AVAGovernanceKernel.RecognisedStateReference memory state
    ) private view {
        uint256[] memory evidenceIds = new uint256[](2);
        uint256[] memory packageIds = new uint256[](2);
        evidenceIds[0] = firstEvidenceId;
        evidenceIds[1] = secondEvidenceId;
        packageIds[0] = state.packageId;
        packageIds[1] = state.packageId;
        (
            bytes32[] memory evAppIds,
            bytes32[] memory evWorkflowKeys,
            ,
            bytes32[] memory evSubjectIds,
            uint256[] memory evDisclosureIds
        ) = EVIDENCE_REGISTRY.requireUsableEvidenceReferencesForPackages(evidenceIds, packageIds);
        for (uint256 i; i < 2;) {
            if (
                evAppIds[i] != state.appId || evWorkflowKeys[i] != state.workflowKey
                    || evSubjectIds[i] != state.subjectId || evDisclosureIds[i] != state.disclosurePolicyId
            ) {
                revert AVACoreTypes.InvalidState(evidenceIds[i]);
            }
            unchecked {
                ++i;
            }
        }
    }
}

contract AVAStandingRecordExtension is AVADownstreamRecordBase {
    int256 public constant MAX_ABSOLUTE_DELTA = 1_000_000;
    bytes32 private constant STANDING_UPDATE_SOURCE = keccak256("ava.standing-update-record.v1");
    IAVAStandingRevision public immutable REVISION_REGISTRY;

    struct StandingInput {
        uint256 recognisedStateId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 subjectId;
        uint256 evidenceId;
        bytes32 dimensionKey;
        int256 delta;
        bytes32 reasonHash;
        string uri;
    }

    struct StandingUpdateRecord {
        uint256 id;
        uint256 recognisedStateId;
        uint256 recognisedStateTransitionId;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 subjectId;
        uint256 evidenceId;
        bytes32 dimensionKey;
        int256 delta;
        bytes32 authorityId;
        bytes32 reasonHash;
        string uri;
        address registeredBy;
        uint64 registeredAt;
    }

    mapping(uint256 => StoredDownstreamRecord) private standingUpdates;
    mapping(bytes32 => uint256) private standingUpdateIdByStateVersionDimension;
    uint256 public nextStandingUpdateId = 1;

    event StandingUpdateRecorded(
        uint256 indexed id,
        uint256 indexed recognisedStateId,
        bytes32 indexed subjectId,
        uint256 packageId,
        bytes32 dimensionKey,
        int256 delta,
        address registeredBy
    );

    constructor(
        AVAGovernanceKernel governanceKernel_,
        AVAAuthorityMatrix authorityMatrix_,
        AVAIdentityRegistry identityRegistry_,
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_,
        IAVAStandingRevision revisionRegistry_
    )
        AVADownstreamRecordBase(
            governanceKernel_, authorityMatrix_, identityRegistry_, rulePackageRegistry_, evidenceRegistry_
        )
    {
        if (address(revisionRegistry_) != address(0)) {
            _requireContract(address(revisionRegistry_));
            if (address(revisionRegistry_.GOVERNANCE_KERNEL()) != address(governanceKernel_)) {
                revert AVACoreTypes.InvalidState(0);
            }
        }
        REVISION_REGISTRY = revisionRegistry_;
    }

    function recordStandingUpdate(StandingInput calldata input) external returns (uint256 id) {
        if (
            input.delta == 0 || input.delta > MAX_ABSOLUTE_DELTA || input.delta < -MAX_ABSOLUTE_DELTA
                || input.reasonHash == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        AVAGovernanceKernel.RecognisedStateReference memory state = _validateRecord(
            ValidationInput({
                recognisedStateId: input.recognisedStateId,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                subjectId: input.subjectId,
                evidenceId: input.evidenceId,
                recordTypeKey: input.dimensionKey,
                actionKey: AVACoreTypes.ACTION_RECORD_STANDING_UPDATE,
                value: input.delta
            })
        );
        bytes32 inputKey;
        uint256 pkgId = state.packageId;
        uint256 stateId = state.id;
        uint256 transitionId = state.lastTransitionId;
        bytes32 subjectId = input.subjectId;
        bytes32 dimensionKey = input.dimensionKey;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, pkgId)
            mstore(add(ptr, 0x20), stateId)
            mstore(add(ptr, 0x40), transitionId)
            mstore(add(ptr, 0x60), subjectId)
            mstore(add(ptr, 0x80), dimensionKey)
            inputKey := keccak256(ptr, 0xa0)
        }
        uint256 existingId = standingUpdateIdByStateVersionDimension[inputKey];
        if (existingId != 0) revert AVACoreTypes.InvalidState(existingId);
        id = nextStandingUpdateId++;
        _storeRecord(
            standingUpdates[id],
            state,
            input.evidenceId,
            subjectId,
            dimensionKey,
            input.authorityId,
            input.reasonHash,
            input.uri,
            int32(input.delta)
        );
        standingUpdateIdByStateVersionDimension[inputKey] = id;
        if (address(REVISION_REGISTRY) != address(0)) {
            REVISION_REGISTRY.advanceRevision(state.appId, pkgId, state.subjectId, STANDING_UPDATE_SOURCE, id);
        }
        emit StandingUpdateRecorded(id, stateId, subjectId, pkgId, dimensionKey, input.delta, msg.sender);
    }

    function getStandingUpdate(uint256 id) external view returns (StandingUpdateRecord memory record) {
        StoredDownstreamRecord storage stored = standingUpdates[id];
        uint256 stateId = stored.recognisedStateId;
        if (stateId == 0) revert AVACoreTypes.UnknownReference(id);
        uint256 packageId = stored.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 subjectId = stored.subjectId;
        record = StandingUpdateRecord({
            id: id,
            recognisedStateId: stateId,
            recognisedStateTransitionId: stored.recognisedStateTransitionId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: packageId,
            subjectId: subjectId,
            evidenceId: stored.evidenceId,
            dimensionKey: stored.recordTypeKey,
            delta: stored.value,
            authorityId: stored.authorityEqualsSubject ? subjectId : stored.authorityId,
            reasonHash: stored.reasonHash,
            uri: stored.uri,
            registeredBy: stored.registeredBy,
            registeredAt: stored.registeredAt
        });
    }

    function _recordCapabilityKey() internal pure override returns (bytes32) {
        return AVACapabilityKeys.STANDING;
    }

    function _validateRecordPolicy(
        address recordPolicy,
        IAVAApplicationModule.DownstreamRecordContext memory context,
        int256 value
    ) internal view override {
        IAVAStandingPolicyModule(recordPolicy)
            .validateStanding(IAVAStandingPolicyModule.StandingPolicyContext({record: context, delta: value}));
    }
}

contract AVAAllocationRecordExtension is AVADownstreamRecordBase, IAVADownstreamRecordSource {
    uint256 public constant MAX_ALLOCATION_UNITS = 1_000_000;
    bytes32 public constant SOURCE_TYPE_KEY = keccak256("ava.extension.allocation-record-source.v1");

    struct AllocationInput {
        uint256 recognisedStateId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 subjectId;
        uint256 evidenceId;
        bytes32 allocationKindKey;
        uint256 units;
        bytes32 reasonHash;
        string uri;
    }

    struct AllocationRecord {
        uint256 id;
        uint256 recognisedStateId;
        uint256 recognisedStateTransitionId;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 subjectId;
        uint256 evidenceId;
        bytes32 allocationKindKey;
        uint256 units;
        bytes32 authorityId;
        bytes32 reasonHash;
        string uri;
        address registeredBy;
        uint64 registeredAt;
    }

    mapping(uint256 => StoredDownstreamRecord) private allocations;
    uint256 public nextAllocationId = 1;

    event AllocationRecorded(
        uint256 indexed id,
        uint256 indexed recognisedStateId,
        bytes32 indexed subjectId,
        uint256 packageId,
        bytes32 allocationKindKey,
        uint256 units,
        address registeredBy
    );

    constructor(
        AVAGovernanceKernel governanceKernel_,
        AVAAuthorityMatrix authorityMatrix_,
        AVAIdentityRegistry identityRegistry_,
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_
    )
        AVADownstreamRecordBase(
            governanceKernel_, authorityMatrix_, identityRegistry_, rulePackageRegistry_, evidenceRegistry_
        )
    {}

    function recordAllocation(AllocationInput calldata input) external returns (uint256 id) {
        if (input.units == 0 || input.units > MAX_ALLOCATION_UNITS || input.reasonHash == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        AVAGovernanceKernel.RecognisedStateReference memory state = _validateRecord(
            ValidationInput({
                recognisedStateId: input.recognisedStateId,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                subjectId: input.subjectId,
                evidenceId: input.evidenceId,
                recordTypeKey: input.allocationKindKey,
                actionKey: AVACoreTypes.ACTION_RECORD_ALLOCATION,
                value: int256(input.units)
            })
        );
        id = nextAllocationId++;
        _storeRecord(
            allocations[id],
            state,
            input.evidenceId,
            input.subjectId,
            input.allocationKindKey,
            input.authorityId,
            input.reasonHash,
            input.uri,
            int32(int256(input.units))
        );
        emit AllocationRecorded(
            id, state.id, input.subjectId, state.packageId, input.allocationKindKey, input.units, msg.sender
        );
    }

    function getAllocation(uint256 id) external view returns (AllocationRecord memory record) {
        StoredDownstreamRecord storage stored = allocations[id];
        uint256 stateId = stored.recognisedStateId;
        if (stateId == 0) revert AVACoreTypes.UnknownReference(id);
        uint256 packageId = stored.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 subjectId = stored.subjectId;
        record = AllocationRecord({
            id: id,
            recognisedStateId: stateId,
            recognisedStateTransitionId: stored.recognisedStateTransitionId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: packageId,
            subjectId: subjectId,
            evidenceId: stored.evidenceId,
            allocationKindKey: stored.recordTypeKey,
            units: uint32(stored.value),
            authorityId: stored.authorityEqualsSubject ? subjectId : stored.authorityId,
            reasonHash: stored.reasonHash,
            uri: stored.uri,
            registeredBy: stored.registeredBy,
            registeredAt: stored.registeredAt
        });
    }

    function GOVERNANCE_KERNEL()
        external
        view
        override(AVADownstreamRecordBase, IAVADownstreamRecordSource)
        returns (AVAGovernanceKernel)
    {
        return _GOVERNANCE_KERNEL;
    }

    function getDownstreamSource(uint256 id)
        external
        view
        override
        returns (IAVADownstreamRecordSource.DownstreamSourceContext memory context)
    {
        StoredDownstreamRecord storage record = allocations[id];
        context = _buildDownstreamSource(record, id, SOURCE_TYPE_KEY, uint32(record.value));
    }

    function _recordCapabilityKey() internal pure override returns (bytes32) {
        return AVACapabilityKeys.ALLOCATION;
    }

    function _requireAllowedStatus(AVACoreTypes.RecognisedStateStatus status) internal pure override {
        if (
            status != AVACoreTypes.RecognisedStateStatus.Vested && status != AVACoreTypes.RecognisedStateStatus.Restored
        ) {
            revert AVACoreTypes.InvalidState(uint256(status));
        }
    }

    function _validateRecordPolicy(
        address recordPolicy,
        IAVAApplicationModule.DownstreamRecordContext memory context,
        int256 value
    ) internal view override {
        IAVAAllocationPolicyModule(recordPolicy)
            .validateAllocation(
                IAVAAllocationPolicyModule.AllocationPolicyContext({record: context, units: uint256(value)})
            );
    }
}

contract AVAConsequenceRecordExtension is AVADownstreamRecordBase, IAVADownstreamRecordSource {
    bytes32 public constant SOURCE_TYPE_KEY = keccak256("ava.extension.consequence-record-source.v1");

    struct ConsequenceInput {
        uint256 recognisedStateId;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 subjectId;
        uint256 evidenceId;
        bytes32 consequenceKindKey;
        bytes32 reasonHash;
        string uri;
    }

    struct ConsequenceRecord {
        uint256 id;
        uint256 recognisedStateId;
        uint256 recognisedStateTransitionId;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 subjectId;
        uint256 evidenceId;
        bytes32 consequenceKindKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        string uri;
        address registeredBy;
        uint64 registeredAt;
    }

    mapping(uint256 => StoredDownstreamRecord) private consequences;
    uint256 public nextConsequenceId = 1;

    event ConsequenceRecorded(
        uint256 indexed id,
        uint256 indexed recognisedStateId,
        bytes32 indexed subjectId,
        uint256 packageId,
        bytes32 consequenceKindKey,
        address registeredBy
    );

    constructor(
        AVAGovernanceKernel governanceKernel_,
        AVAAuthorityMatrix authorityMatrix_,
        AVAIdentityRegistry identityRegistry_,
        AVACoreRulePackageRegistry rulePackageRegistry_,
        AVAEvidenceRegistry evidenceRegistry_
    )
        AVADownstreamRecordBase(
            governanceKernel_, authorityMatrix_, identityRegistry_, rulePackageRegistry_, evidenceRegistry_
        )
    {}

    function recordConsequence(ConsequenceInput calldata input) external returns (uint256 id) {
        if (input.reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        AVAGovernanceKernel.RecognisedStateReference memory state = _validateRecord(
            ValidationInput({
                recognisedStateId: input.recognisedStateId,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                subjectId: input.subjectId,
                evidenceId: input.evidenceId,
                recordTypeKey: input.consequenceKindKey,
                actionKey: AVACoreTypes.ACTION_RECORD_CONSEQUENCE,
                value: 0
            })
        );
        id = nextConsequenceId++;
        _storeRecord(
            consequences[id],
            state,
            input.evidenceId,
            input.subjectId,
            input.consequenceKindKey,
            input.authorityId,
            input.reasonHash,
            input.uri,
            0
        );
        emit ConsequenceRecorded(id, state.id, input.subjectId, state.packageId, input.consequenceKindKey, msg.sender);
    }

    function getConsequence(uint256 id) external view returns (ConsequenceRecord memory record) {
        StoredDownstreamRecord storage stored = consequences[id];
        uint256 stateId = stored.recognisedStateId;
        if (stateId == 0) revert AVACoreTypes.UnknownReference(id);
        uint256 packageId = stored.packageId;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 subjectId = stored.subjectId;
        record = ConsequenceRecord({
            id: id,
            recognisedStateId: stateId,
            recognisedStateTransitionId: stored.recognisedStateTransitionId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: packageId,
            subjectId: subjectId,
            evidenceId: stored.evidenceId,
            consequenceKindKey: stored.recordTypeKey,
            authorityId: stored.authorityEqualsSubject ? subjectId : stored.authorityId,
            reasonHash: stored.reasonHash,
            uri: stored.uri,
            registeredBy: stored.registeredBy,
            registeredAt: stored.registeredAt
        });
    }

    function GOVERNANCE_KERNEL()
        external
        view
        override(AVADownstreamRecordBase, IAVADownstreamRecordSource)
        returns (AVAGovernanceKernel)
    {
        return _GOVERNANCE_KERNEL;
    }

    function getDownstreamSource(uint256 id)
        external
        view
        override
        returns (IAVADownstreamRecordSource.DownstreamSourceContext memory context)
    {
        context = _buildDownstreamSource(consequences[id], id, SOURCE_TYPE_KEY, 0);
    }

    function _recordCapabilityKey() internal pure override returns (bytes32) {
        return AVACapabilityKeys.CONSEQUENCE;
    }

    function _validateRecordPolicy(
        address recordPolicy,
        IAVAApplicationModule.DownstreamRecordContext memory context,
        int256
    ) internal view override {
        IAVAConsequencePolicyModule(recordPolicy).validateConsequence(context);
    }
}
