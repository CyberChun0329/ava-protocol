// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEventTime} from "../../core/AVAEventTime.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {IAVAAuthorityPolicyModule} from "../../core/interfaces/IAVACoreRuleModules.sol";
import {IRuleModuleIdentity, RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {IAVADelegationPolicy} from "../delegation/IAVADelegationPolicy.sol";

/// @notice Requires a lease in addition to live Core authority for covered workflows and scoped delegation.
/// @dev Use requires a block time strictly between the lease's start and end. Renewal has a count and duration limit.
///      An application can revoke one lease or increment the subject's epoch to invalidate all existing leases there.
contract AVALeasePolicy is IAVAAuthorityPolicyModule, IAVADelegationPolicy, RuleModuleIdentity {
    struct LeaseInput {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 subjectId;
        uint64 leasedAfter;
        uint64 leasedUntil;
        uint32 maxRenewals;
        uint64 maxRenewalExtension;
    }

    struct LeaseRecord {
        uint256 id;
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 subjectId;
        uint64 leasedAfter;
        uint64 leasedUntil;
        uint64 maxRenewalExtension;
        uint64 subjectEpoch;
        uint32 maxRenewals;
        uint32 renewalsUsed;
        bool revoked;
    }

    struct RoleScope {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
    }

    struct StoredLeaseRecord {
        bytes32 subjectId;
        // Hot packed slot (29B): 8 + 8 + 8 + 4 + 1
        uint64 leasedAfter;
        uint64 leasedUntil;
        uint64 subjectEpoch;
        uint32 roleScopeId;
        bool revoked;
        // Renewal packed slot (16B): 8 + 4 + 4 (skipped in grantLease when zero)
        uint64 maxRenewalExtension;
        uint32 maxRenewals;
        uint32 renewalsUsed;
    }

    error NotLeaseManager(bytes32 appId, address caller);
    error ActiveLeaseAlreadyExists(uint256 existingLeaseId);
    error InvalidLeaseWindow(uint64 leasedAfter, uint64 leasedUntil, uint256 currentTimestamp);
    error InvalidRenewalBound(uint32 maxRenewals, uint64 maxRenewalExtension);
    error LeaseNotFound(uint256 leaseId);
    error LeaseInactive(uint256 leaseId);
    error LeaseRenewalLimitExceeded(uint256 leaseId, uint32 renewalsUsed, uint32 maxRenewals);
    error LeaseRenewalExtensionTooLong(uint256 leaseId, uint64 requestedExtension, uint64 maxExtension);
    error NoActiveLease(bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 subjectId);
    error LeaseTimeBoundaryBlocked(
        uint256 leaseId, uint256 currentTimestamp, uint64 leasedAfter, uint64 leasedUntil
    );

    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    address public immutable INNER_AUTHORITY_POLICY;
    bytes32 public immutable INNER_AUTHORITY_POLICY_IDENTITY;
    address public immutable INNER_DELEGATION_POLICY;
    bytes32 public immutable INNER_DELEGATION_POLICY_IDENTITY;
    bytes32 private immutable MODULE_CONFIG_HASH;

    uint256 public nextLeaseId = 1;
    mapping(uint256 => StoredLeaseRecord) private leases;
    mapping(bytes32 => uint256) public activeLeaseIdByScope;
    mapping(bytes32 => mapping(bytes32 => uint64)) public subjectLeaseEpoch;
    mapping(bytes32 => mapping(address => bool)) public leaseManagers;
    mapping(bytes32 => bool) public roleLeaseExempt;
    mapping(bytes32 => uint32) private roleScopeIdByKey;
    mapping(uint32 => RoleScope) private roleScopeById;
    uint32 private nextRoleScopeId = 1;

    event LeaseManagerUpdated(bytes32 indexed appId, address indexed manager, bool allowed);
    event RoleLeaseExemptionUpdated(
        bytes32 indexed appId, bytes32 indexed workflowKey, bytes32 indexed roleKey, bool exempt
    );
    event LeaseGranted(
        uint256 indexed leaseId,
        bytes32 indexed appId,
        bytes32 indexed subjectId,
        bytes32 workflowKey,
        bytes32 roleKey,
        uint64 leasedAfter,
        uint64 leasedUntil,
        uint32 maxRenewals,
        uint64 maxRenewalExtension
    );
    event LeaseRenewed(
        uint256 indexed leaseId,
        bytes32 indexed appId,
        bytes32 indexed subjectId,
        uint64 newLeasedUntil,
        uint32 renewalsUsed
    );
    event LeaseRevoked(
        uint256 indexed leaseId, bytes32 indexed appId, bytes32 indexed subjectId, address actor, bytes32 reasonHash
    );
    event SubjectLeasesRevoked(
        bytes32 indexed appId, bytes32 indexed subjectId, uint64 newEpoch, address actor, bytes32 reasonHash
    );

    constructor(
        AVAAuthorityMatrix authorityMatrix_,
        address innerAuthorityPolicy_,
        address innerDelegationPolicy_
    ) {
        if (!AVACoreTypes.hasContractCode(address(authorityMatrix_))) revert AVACoreTypes.EmptyValue();

        bytes32 innerAuthId = _pinOptionalIdentity(innerAuthorityPolicy_);
        bytes32 innerDelId = _pinOptionalIdentity(innerDelegationPolicy_);

        AUTHORITY_MATRIX = authorityMatrix_;
        APPLICATION_REGISTRY = authorityMatrix_.APPLICATION_REGISTRY();
        IDENTITY_REGISTRY = authorityMatrix_.IDENTITY_REGISTRY();
        INNER_AUTHORITY_POLICY = innerAuthorityPolicy_;
        INNER_AUTHORITY_POLICY_IDENTITY = innerAuthId;
        INNER_DELEGATION_POLICY = innerDelegationPolicy_;
        INNER_DELEGATION_POLICY_IDENTITY = innerDelId;
        MODULE_CONFIG_HASH = keccak256(
            abi.encode(
                address(authorityMatrix_),
                innerAuthorityPolicy_,
                innerAuthId,
                innerDelegationPolicy_,
                innerDelId
            )
        );
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }

    function setLeaseManager(bytes32 appId, address manager, bool allowed) external {
        if (appId == bytes32(0) || manager == address(0)) revert AVACoreTypes.EmptyValue();
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        leaseManagers[appId][manager] = allowed;
        emit LeaseManagerUpdated(appId, manager, allowed);
    }

    /// @notice Sets whether a workflow role is exempt from the lease requirement.
    /// @dev Roles require a lease by default. The Core authority check still applies to exempt roles.
    function setRoleLeaseExempt(bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bool exempt) external {
        if (appId == bytes32(0) || workflowKey == bytes32(0) || roleKey == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        roleLeaseExempt[_roleScopeKey(appId, workflowKey, roleKey)] = exempt;
        emit RoleLeaseExemptionUpdated(appId, workflowKey, roleKey, exempt);
    }

    function grantLease(LeaseInput calldata input) external returns (uint256 leaseId) {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.roleKey == bytes32(0)
                || input.subjectId == bytes32(0)
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        _requireLeaseManager(input.appId, msg.sender);

        if (input.leasedUntil <= block.timestamp || uint256(input.leasedUntil) <= uint256(input.leasedAfter) + 1) {
            revert InvalidLeaseWindow(input.leasedAfter, input.leasedUntil, block.timestamp);
        }
        if (input.maxRenewals > 0 && input.maxRenewalExtension == 0) {
            revert InvalidRenewalBound(input.maxRenewals, input.maxRenewalExtension);
        }

        AVAIdentityRegistry.SubjectContext memory subject =
            IDENTITY_REGISTRY.requireActiveSubjectContext(input.subjectId, input.appId);
        if (subject.roleKey != input.roleKey) {
            revert AVACoreTypes.SubjectMismatch(subject.roleKey, input.roleKey);
        }

        uint64 epoch = subjectLeaseEpoch[input.appId][input.subjectId];
        bytes32 scopeKey = _scopeKey(input.appId, input.workflowKey, input.roleKey, input.subjectId);
        uint256 existingId = activeLeaseIdByScope[scopeKey];
        if (existingId != 0 && _isLeaseUnexpiredAndUnrevoked(leases[existingId], epoch)) {
            revert ActiveLeaseAlreadyExists(existingId);
        }

        uint32 roleScopeId = _internRoleScope(input.appId, input.workflowKey, input.roleKey);
        leaseId = nextLeaseId++;
        StoredLeaseRecord storage lease = leases[leaseId];
        lease.subjectId = input.subjectId;
        lease.leasedAfter = input.leasedAfter;
        lease.leasedUntil = input.leasedUntil;
        if (epoch != 0) lease.subjectEpoch = epoch;
        lease.roleScopeId = roleScopeId;
        if (input.maxRenewals != 0 || input.maxRenewalExtension != 0) {
            lease.maxRenewalExtension = input.maxRenewalExtension;
            lease.maxRenewals = input.maxRenewals;
        }
        activeLeaseIdByScope[scopeKey] = leaseId;

        emit LeaseGranted(
            leaseId,
            input.appId,
            input.subjectId,
            input.workflowKey,
            input.roleKey,
            input.leasedAfter,
            input.leasedUntil,
            input.maxRenewals,
            input.maxRenewalExtension
        );
    }

    function renewLease(uint256 leaseId, uint64 newLeasedUntil) external {
        StoredLeaseRecord storage lease = _requireLease(leaseId);
        RoleScope storage scope = roleScopeById[lease.roleScopeId];
        bytes32 appId = scope.appId;
        _requireLeaseManager(appId, msg.sender);

        bytes32 subjectId = lease.subjectId;
        bytes32 roleKey = scope.roleKey;
        bytes32 scopeKey = _scopeKey(appId, scope.workflowKey, roleKey, subjectId);
        if (
            lease.revoked || lease.subjectEpoch != subjectLeaseEpoch[appId][subjectId]
                || activeLeaseIdByScope[scopeKey] != leaseId
        ) {
            revert LeaseInactive(leaseId);
        }
        uint64 currentAfter = lease.leasedAfter;
        uint64 currentUntil = lease.leasedUntil;
        if (AVAEventTime.compareSeconds(block.timestamp, currentUntil) != AVAEventTime.Relation.Before) {
            revert LeaseTimeBoundaryBlocked(leaseId, block.timestamp, currentAfter, currentUntil);
        }
        uint32 renewalsUsed = lease.renewalsUsed;
        uint32 maxRenewals = lease.maxRenewals;
        if (renewalsUsed >= maxRenewals) {
            revert LeaseRenewalLimitExceeded(leaseId, renewalsUsed, maxRenewals);
        }
        if (newLeasedUntil <= currentUntil) {
            revert InvalidLeaseWindow(currentAfter, newLeasedUntil, block.timestamp);
        }
        uint64 extension = newLeasedUntil - currentUntil;
        uint64 maxExt = lease.maxRenewalExtension;
        if (extension > maxExt) {
            revert LeaseRenewalExtensionTooLong(leaseId, extension, maxExt);
        }

        AVAIdentityRegistry.SubjectContext memory subject =
            IDENTITY_REGISTRY.requireActiveSubjectContext(subjectId, appId);
        if (subject.roleKey != roleKey) {
            revert AVACoreTypes.SubjectMismatch(subject.roleKey, roleKey);
        }

        lease.leasedUntil = newLeasedUntil;
        uint32 used;
        unchecked {
            used = renewalsUsed + 1;
        }
        lease.renewalsUsed = used;
        emit LeaseRenewed(leaseId, appId, subjectId, newLeasedUntil, used);
    }

    function revokeLease(uint256 leaseId, bytes32 reasonHash) external {
        if (reasonHash == bytes32(0)) revert AVACoreTypes.EmptyValue();
        StoredLeaseRecord storage lease = _requireLease(leaseId);
        RoleScope storage scope = roleScopeById[lease.roleScopeId];
        bytes32 appId = scope.appId;
        _requireLeaseManager(appId, msg.sender);
        if (lease.revoked) revert LeaseInactive(leaseId);

        lease.revoked = true;
        bytes32 subjectId = lease.subjectId;
        bytes32 scopeKey = _scopeKey(appId, scope.workflowKey, scope.roleKey, subjectId);
        if (activeLeaseIdByScope[scopeKey] == leaseId) {
            delete activeLeaseIdByScope[scopeKey];
        }
        emit LeaseRevoked(leaseId, appId, subjectId, msg.sender, reasonHash);
    }

    /// @notice Invalidates a subject's existing leases across the application's workflows and roles.
    function revokeSubjectLeases(bytes32 appId, bytes32 subjectId, bytes32 reasonHash)
        external
        returns (uint64 newEpoch)
    {
        if (appId == bytes32(0) || subjectId == bytes32(0) || reasonHash == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        _requireLeaseManager(appId, msg.sender);
        newEpoch = ++subjectLeaseEpoch[appId][subjectId];
        emit SubjectLeasesRevoked(appId, subjectId, newEpoch, msg.sender, reasonHash);
    }

    function getLease(uint256 leaseId) external view returns (LeaseRecord memory) {
        StoredLeaseRecord storage lease = _requireLease(leaseId);
        RoleScope storage scope = roleScopeById[lease.roleScopeId];
        return LeaseRecord({
            id: leaseId,
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            roleKey: scope.roleKey,
            subjectId: lease.subjectId,
            leasedAfter: lease.leasedAfter,
            leasedUntil: lease.leasedUntil,
            maxRenewalExtension: lease.maxRenewalExtension,
            subjectEpoch: lease.subjectEpoch,
            maxRenewals: lease.maxRenewals,
            renewalsUsed: lease.renewalsUsed,
            revoked: lease.revoked
        });
    }

    function isLeaseActive(uint256 leaseId) public view returns (bool) {
        StoredLeaseRecord storage lease = leases[leaseId];
        uint32 roleScopeId = lease.roleScopeId;
        if (
            roleScopeId == 0 || lease.revoked
                || lease.subjectEpoch != subjectLeaseEpoch[roleScopeById[roleScopeId].appId][lease.subjectId]
        ) {
            return false;
        }
        return _isWithinStrictWindow(lease.leasedAfter, lease.leasedUntil);
    }

    function hasActiveLease(bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 subjectId)
        public
        view
        returns (bool)
    {
        uint256 leaseId = activeLeaseIdByScope[_scopeKey(appId, workflowKey, roleKey, subjectId)];
        if (leaseId == 0) return false;
        StoredLeaseRecord storage lease = leases[leaseId];
        if (lease.roleScopeId == 0 || lease.revoked || lease.subjectEpoch != subjectLeaseEpoch[appId][subjectId]) {
            return false;
        }
        return _isWithinStrictWindow(lease.leasedAfter, lease.leasedUntil);
    }

    function isAuthorisedWithLease(
        address account,
        bytes32 appId,
        bytes32 workflowKey,
        bytes32 roleKey,
        bytes32 actionKey,
        bytes32 subjectId
    ) external view returns (bool) {
        if (!AUTHORITY_MATRIX.isAuthorisedSubject(account, appId, roleKey, actionKey, subjectId)) {
            return false;
        }
        if (roleLeaseExempt[_roleScopeKey(appId, workflowKey, roleKey)]) {
            return true;
        }
        return hasActiveLease(appId, workflowKey, roleKey, subjectId);
    }

    /// @inheritdoc IAVAAuthorityPolicyModule
    function validateAuthority(AuthorityContext calldata context) external view override {
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            context.actor, context.appId, context.roleKey, context.actionKey, context.authorityId
        );

        _enforceScopeLease(context.appId, context.workflowKey, context.roleKey, context.authorityId);

        if (INNER_AUTHORITY_POLICY != address(0)) {
            _requirePinnedIdentity(INNER_AUTHORITY_POLICY, INNER_AUTHORITY_POLICY_IDENTITY, context.packageId);
            IAVAAuthorityPolicyModule(INNER_AUTHORITY_POLICY).validateAuthority(context);
        }
    }

    /// @inheritdoc IAVADelegationPolicy
    function validateDelegation(DelegationExecutionContext calldata context) external view override {
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            context.principalAccount, context.appId, context.roleKey, context.actionKey, context.principalSubjectId
        );

        _enforceScopeLease(context.appId, context.workflowKey, context.roleKey, context.principalSubjectId);

        if (INNER_DELEGATION_POLICY != address(0)) {
            _requirePinnedIdentity(INNER_DELEGATION_POLICY, INNER_DELEGATION_POLICY_IDENTITY, context.mandateId);
            IAVADelegationPolicy(INNER_DELEGATION_POLICY).validateDelegation(context);
        }
    }

    function _enforceScopeLease(bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 subjectId) private view {
        if (roleLeaseExempt[_roleScopeKey(appId, workflowKey, roleKey)]) return;

        uint256 leaseId = activeLeaseIdByScope[_scopeKey(appId, workflowKey, roleKey, subjectId)];
        if (leaseId == 0) {
            revert NoActiveLease(appId, workflowKey, roleKey, subjectId);
        }
        StoredLeaseRecord storage lease = leases[leaseId];
        if (lease.revoked || lease.subjectEpoch != subjectLeaseEpoch[appId][subjectId]) {
            revert LeaseInactive(leaseId);
        }
        uint64 leasedAfter = lease.leasedAfter;
        uint64 leasedUntil = lease.leasedUntil;
        if (!_isWithinStrictWindow(leasedAfter, leasedUntil)) {
            revert LeaseTimeBoundaryBlocked(leaseId, block.timestamp, leasedAfter, leasedUntil);
        }
    }

    function _isWithinStrictWindow(uint64 leasedAfter, uint64 leasedUntil) private view returns (bool) {
        return AVAEventTime.compareSeconds(block.timestamp, leasedAfter) == AVAEventTime.Relation.After
            && AVAEventTime.compareSeconds(block.timestamp, leasedUntil) == AVAEventTime.Relation.Before;
    }

    function _internRoleScope(bytes32 appId, bytes32 workflowKey, bytes32 roleKey) private returns (uint32 id) {
        bytes32 key = _roleScopeKey(appId, workflowKey, roleKey);
        id = roleScopeIdByKey[key];
        if (id == 0) {
            id = nextRoleScopeId;
            if (id == type(uint32).max) revert AVACoreTypes.InvalidState(id);
            unchecked {
                nextRoleScopeId = id + 1;
            }
            roleScopeIdByKey[key] = id;
            roleScopeById[id] = RoleScope({appId: appId, workflowKey: workflowKey, roleKey: roleKey});
        }
    }

    function _isLeaseUnexpiredAndUnrevoked(StoredLeaseRecord storage lease, uint64 currentEpoch)
        private
        view
        returns (bool)
    {
        if (lease.roleScopeId == 0 || lease.revoked || lease.subjectEpoch != currentEpoch) {
            return false;
        }
        return AVAEventTime.compareSeconds(block.timestamp, lease.leasedUntil) == AVAEventTime.Relation.Before;
    }

    function _requireLease(uint256 leaseId) private view returns (StoredLeaseRecord storage lease) {
        lease = leases[leaseId];
        if (lease.roleScopeId == 0) revert LeaseNotFound(leaseId);
    }

    function _pinOptionalIdentity(address module) private view returns (bytes32 identity) {
        if (module == address(0)) return bytes32(0);
        if (!AVACoreTypes.hasContractCode(module)) revert AVACoreTypes.EmptyValue();
        identity = IRuleModuleIdentity(module).moduleIdentityHash();
        if (identity == bytes32(0)) revert AVACoreTypes.InvalidState(0);
    }

    function _requirePinnedIdentity(address module, bytes32 expectedIdentity, uint256 refId) private view {
        if (IRuleModuleIdentity(module).moduleIdentityHash() != expectedIdentity) {
            revert AVACoreTypes.InvalidState(refId);
        }
    }

    function _requireLeaseManager(bytes32 appId, address caller) private view {
        if (leaseManagers[appId][caller]) return;
        try APPLICATION_REGISTRY.requireApplicationAdmin(caller, appId) {}
        catch {
            revert NotLeaseManager(appId, caller);
        }
    }

    function _scopeKey(bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 subjectId)
        private
        pure
        returns (bytes32 key)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 0x20), workflowKey)
            mstore(add(ptr, 0x40), roleKey)
            mstore(add(ptr, 0x60), subjectId)
            key := keccak256(ptr, 0x80)
        }
    }

    function _roleScopeKey(bytes32 appId, bytes32 workflowKey, bytes32 roleKey) private pure returns (bytes32 key) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 0x20), workflowKey)
            mstore(add(ptr, 0x40), roleKey)
            key := keccak256(ptr, 0x60)
        }
    }
}
