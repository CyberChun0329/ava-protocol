// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";

interface IAVAGovernedDisclosure {
    function PRIVACY_REGISTRY() external view returns (address);
    function isGrantCurrent(uint256 requestId) external view returns (bool);
    function grantEffectHash(uint256 requestId) external view returns (bytes32);
}

/// @notice Application-scoped disclosure policies and expiring access grants.
/// @dev Grant records are public. The off-chain gateway authenticates the reader and controls delivery.
contract AVAPrivacyRegistry {
    bytes32 public constant MANAGE_POLICY = keccak256("ava.privacy.manage-policy.v1");
    bytes32 public constant MANAGE_CASE = keccak256("ava.privacy.manage-case.v1");
    bytes32 public constant REGISTER_RESOURCE = keccak256("ava.privacy.register-resource.v1");
    bytes32 public constant GRANT_ACCESS = keccak256("ava.privacy.grant-access.v1");
    uint256 public constant MAX_RULES = 64;
    uint256 public constant MAX_GRANTS = 64;

    struct Rule {
        bytes32 materialClass;
        bytes32 readerRole;
        bytes32 purpose;
        uint32 phaseMask;
        uint64 maxLeaseSeconds;
        address allocationExecutor;
    }

    struct RuleKey {
        bytes32 materialClass;
        bytes32 readerRole;
        bytes32 purpose;
    }

    struct StoredPolicy {
        bytes32 appId;
        bool deactivated;
        RuleKey[] ruleKeys;
    }

    struct CaseRecord {
        bytes32 appId;
        uint64 policyId;
        uint8 phase;
    }

    struct Resource {
        bytes32 caseId;
        bytes32 materialClass;
        bytes32 ciphertextHash;
        bool deactivated;
    }

    struct Membership { // Packed write in setMember depends on this slot/bit layout.
        uint64 expiresAt;
        uint64 generation;
    }

    struct Grant { // Packed write in _applyGrant depends on this slot/bit layout.
        uint64 expiresAt;
        uint64 membershipGeneration;
        uint64 requestId;
        uint64 revision;
    }

    struct GrantInput {
        bytes32 resourceId;
        bytes32 persona;
        bytes32 readerRole;
        bytes32 purpose;
        uint64 expiresAt;
    }

    struct StoredRuleConfig {
        uint32 phaseMask;
        uint64 maxLeaseSeconds;
        address allocationExecutor;
    }

    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    uint256 public nextPolicyId = 1;
    mapping(uint256 => StoredPolicy) private policies;
    mapping(uint256 => mapping(bytes32 => StoredRuleConfig)) private policyRules;
    mapping(bytes32 => CaseRecord) private cases;
    mapping(bytes32 => Resource) private resources;
    mapping(bytes32 => Membership) private memberships;
    mapping(bytes32 => Grant) private grants;

    event PolicyPublished(uint256 indexed policyId, bytes32 indexed appId, bytes32 authorityId);
    event PolicyDeactivated(uint256 indexed policyId, bytes32 authorityId);
    event CaseOpened(bytes32 indexed caseId, bytes32 indexed appId, uint256 indexed policyId, bytes32 authorityId);
    event PhaseAdvanced(bytes32 indexed caseId, uint8 phase, bytes32 authorityId);
    event MemberConfigured(
        bytes32 indexed caseId,
        bytes32 indexed persona,
        bytes32 indexed readerRole,
        uint64 expiresAt,
        uint256 generation,
        bytes32 authorityId
    );
    event ResourceRegistered(
        bytes32 indexed resourceId,
        bytes32 indexed caseId,
        bytes32 materialClass,
        bytes32 ciphertextHash,
        bytes32 authorityId
    );
    event ResourceDeactivated(bytes32 indexed resourceId, bytes32 authorityId);
    event AccessConfigured(
        bytes32 indexed resourceId,
        bytes32 indexed persona,
        bytes32 indexed readerRole,
        bytes32 purpose,
        uint64 expiresAt,
        uint256 membershipGeneration,
        bytes32 authorityId
    );

    constructor(AVAAuthorityMatrix authorityMatrix_) {
        if (!AVACoreTypes.hasContractCode(address(authorityMatrix_))) revert AVACoreTypes.EmptyValue();
        AUTHORITY_MATRIX = authorityMatrix_;
    }

    function publishPolicy(bytes32 appId, bytes32 roleKey, bytes32 authorityId, Rule[] calldata rules)
        external
        returns (uint256 policyId)
    {
        _authorise(appId, roleKey, MANAGE_POLICY, authorityId);
        uint256 len = rules.length;
        if (len == 0 || len > MAX_RULES) revert AVACoreTypes.InvalidState(len);
        policyId = nextPolicyId++;
        StoredPolicy storage policy = policies[policyId];
        policy.appId = appId;
        address lastExecutor;
        for (uint256 i; i < len;) {
            Rule calldata rule = rules[i];
            _readerValues(rule.materialClass, rule.readerRole, rule.purpose);
            if (rule.phaseMask == 0 || rule.maxLeaseSeconds == 0) revert AVACoreTypes.InvalidState(i);
            address exec = rule.allocationExecutor;
            if (exec != address(0) && exec != lastExecutor) {
                if (
                    !AVACoreTypes.hasContractCode(exec)
                        || IAVAGovernedDisclosure(exec).PRIVACY_REGISTRY() != address(this)
                ) revert AVACoreTypes.InvalidState(i);
                lastExecutor = exec;
            }
            bytes32 key = _ruleKey(rule.materialClass, rule.readerRole, rule.purpose);
            if (policyRules[policyId][key].phaseMask != 0) revert AVACoreTypes.InvalidState(i);
            policyRules[policyId][key] = StoredRuleConfig(rule.phaseMask, rule.maxLeaseSeconds, exec);
            policy.ruleKeys.push(RuleKey(rule.materialClass, rule.readerRole, rule.purpose));
            unchecked {
                ++i;
            }
        }
        emit PolicyPublished(policyId, appId, authorityId);
    }

    function openCase(bytes32 caseId, bytes32 appId, uint256 policyId, bytes32 roleKey, bytes32 authorityId) external {
        if (caseId == bytes32(0)) revert AVACoreTypes.EmptyValue();
        _authorise(appId, roleKey, MANAGE_CASE, authorityId);
        StoredPolicy storage policy = _policy(policyId);
        if (policy.deactivated || cases[caseId].appId != bytes32(0)) revert AVACoreTypes.InvalidState(policyId);
        if (policy.appId != appId) revert AVACoreTypes.CrossApplicationReference(appId, policy.appId);
        if (policyId > type(uint64).max) revert AVACoreTypes.InvalidState(policyId);
        CaseRecord storage caseRecord = cases[caseId];
        caseRecord.appId = appId;
        caseRecord.policyId = uint64(policyId);
        emit CaseOpened(caseId, appId, policyId, authorityId);
    }

    /// @notice Advances the disclosure phase without changing the recognised state.
    function advancePhase(bytes32 caseId, uint8 phase, bytes32 roleKey, bytes32 authorityId) external {
        CaseRecord storage caseRecord = _case(caseId);
        _authorise(caseRecord.appId, roleKey, MANAGE_CASE, authorityId);
        if (phase > 31 || phase <= caseRecord.phase) revert AVACoreTypes.InvalidState(phase);
        caseRecord.phase = phase;
        emit PhaseAdvanced(caseId, phase, authorityId);
    }

    /// @dev Renewing or changing a membership invalidates all grants from its previous generation.
    /// Set expiresAt to zero to disable membership.
    function setMember(
        bytes32 caseId,
        bytes32 persona,
        bytes32 readerRole,
        uint64 expiresAt,
        bool enabled,
        bytes32 roleKey,
        bytes32 authorityId
    ) external {
        CaseRecord storage caseRecord = _case(caseId);
        _authorise(caseRecord.appId, roleKey, MANAGE_CASE, authorityId);
        if (persona == bytes32(0) || readerRole == bytes32(0)) revert AVACoreTypes.EmptyValue();
        if (enabled) {
            if (policies[caseRecord.policyId].deactivated || expiresAt <= block.timestamp) {
                revert AVACoreTypes.InvalidState(expiresAt);
            }
        } else if (expiresAt != 0) {
            revert AVACoreTypes.InvalidState(expiresAt);
        }
        Membership storage member = memberships[_memberKey(caseId, persona, readerRole)];
        uint64 nextGeneration = member.generation + 1;
        // Pack single-slot Membership layout: expiresAt << 0 | generation << 64.
        uint256 packedMember = uint256(expiresAt) | (uint256(nextGeneration) << 64);
        assembly ("memory-safe") {
            sstore(member.slot, packedMember)
        }
        emit MemberConfigured(caseId, persona, readerRole, expiresAt, nextGeneration, authorityId);
    }

    function registerResource(
        bytes32 resourceId,
        bytes32 caseId,
        bytes32 materialClass,
        bytes32 ciphertextHash,
        bytes32 roleKey,
        bytes32 authorityId
    ) external {
        bool activePolicy = _registrationPolicy(caseId, roleKey, authorityId);
        _registerResource(resourceId, caseId, materialClass, ciphertextHash, authorityId, activePolicy);
    }

    struct ResourceRegistration {
        bytes32 resourceId;
        bytes32 materialClass;
        bytes32 ciphertextHash;
    }

    /// @notice Registers two resources for one case and controller.
    function registerResourcePair(
        bytes32 caseId,
        ResourceRegistration[2] calldata registrations,
        bytes32 roleKey,
        bytes32 authorityId
    ) external {
        bool activePolicy = _registrationPolicy(caseId, roleKey, authorityId);
        for (uint256 i; i < 2;) {
            ResourceRegistration calldata item = registrations[i];
            _registerResource(item.resourceId, caseId, item.materialClass, item.ciphertextHash, authorityId, activePolicy);
            unchecked {
                ++i;
            }
        }
    }

    function _registrationPolicy(bytes32 caseId, bytes32 roleKey, bytes32 authorityId) private view returns (bool) {
        CaseRecord storage caseRecord = _case(caseId);
        _authorise(caseRecord.appId, roleKey, REGISTER_RESOURCE, authorityId);
        return !policies[caseRecord.policyId].deactivated;
    }

    function _registerResource(
        bytes32 resourceId,
        bytes32 caseId,
        bytes32 materialClass,
        bytes32 ciphertextHash,
        bytes32 authorityId,
        bool activePolicy
    ) private {
        _readerValues(resourceId, materialClass, ciphertextHash);
        Resource storage resource = resources[resourceId];
        if (resource.caseId != bytes32(0) || !activePolicy) {
            revert AVACoreTypes.InvalidState(uint256(resourceId));
        }
        resource.caseId = caseId;
        resource.materialClass = materialClass;
        resource.ciphertextHash = ciphertextHash;
        emit ResourceRegistered(resourceId, caseId, materialClass, ciphertextHash, authorityId);
    }

    function grantAccess(
        bytes32 resourceId,
        bytes32 persona,
        bytes32 readerRole,
        bytes32 purpose,
        uint64 expiresAt,
        bytes32 roleKey,
        bytes32 authorityId
    ) external {
        _grantAccess(resourceId, persona, readerRole, purpose, expiresAt, roleKey, authorityId, bytes32(0));
    }

    /// @notice Sets up to MAX_GRANTS ordinary access leases atomically. Each resource requires authority in its own application.
    function grantAccessMany(GrantInput[] calldata input, bytes32 roleKey, bytes32 authorityId) external {
        uint256 len = input.length;
        if (len == 0 || len > MAX_GRANTS) revert AVACoreTypes.InvalidState(len);
        bytes32 authorisedAppId;
        for (uint256 i; i < len;) {
            GrantInput calldata item = input[i];
            authorisedAppId = _grantAccess(
                item.resourceId,
                item.persona,
                item.readerRole,
                item.purpose,
                item.expiresAt,
                roleKey,
                authorityId,
                authorisedAppId
            );
            unchecked {
                ++i;
            }
        }
    }

    function _grantAccess(
        bytes32 resourceId,
        bytes32 persona,
        bytes32 readerRole,
        bytes32 purpose,
        uint64 expiresAt,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 authorisedAppId
    ) private returns (bytes32 appId) {
        Resource storage resource = _resource(resourceId);
        bytes32 caseId = resource.caseId;
        CaseRecord storage caseRecord = cases[caseId];
        appId = caseRecord.appId;
        if (appId != authorisedAppId) _authorise(appId, roleKey, GRANT_ACCESS, authorityId);
        _readerValues(persona, readerRole, purpose);
        StoredRuleConfig storage rule =
            policyRules[caseRecord.policyId][_ruleKey(resource.materialClass, readerRole, purpose)];
        if (rule.allocationExecutor != address(0) || rule.phaseMask == 0) {
            revert AVACoreTypes.InvalidState(uint256(resourceId));
        }
        Membership storage member = memberships[_memberKey(caseId, persona, readerRole)];
        // A lease can start in a later phase. canAccess checks the phase in effect at read time.
        _applyGrant(
            resource,
            caseRecord,
            rule,
            member,
            _grantKey(resourceId, persona, readerRole, purpose),
            resourceId,
            persona,
            readerRole,
            purpose,
            expiresAt,
            0,
            authorityId,
            uint256(resourceId)
        );
    }

    /// @notice Only the executor named in the rule can apply an Allocation for protected access.
    function grantAllocatedAccess(
        uint256 requestId,
        bytes32 resourceId,
        bytes32 persona,
        bytes32 readerRole,
        bytes32 purpose,
        uint64 expiresAt,
        uint256 expectedMembershipGeneration,
        uint256 expectedGrantRevision
    ) external {
        Resource storage resource = _resource(resourceId);
        bytes32 caseId = resource.caseId;
        CaseRecord storage caseRecord = cases[caseId];
        _readerValues(persona, readerRole, purpose);
        StoredRuleConfig storage rule =
            policyRules[caseRecord.policyId][_ruleKey(resource.materialClass, readerRole, purpose)];
        Membership storage member = memberships[_memberKey(caseId, persona, readerRole)];
        bytes32 grantKey = _grantKey(resourceId, persona, readerRole, purpose);
        address ruleExecutor = rule.allocationExecutor;
        if (
            requestId == 0 || ruleExecutor == address(0) || msg.sender != ruleExecutor
                || (rule.phaseMask & (uint32(1) << caseRecord.phase)) == 0
                || member.generation != expectedMembershipGeneration
                || grants[grantKey].revision != expectedGrantRevision
        ) revert AVACoreTypes.InvalidState(requestId);
        _applyGrant(
            resource,
            caseRecord,
            rule,
            member,
            grantKey,
            resourceId,
            persona,
            readerRole,
            purpose,
            expiresAt,
            requestId,
            bytes32(0),
            requestId
        );
    }

    function _applyGrant(
        Resource storage resource,
        CaseRecord storage caseRecord,
        StoredRuleConfig storage rule,
        Membership storage member,
        bytes32 grantKey,
        bytes32 resourceId,
        bytes32 persona,
        bytes32 readerRole,
        bytes32 purpose,
        uint64 expiresAt,
        uint256 requestId,
        bytes32 authorityId,
        uint256 revertId
    ) private {
        if (resource.deactivated || policies[caseRecord.policyId].deactivated || expiresAt <= block.timestamp) {
            revert AVACoreTypes.InvalidState(revertId);
        }
        uint64 memberExpiresAt = member.expiresAt;
        uint64 memberGen = member.generation;
        if (
            memberExpiresAt <= block.timestamp || expiresAt > memberExpiresAt
                || uint256(expiresAt) - block.timestamp > rule.maxLeaseSeconds || requestId > type(uint64).max
        ) revert AVACoreTypes.InvalidState(revertId);
        Grant storage grant = grants[grantKey];
        uint64 rev = grant.revision;
        if (rev == type(uint64).max) revert AVACoreTypes.InvalidState(revertId);
        // Pack single-slot Grant layout: expiresAt << 0 | membershipGeneration << 64 | requestId << 128 | revision << 192.
        uint256 packedGrant;
        unchecked {
            packedGrant = uint256(expiresAt)
                | (uint256(memberGen) << 64)
                | (uint256(uint64(requestId)) << 128)
                | (uint256(rev + 1) << 192);
        }
        assembly ("memory-safe") {
            sstore(grant.slot, packedGrant)
        }
        emit AccessConfigured(resourceId, persona, readerRole, purpose, expiresAt, memberGen, authorityId);
    }

    function revokeAccess(
        bytes32 resourceId,
        bytes32 persona,
        bytes32 readerRole,
        bytes32 purpose,
        bytes32 roleKey,
        bytes32 authorityId
    ) external {
        Resource storage resource = _resource(resourceId);
        _authorise(cases[resource.caseId].appId, roleKey, GRANT_ACCESS, authorityId);
        _readerValues(persona, readerRole, purpose);
        bytes32 grantKey = _grantKey(resourceId, persona, readerRole, purpose);
        Grant storage grant = grants[grantKey];
        if (grant.revision == type(uint64).max) revert AVACoreTypes.InvalidState(uint256(resourceId));
        unchecked {
            ++grant.revision;
        }
        grant.expiresAt = 0;
        emit AccessConfigured(resourceId, persona, readerRole, purpose, 0, grant.membershipGeneration, authorityId);
    }

    function deactivateResource(bytes32 resourceId, bytes32 roleKey, bytes32 authorityId) external {
        Resource storage resource = _resource(resourceId);
        _authorise(cases[resource.caseId].appId, roleKey, REGISTER_RESOURCE, authorityId);
        if (resource.deactivated) revert AVACoreTypes.InvalidState(uint256(resourceId));
        resource.deactivated = true;
        emit ResourceDeactivated(resourceId, authorityId);
    }

    function deactivatePolicy(uint256 policyId, bytes32 roleKey, bytes32 authorityId) external {
        StoredPolicy storage policy = _policy(policyId);
        _authorise(policy.appId, roleKey, MANAGE_POLICY, authorityId);
        if (policy.deactivated) revert AVACoreTypes.InvalidState(policyId);
        policy.deactivated = true;
        emit PolicyDeactivated(policyId, authorityId);
    }

    function canAccess(bytes32 resourceId, bytes32 persona, bytes32 readerRole, bytes32 purpose)
        external
        view
        returns (bool)
    {
        Resource storage resource = resources[resourceId];
        bytes32 caseId = resource.caseId;
        if (caseId == bytes32(0) || resource.deactivated) return false;
        CaseRecord storage caseRecord = cases[caseId];
        uint64 policyId = caseRecord.policyId;
        if (policies[policyId].deactivated) return false;
        StoredRuleConfig storage rule = policyRules[policyId][_ruleKey(resource.materialClass, readerRole, purpose)];
        if ((rule.phaseMask & (uint32(1) << caseRecord.phase)) == 0) return false;
        Membership storage member = memberships[_memberKey(caseId, persona, readerRole)];
        Grant storage grant = grants[_grantKey(resourceId, persona, readerRole, purpose)];
        if (
            block.timestamp >= member.expiresAt || block.timestamp >= grant.expiresAt
                || grant.membershipGeneration != member.generation
        ) return false;
        address ruleExecutor = rule.allocationExecutor;
        if (ruleExecutor == address(0)) return true;
        uint64 grantReqId = grant.requestId;
        if (grantReqId == 0) return false;
        try IAVAGovernedDisclosure(ruleExecutor).isGrantCurrent(grantReqId) returns (bool current) {
            return current;
        } catch {
            return false;
        }
    }

    function isMember(bytes32 caseId, bytes32 persona, bytes32 readerRole) external view returns (bool) {
        return block.timestamp < memberships[_memberKey(caseId, persona, readerRole)].expiresAt;
    }

    function membershipDeadline(bytes32 caseId, bytes32 persona, bytes32 readerRole) external view returns (uint64) {
        return memberships[_memberKey(caseId, persona, readerRole)].expiresAt;
    }

    function membershipGeneration(bytes32 caseId, bytes32 persona, bytes32 readerRole) external view returns (uint256) {
        return memberships[_memberKey(caseId, persona, readerRole)].generation;
    }

    /// @notice Every grant or revocation for this resource, persona, role and purpose advances the revision, even a repeated revocation.
    function grantRevision(bytes32 resourceId, bytes32 persona, bytes32 readerRole, bytes32 purpose)
        external
        view
        returns (uint256)
    {
        return grants[_grantKey(resourceId, persona, readerRole, purpose)].revision;
    }

    /// @notice Returns the Allocation behind a protected grant, including after revocation.
    /// @dev Routine grants return three zero values. If the executor call reverts, only the effect hash defaults to zero.
    function accessBasis(bytes32 resourceId, bytes32 persona, bytes32 readerRole, bytes32 purpose)
        external
        view
        returns (address executor, uint256 requestId, bytes32 effectHash)
    {
        Grant storage grant = grants[_grantKey(resourceId, persona, readerRole, purpose)];
        requestId = grant.requestId;
        if (requestId == 0) return (address(0), 0, bytes32(0));
        Resource storage resource = resources[resourceId];
        executor = policyRules[cases[resource.caseId].policyId][_ruleKey(resource.materialClass, readerRole, purpose)]
            .allocationExecutor;
        try IAVAGovernedDisclosure(executor).grantEffectHash(requestId) returns (bytes32 hash) {
            effectHash = hash;
        } catch {}
    }

    /// @notice Returns the earlier of the membership and grant deadlines, or zero for a stale membership generation.
    /// @dev The custodian checks this deadline against wall time and also requires canAccess.
    function accessDeadline(bytes32 resourceId, bytes32 persona, bytes32 readerRole, bytes32 purpose)
        external
        view
        returns (uint64)
    {
        Resource storage resource = resources[resourceId];
        Membership storage member = memberships[_memberKey(resource.caseId, persona, readerRole)];
        Grant storage grant = grants[_grantKey(resourceId, persona, readerRole, purpose)];
        if (grant.membershipGeneration != member.generation) return 0;
        uint64 memberExpiresAt = member.expiresAt;
        uint64 grantExpiresAt = grant.expiresAt;
        return memberExpiresAt < grantExpiresAt ? memberExpiresAt : grantExpiresAt;
    }

    function resourceContext(bytes32 resourceId)
        external
        view
        returns (
            bytes32 appId,
            bytes32 caseId,
            uint256 policyId,
            bytes32 materialClass,
            bytes32 ciphertextHash,
            bool active
        )
    {
        Resource storage resource = _resource(resourceId);
        caseId = resource.caseId;
        CaseRecord storage caseRecord = cases[caseId];
        return (
            caseRecord.appId,
            caseId,
            caseRecord.policyId,
            resource.materialClass,
            resource.ciphertextHash,
            !resource.deactivated
        );
    }

    function caseContext(bytes32 caseId) external view returns (bytes32 appId, uint256 policyId, uint8 phase) {
        CaseRecord storage caseRecord = _case(caseId);
        return (caseRecord.appId, caseRecord.policyId, caseRecord.phase);
    }

    function policyContext(uint256 policyId) external view returns (bytes32 appId, bool active) {
        StoredPolicy storage policy = _policy(policyId);
        return (policy.appId, !policy.deactivated);
    }

    function getPolicyRules(uint256 policyId) external view returns (Rule[] memory) {
        RuleKey[] storage keys = _policy(policyId).ruleKeys;
        uint256 len = keys.length;
        Rule[] memory out = new Rule[](len);
        mapping(bytes32 => StoredRuleConfig) storage rulesMap = policyRules[policyId];
        for (uint256 i; i < len;) {
            RuleKey storage rk = keys[i];
            bytes32 materialClass = rk.materialClass;
            bytes32 readerRole = rk.readerRole;
            bytes32 purpose = rk.purpose;
            StoredRuleConfig storage cfg = rulesMap[_ruleKey(materialClass, readerRole, purpose)];
            out[i] = Rule({
                materialClass: materialClass,
                readerRole: readerRole,
                purpose: purpose,
                phaseMask: cfg.phaseMask,
                maxLeaseSeconds: cfg.maxLeaseSeconds,
                allocationExecutor: cfg.allocationExecutor
            });
            unchecked {
                ++i;
            }
        }
        return out;
    }

    function _authorise(bytes32 appId, bytes32 roleKey, bytes32 action, bytes32 authorityId) private view {
        if (appId == bytes32(0) || roleKey == bytes32(0) || authorityId == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, appId, roleKey, action, authorityId);
    }

    function _policy(uint256 policyId) private view returns (StoredPolicy storage policy) {
        policy = policies[policyId];
        if (policy.appId == bytes32(0)) revert AVACoreTypes.UnknownReference(policyId);
    }

    function _case(bytes32 caseId) private view returns (CaseRecord storage caseRecord) {
        caseRecord = cases[caseId];
        if (caseRecord.appId == bytes32(0)) revert AVACoreTypes.UnknownReference(uint256(caseId));
    }

    function _resource(bytes32 resourceId) private view returns (Resource storage resource) {
        resource = resources[resourceId];
        if (resource.caseId == bytes32(0)) revert AVACoreTypes.UnknownReference(uint256(resourceId));
    }

    function _readerValues(bytes32 first, bytes32 second, bytes32 third) private pure {
        if (first == bytes32(0) || second == bytes32(0) || third == bytes32(0)) revert AVACoreTypes.EmptyValue();
    }

    function _ruleKey(bytes32 materialClass, bytes32 readerRole, bytes32 purpose) private pure returns (bytes32) {
        return _hash3(materialClass, readerRole, purpose);
    }

    function _memberKey(bytes32 caseId, bytes32 persona, bytes32 readerRole) private pure returns (bytes32) {
        return _hash3(caseId, persona, readerRole);
    }

    function _hash3(bytes32 a, bytes32 b, bytes32 c) private pure returns (bytes32 key) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, a)
            mstore(add(ptr, 0x20), b)
            mstore(add(ptr, 0x40), c)
            key := keccak256(ptr, 0x60)
        }
    }

    function _grantKey(bytes32 resourceId, bytes32 persona, bytes32 readerRole, bytes32 purpose)
        private
        pure
        returns (bytes32 key)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, resourceId)
            mstore(add(ptr, 0x20), persona)
            mstore(add(ptr, 0x40), readerRole)
            mstore(add(ptr, 0x60), purpose)
            key := keccak256(ptr, 0x80)
        }
    }
}
