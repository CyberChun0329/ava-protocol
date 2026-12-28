// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAApplicationRegistry} from "../AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "./AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";

contract AVADisclosurePolicyRegistry {
    /// @notice Fixed-size disclosure policy context for contract-to-contract validation paths.
    /// @dev Full labels, URI, registrar, and timestamp remain available through getPolicy.
    struct DisclosurePolicyReference {
        uint256 id;
        bytes32 appId;
        bytes32 policyKey;
        bytes32 authorityId;
        bool active;
    }

    struct StoredDisclosurePolicyRecord {
        bytes32 appId;
        bytes32 policyKey;
        bytes32 authorityId;
        address registeredBy;
        uint64 registeredAt;
        bool active;
        string label;
        string uri;
    }

    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;

    mapping(uint256 => StoredDisclosurePolicyRecord) private policies;
    mapping(bytes32 => uint256) private policyIdByApplicationKey;
    uint256 public nextPolicyId = 1;

    event DisclosurePolicyRegistered(
        uint256 indexed policyId,
        bytes32 indexed appId,
        bytes32 indexed policyKey,
        bytes32 authorityId,
        address registeredBy
    );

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

    function registerPolicy(
        bytes32 appId,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 policyKey,
        string calldata label,
        string calldata uri
    ) external returns (uint256 policyId) {
        if (
            appId == bytes32(0) || roleKey == bytes32(0) || authorityId == bytes32(0)
                || policyKey == bytes32(0) || bytes(label).length == 0
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, appId, roleKey, AVACoreTypes.ACTION_REGISTER_DISCLOSURE_POLICY, authorityId
        );
        bytes32 policyIndexKey;
        assembly ("memory-safe") {
            mstore(0x00, appId)
            mstore(0x20, policyKey)
            policyIndexKey := keccak256(0x00, 0x40)
        }
        uint256 existingPolicyId = policyIdByApplicationKey[policyIndexKey];
        if (existingPolicyId != 0) {
            revert AVACoreTypes.InvalidState(existingPolicyId);
        }

        policyId = nextPolicyId++;
        policies[policyId] = StoredDisclosurePolicyRecord({
            appId: appId,
            policyKey: policyKey,
            authorityId: authorityId,
            registeredBy: msg.sender,
            registeredAt: uint64(block.timestamp),
            active: true,
            label: label,
            uri: uri
        });
        policyIdByApplicationKey[policyIndexKey] = policyId;
        emit DisclosurePolicyRegistered(policyId, appId, policyKey, authorityId, msg.sender);
    }

    function getPolicy(uint256 policyId) public view returns (AVACoreTypes.DisclosurePolicyRecord memory policy) {
        return _toPolicyRecord(policyId, _policyStorage(policyId));
    }

    function getPolicyReference(uint256 policyId)
        external
        view
        returns (DisclosurePolicyReference memory policyRef)
    {
        StoredDisclosurePolicyRecord storage policy = _policyStorage(policyId);
        policyRef = DisclosurePolicyReference({
            id: policyId,
            appId: policy.appId,
            policyKey: policy.policyKey,
            authorityId: policy.authorityId,
            // Policies are append-only and registered with active = true, so existence guarantees active.
            active: true
        });
    }

    function requireActivePolicy(uint256 policyId, bytes32 appId)
        external
        view
        returns (AVACoreTypes.DisclosurePolicyRecord memory policy)
    {
        StoredDisclosurePolicyRecord storage stored = _policyStorage(policyId);
        // Policies are append-only and registered with active = true, so existence guarantees active.
        if (stored.appId != appId) revert AVACoreTypes.InvalidState(policyId);
        return _toPolicyRecord(policyId, stored);
    }

    function _toPolicyRecord(uint256 policyId, StoredDisclosurePolicyRecord storage stored)
        private
        view
        returns (AVACoreTypes.DisclosurePolicyRecord memory policy)
    {
        policy = AVACoreTypes.DisclosurePolicyRecord({
            id: policyId,
            appId: stored.appId,
            policyKey: stored.policyKey,
            label: stored.label,
            uri: stored.uri,
            authorityId: stored.authorityId,
            registeredBy: stored.registeredBy,
            registeredAt: stored.registeredAt,
            active: stored.active
        });
    }

    function requireActivePolicyReference(uint256 policyId, bytes32 appId) external view {
        StoredDisclosurePolicyRecord storage policy = _policyStorage(policyId);
        // Policies are append-only and registered with active = true, so existence guarantees active.
        if (policy.appId != appId) revert AVACoreTypes.InvalidState(policyId);
    }

    function _policyStorage(uint256 policyId)
        private
        view
        returns (StoredDisclosurePolicyRecord storage policy)
    {
        policy = policies[policyId];
        if (policy.appId == bytes32(0)) revert AVACoreTypes.UnknownReference(policyId);
    }
}
