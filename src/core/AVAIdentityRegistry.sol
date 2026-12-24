// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVAApplicationRegistry} from "../AVAApplicationRegistry.sol";
import {AVACoreTypes} from "./AVACoreTypes.sol";

contract AVAIdentityRegistry {
    struct SubjectContext {
        bytes32 subjectId;
        bytes32 appId;
        bytes32 roleKey;
        address account;
        bool active;
    }

    struct StoredSubjectRecord {
        // Packed write in assignSubject depends on this slot/bit layout.
        bytes32 appId;
        bytes32 roleKey;
        address account;
        bool active;
        uint64 assignedAt;
        string uri;
        uint64 deactivatedAt;
    }

    AVAApplicationRegistry public immutable APPLICATION_REGISTRY;

    mapping(bytes32 => StoredSubjectRecord) private subjects;
    mapping(bytes32 => bytes32) private canonicalSubjectByAccountRole;

    event SubjectAssigned(
        bytes32 indexed subjectId, bytes32 indexed appId, bytes32 indexed roleKey, address account, string uri
    );
    event SubjectDeactivated(
        bytes32 indexed subjectId, bytes32 indexed appId, bytes32 indexed roleKey, address account
    );

    constructor(AVAApplicationRegistry applicationRegistry_) {
        if (!AVACoreTypes.hasContractCode(address(applicationRegistry_))) revert AVACoreTypes.EmptyValue();
        APPLICATION_REGISTRY = applicationRegistry_;
    }

    function assignSubject(address account, bytes32 appId, bytes32 roleKey, bytes32 subjectId, string calldata uri)
        external
    {
        if (account == address(0) || appId == bytes32(0) || roleKey == bytes32(0) || subjectId == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        if (subjects[subjectId].appId != bytes32(0)) revert AVACoreTypes.InvalidState(uint256(subjectId));

        bytes32 canonicalKey = _canonicalKey(account, appId, roleKey);
        bytes32 existingSubjectId = canonicalSubjectByAccountRole[canonicalKey];
        if (existingSubjectId != bytes32(0)) {
            revert AVACoreTypes.InvalidState(uint256(existingSubjectId));
        }

        StoredSubjectRecord storage subject = subjects[subjectId];
        subject.appId = appId;
        subject.roleKey = roleKey;
        uint256 slot2 = uint256(uint160(account)) | (uint256(1) << 160) | (uint256(uint64(block.timestamp)) << 168);
        assembly ("memory-safe") {
            sstore(add(subject.slot, 2), slot2)
        }
        if (bytes(uri).length != 0) subject.uri = uri;
        canonicalSubjectByAccountRole[canonicalKey] = subjectId;
        emit SubjectAssigned(subjectId, appId, roleKey, account, uri);
    }

    function deactivateSubject(bytes32 subjectId) external {
        StoredSubjectRecord storage subject = subjects[subjectId];
        bytes32 appId = subject.appId;
        if (appId == bytes32(0)) revert AVACoreTypes.UnknownReference(uint256(subjectId));
        APPLICATION_REGISTRY.requireApplicationAdmin(msg.sender, appId);
        if (!subject.active) revert AVACoreTypes.InvalidState(uint256(subjectId));

        address account = subject.account;
        bytes32 roleKey = subject.roleKey;
        subject.active = false;
        subject.deactivatedAt = uint64(block.timestamp);
        bytes32 canonicalKey = _canonicalKey(account, appId, roleKey);
        delete canonicalSubjectByAccountRole[canonicalKey];
        emit SubjectDeactivated(subjectId, appId, roleKey, account);
    }

    function subjectOf(address account, bytes32 appId, bytes32 roleKey) public view returns (bytes32 subjectId) {
        return canonicalSubjectByAccountRole[_canonicalKey(account, appId, roleKey)];
    }

    function hasRole(address account, bytes32 appId, bytes32 roleKey) external view returns (bool) {
        return subjectOf(account, appId, roleKey) != bytes32(0);
    }

    function requireActiveSubject(bytes32 subjectId, bytes32 appId)
        external
        view
        returns (AVACoreTypes.SubjectRecord memory subject)
    {
        return _materializeSubject(subjectId, _requireActiveSubject(subjectId, appId));
    }

    function getSubject(bytes32 subjectId) external view returns (AVACoreTypes.SubjectRecord memory subject) {
        return _materializeSubject(subjectId, _subject(subjectId));
    }

    function getSubjectContext(bytes32 subjectId) external view returns (SubjectContext memory context) {
        context = _subjectContext(subjectId, _subject(subjectId));
    }

    function requireActiveSubjectContext(bytes32 subjectId, bytes32 appId)
        external
        view
        returns (SubjectContext memory context)
    {
        context = _subjectContext(subjectId, _requireActiveSubject(subjectId, appId));
    }

    function requireActiveSubjectReference(bytes32 subjectId, bytes32 appId) external view {
        _requireActiveSubject(subjectId, appId);
    }

    function _subject(bytes32 subjectId) private view returns (StoredSubjectRecord storage subject) {
        subject = subjects[subjectId];
        if (subject.appId == bytes32(0)) revert AVACoreTypes.UnknownReference(uint256(subjectId));
    }

    function _requireActiveSubject(bytes32 subjectId, bytes32 appId)
        private
        view
        returns (StoredSubjectRecord storage subject)
    {
        subject = _subject(subjectId);
        if (!subject.active) revert AVACoreTypes.UnknownReference(uint256(subjectId));
        if (subject.appId != appId) revert AVACoreTypes.CrossApplicationReference(appId, subject.appId);
    }

    function _materializeSubject(bytes32 subjectId, StoredSubjectRecord storage subject)
        private
        view
        returns (AVACoreTypes.SubjectRecord memory)
    {
        return AVACoreTypes.SubjectRecord({
            subjectId: subjectId,
            appId: subject.appId,
            roleKey: subject.roleKey,
            account: subject.account,
            uri: subject.uri,
            active: subject.active,
            assignedAt: subject.assignedAt,
            deactivatedAt: subject.deactivatedAt
        });
    }

    function _subjectContext(bytes32 subjectId, StoredSubjectRecord storage subject)
        private
        view
        returns (SubjectContext memory context)
    {
        context = SubjectContext({
            subjectId: subjectId,
            appId: subject.appId,
            roleKey: subject.roleKey,
            account: subject.account,
            active: subject.active
        });
    }

    function _canonicalKey(address account, bytes32 appId, bytes32 roleKey) private pure returns (bytes32 key) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x20), appId)
            mstore(add(ptr, 0x40), roleKey)
            key := keccak256(ptr, 0x60)
        }
    }
}
