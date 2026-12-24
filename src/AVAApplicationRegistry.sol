// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AVACoreTypes} from "./core/AVACoreTypes.sol";

/// @notice Append-only registry of AVA application namespaces.
/// @dev Namespace metadata is immutable; root and application management are separate from business roles.
contract AVAApplicationRegistry {
    struct ApplicationRecord {
        bytes32 appId;
        bytes32 applicationIdentityHash;
        bytes32 authorityId;
        string uri;
        address registeredBy;
    }

    struct StoredApplicationRecord {
        bytes32 applicationIdentityHash;
        bytes32 authorityId;
        string uri;
        address registeredBy;
    }

    address public ADMIN;
    address public pendingAdmin;
    uint256 public adminVersion = 1;

    mapping(bytes32 => StoredApplicationRecord) private applications;
    mapping(bytes32 => address) public applicationAdmin;
    mapping(bytes32 => address) public pendingApplicationAdmin;
    mapping(bytes32 => uint256) public pendingApplicationAdminVersion;

    event ApplicationRegistered(
        bytes32 indexed appId,
        bytes32 indexed applicationIdentityHash,
        bytes32 indexed authorityId,
        string uri,
        address registeredBy
    );
    event AdminTransferProposed(address indexed currentAdmin, address indexed proposedAdmin);
    event AdminTransferCancelled(address indexed currentAdmin, address indexed cancelledAdmin);
    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);
    event ApplicationAdminTransferProposed(
        bytes32 indexed appId, address indexed currentAdmin, address indexed proposedAdmin, address proposedBy
    );
    event ApplicationAdminTransferCancelled(bytes32 indexed appId, address indexed cancelledAdmin, address actor);
    event ApplicationAdminChanged(
        bytes32 indexed appId, address indexed previousAdmin, address indexed newAdmin, address actor
    );

    constructor(address initialAdmin) {
        if (initialAdmin == address(0) || initialAdmin == address(this)) revert AVACoreTypes.EmptyValue();
        ADMIN = initialAdmin;
        emit AdminTransferred(address(0), initialAdmin);
    }

    modifier onlyAdmin() {
        if (msg.sender != ADMIN) revert AVACoreTypes.NotAdmin(msg.sender);
        _;
    }

    function proposeAdmin(address proposedAdmin) external onlyAdmin {
        if (proposedAdmin == address(0) || proposedAdmin == address(this) || proposedAdmin == ADMIN) {
            revert AVACoreTypes.EmptyValue();
        }
        pendingAdmin = proposedAdmin;
        emit AdminTransferProposed(ADMIN, proposedAdmin);
    }

    function acceptAdmin() external {
        address pending = pendingAdmin;
        if (pending == address(0) || msg.sender != pending) revert AVACoreTypes.NotAdmin(msg.sender);
        address previousAdmin = ADMIN;
        ADMIN = pending;
        delete pendingAdmin;
        // Pending app handovers must be proposed again under the new root administration.
        ++adminVersion;
        emit AdminTransferred(previousAdmin, pending);
    }

    function cancelAdminTransfer() external onlyAdmin {
        address cancelled = pendingAdmin;
        delete pendingAdmin;
        if (cancelled != address(0)) {
            emit AdminTransferCancelled(ADMIN, cancelled);
        }
    }

    function proposeApplicationAdmin(bytes32 appId, address proposedAdmin) external {
        _requireApplicationAdmin(msg.sender, appId);
        address currentAdmin = applicationAdmin[appId];
        if (proposedAdmin == address(0) || proposedAdmin == address(this) || proposedAdmin == currentAdmin) {
            revert AVACoreTypes.EmptyValue();
        }
        pendingApplicationAdmin[appId] = proposedAdmin;
        pendingApplicationAdminVersion[appId] = adminVersion;
        emit ApplicationAdminTransferProposed(appId, currentAdmin, proposedAdmin, msg.sender);
    }

    function acceptApplicationAdmin(bytes32 appId) external {
        _requireApplication(appId);
        if (msg.sender != pendingApplicationAdmin[appId] || pendingApplicationAdminVersion[appId] != adminVersion) {
            revert AVACoreTypes.NotAdmin(msg.sender);
        }
        address previousAdmin = applicationAdmin[appId];
        applicationAdmin[appId] = msg.sender;
        _clearPendingApplicationAdmin(appId);
        emit ApplicationAdminChanged(appId, previousAdmin, msg.sender, msg.sender);
    }

    function cancelApplicationAdminTransfer(bytes32 appId) external {
        _requireApplicationAdmin(msg.sender, appId);
        address cancelled = pendingApplicationAdmin[appId];
        _clearPendingApplicationAdmin(appId);
        if (cancelled != address(0)) {
            emit ApplicationAdminTransferCancelled(appId, cancelled, msg.sender);
        }
    }

    /// @notice Revokes delegated management only; business-role revocation is explicit in the identity/matrix registries.
    function revokeApplicationAdmin(bytes32 appId) external onlyAdmin {
        _requireApplication(appId);
        address previousAdmin = applicationAdmin[appId];
        address cancelled = pendingApplicationAdmin[appId];
        delete applicationAdmin[appId];
        _clearPendingApplicationAdmin(appId);
        if (cancelled != address(0)) {
            emit ApplicationAdminTransferCancelled(appId, cancelled, msg.sender);
        }
        emit ApplicationAdminChanged(appId, previousAdmin, address(0), msg.sender);
    }

    function requireApplicationAdmin(address account, bytes32 appId) external view {
        _requireApplicationAdmin(account, appId);
    }

    function _requireApplicationAdmin(address account, bytes32 appId) private view {
        _requireApplication(appId);
        if (account == address(0) || (account != ADMIN && account != applicationAdmin[appId])) {
            revert AVACoreTypes.NotAdmin(account);
        }
    }

    function _clearPendingApplicationAdmin(bytes32 appId) private {
        delete pendingApplicationAdmin[appId];
        delete pendingApplicationAdminVersion[appId];
    }

    function _requireApplication(bytes32 appId) private view {
        if (applications[appId].applicationIdentityHash == bytes32(0)) {
            revert AVACoreTypes.UnknownReference(uint256(appId));
        }
    }

    function registerApplication(
        bytes32 appId,
        bytes32 applicationIdentityHash,
        bytes32 authorityId,
        address initialApplicationAdmin,
        string calldata uri
    ) external onlyAdmin {
        if (
            appId == bytes32(0) || applicationIdentityHash == bytes32(0) || authorityId == bytes32(0)
                || initialApplicationAdmin == address(0) || initialApplicationAdmin == address(this)
                || bytes(uri).length == 0
        ) {
            revert AVACoreTypes.EmptyValue();
        }
        if (applications[appId].applicationIdentityHash != bytes32(0)) {
            revert AVACoreTypes.InvalidState(uint256(appId));
        }

        applications[appId] = StoredApplicationRecord({
            applicationIdentityHash: applicationIdentityHash,
            authorityId: authorityId,
            uri: uri,
            registeredBy: msg.sender
        });
        applicationAdmin[appId] = initialApplicationAdmin;
        emit ApplicationRegistered(appId, applicationIdentityHash, authorityId, uri, msg.sender);
        emit ApplicationAdminChanged(appId, address(0), initialApplicationAdmin, msg.sender);
    }

    function getApplication(bytes32 appId) public view returns (ApplicationRecord memory record) {
        StoredApplicationRecord storage stored = applications[appId];
        bytes32 identityHash = stored.applicationIdentityHash;
        if (identityHash == bytes32(0)) revert AVACoreTypes.UnknownReference(uint256(appId));
        record = ApplicationRecord({
            appId: appId,
            applicationIdentityHash: identityHash,
            authorityId: stored.authorityId,
            uri: stored.uri,
            registeredBy: stored.registeredBy
        });
    }

    /// @notice Validates an application reference without returning dynamic metadata.
    function requireApplicationReference(bytes32 appId) external view {
        _requireApplication(appId);
    }
}
