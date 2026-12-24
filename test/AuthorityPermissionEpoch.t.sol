// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../src/AVAApplicationRegistry.sol";
import {AVAIdentityRegistry} from "../src/core/AVAIdentityRegistry.sol";
import {AVAAuthorityMatrix} from "../src/core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";

interface EpochVm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function prank(address sender) external;
    function expectRevert(bytes calldata data) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory logs);
    function store(address target, bytes32 slot, bytes32 value) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
}

/// @notice Minimal pure policy evaluator demonstrating that S/L/U business policy
///         lives outside Core while reading ONLY factual Core state:
///         `AVAAuthorityMatrix.permissionState` and `AVAIdentityRegistry.subjectOf`/`getSubjectContext`.
library PermissionPolicyHarness {
    uint8 internal constant RULE_S = 0;
    uint8 internal constant RULE_L = 1;
    uint8 internal constant RULE_U = 2;

    uint8 internal constant REASON_PERMITTED = 0;
    uint8 internal constant REASON_STAY_ACTIVE = 1;
    uint8 internal constant REASON_SUBJECT_MISMATCH = 2;
    uint8 internal constant REASON_SUBJECT_INACTIVE = 3;
    uint8 internal constant REASON_AUTHORITY_REVOKED = 4;
    uint8 internal constant REASON_AUTHORITY_INTERRUPTED = 5;

    struct Binding {
        address actor;
        bytes32 appId;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 expectedSubjectId;
        uint64 epochAtSelection;
        bool bound;
    }

    function evaluate(
        AVAAuthorityMatrix matrix,
        AVAIdentityRegistry identities,
        Binding memory b,
        uint8 approvalRule,
        bool requireActiveSubjectOnS,
        bool stayActive
    ) internal view returns (bool permitted, uint8 reason) {
        if (stayActive) return (false, REASON_STAY_ACTIVE);

        bool checkSubject = approvalRule != RULE_S || requireActiveSubjectOnS;
        if (checkSubject) {
            if (b.expectedSubjectId == bytes32(0)) return (false, REASON_SUBJECT_MISMATCH);
            bytes32 currentSubject = identities.subjectOf(b.actor, b.appId, b.roleKey);
            if (currentSubject != b.expectedSubjectId) {
                try identities.getSubjectContext(b.expectedSubjectId) returns (
                    AVAIdentityRegistry.SubjectContext memory ctx
                ) {
                    if (ctx.appId != b.appId || ctx.roleKey != b.roleKey || ctx.account != b.actor) {
                        return (false, REASON_SUBJECT_MISMATCH);
                    }
                    if (!ctx.active) return (false, REASON_SUBJECT_INACTIVE);
                } catch {
                    return (false, REASON_SUBJECT_MISMATCH);
                }
                return (false, REASON_SUBJECT_MISMATCH);
            }
        }

        if (approvalRule != RULE_S) {
            (bool allowed, uint64 currentEpoch) = matrix.permissionState(b.appId, b.roleKey, b.actionKey);
            if (!allowed) return (false, REASON_AUTHORITY_REVOKED);
            if (approvalRule == RULE_U && currentEpoch != b.epochAtSelection) {
                return (false, REASON_AUTHORITY_INTERRUPTED);
            }
        }

        return (true, REASON_PERMITTED);
    }
}

contract AuthorityPermissionEpochTest {
    EpochVm private constant vm = EpochVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("epoch.test.app");
    bytes32 private constant OTHER_APP = keccak256("epoch.test.other-app");
    bytes32 private constant ROLE = keccak256("epoch.test.role");
    bytes32 private constant OTHER_ROLE = keccak256("epoch.test.other-role");
    bytes32 private constant ACTION = keccak256("epoch.test.action");
    bytes32 private constant OTHER_ACTION = keccak256("epoch.test.other-action");
    bytes32 private constant SUBJ_1 = keccak256("epoch.test.subject.1");
    bytes32 private constant SUBJ_2 = keccak256("epoch.test.subject.2");
    bytes32 private constant SUBJ_OTHER_ROLE = keccak256("epoch.test.subject.other-role");
    bytes32 private constant SUBJ_OTHER_APP = keccak256("epoch.test.subject.other-app");

    address private constant APP_ADMIN = address(0xA110);
    address private constant NEW_APP_ADMIN = address(0xA111);
    address private constant NEW_ROOT_ADMIN = address(0xA112);
    address private constant ACTOR_1 = address(0xAC01);
    address private constant ACTOR_2 = address(0xAC02);

    AVAApplicationRegistry private apps;
    AVAIdentityRegistry private identities;
    AVAAuthorityMatrix private matrix;

    function setUp() public {
        apps = new AVAApplicationRegistry(address(this));
        apps.registerApplication(APP, keccak256("epoch.id"), keccak256("epoch.auth"), APP_ADMIN, "local:epoch:app");
        apps.registerApplication(
            OTHER_APP, keccak256("epoch.other.id"), keccak256("epoch.other.auth"), APP_ADMIN, "local:epoch:other"
        );
        identities = new AVAIdentityRegistry(apps);
        identities.assignSubject(ACTOR_1, APP, ROLE, SUBJ_1, "local:subj1");
        identities.assignSubject(ACTOR_1, APP, OTHER_ROLE, SUBJ_OTHER_ROLE, "local:subj-other-role");
        identities.assignSubject(ACTOR_1, OTHER_APP, ROLE, SUBJ_OTHER_APP, "local:subj-other-app");
        matrix = new AVAAuthorityMatrix(apps, identities);
    }

    function _permissionKey(bytes32 appId, bytes32 roleKey, bytes32 actionKey) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(appId, roleKey, actionKey));
    }

    function _permissionSlot(bytes32 appId, bytes32 roleKey, bytes32 actionKey) private pure returns (bytes32) {
        return keccak256(abi.encode(_permissionKey(appId, roleKey, actionKey), uint256(0)));
    }

    function _assertState(bytes32 appId, bytes32 roleKey, bytes32 actionKey, bool expectedAllowed, uint64 expectedEpoch)
        private
        view
    {
        (bool allowed, uint64 epoch) = matrix.permissionState(appId, roleKey, actionKey);
        require(allowed == expectedAllowed, "allowed mismatch");
        require(epoch == expectedEpoch, "epoch mismatch");
        require(matrix.revocationEpochOf(appId, roleKey, actionKey) == expectedEpoch, "revocationEpochOf mismatch");
    }

    // -------------------------------------------------------------------------
    // 1. Core Transition Matrix, No-ops, Batching, Rollback, Admin Unification
    // -------------------------------------------------------------------------

    function testExactPermissionEpochTransitionsAndNoOps() public {
        // Initial state: (false, 0)
        _assertState(APP, ROLE, ACTION, false, 0);

        // Initial false -> false: MUST NOT increment epoch, still emits single PermissionConfigured
        vm.recordLogs();
        matrix.setPermission(APP, ROLE, ACTION, false);
        EpochVm.Log[] memory logs = vm.getRecordedLogs();
        require(logs.length == 1, "initial false->false must emit exactly 1 event");
        require(
            logs[0].topics[0] == keccak256("PermissionConfigured(bytes32,bytes32,bytes32,bool)"),
            "event signature changed"
        );
        _assertState(APP, ROLE, ACTION, false, 0);

        // First grant false -> true: (true, 0)
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 0);
        require(matrix.isAuthorised(ACTOR_1, APP, ROLE, ACTION), "actor1 should be authorised");

        // Repeated grant true -> true: MUST NOT increment epoch
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 0);

        // Real revoke true -> false: (false, 1) and emits ONLY PermissionConfigured (no second event)
        vm.recordLogs();
        matrix.setPermission(APP, ROLE, ACTION, false);
        logs = vm.getRecordedLogs();
        require(logs.length == 1, "revoke must emit exactly 1 event");
        require(abi.decode(logs[0].data, (bool)) == false, "revoke log data mismatch");
        _assertState(APP, ROLE, ACTION, false, 1);
        require(!matrix.isAuthorised(ACTOR_1, APP, ROLE, ACTION), "actor1 should be revoked");

        // Repeated revoke false -> false: MUST NOT increment epoch
        matrix.setPermission(APP, ROLE, ACTION, false);
        _assertState(APP, ROLE, ACTION, false, 1);

        // Restore false -> true: preserves epoch = 1
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 1);
        require(matrix.isAuthorised(ACTOR_1, APP, ROLE, ACTION), "actor1 should be restored");

        // Repeated grant after restore true -> true: preserves epoch = 1
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 1);

        // Second revoke true -> false: (false, 2)
        matrix.setPermission(APP, ROLE, ACTION, false);
        _assertState(APP, ROLE, ACTION, false, 2);

        // Second restore false -> true: (true, 2)
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 2);
    }

    function testSameBatchTransitionsAndAtomicRollback() public {
        // Case A: starting false, batch [false -> false] keeps epoch 0
        AVAAuthorityMatrix.PermissionUpdate[] memory noopBatch = new AVAAuthorityMatrix.PermissionUpdate[](2);
        noopBatch[0] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, false);
        noopBatch[1] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, false);
        matrix.setPermissions(APP, noopBatch);
        _assertState(APP, ROLE, ACTION, false, 0);

        // Case B: starting false, batch [false -> true, true -> false] bumps epoch 0 -> 1, ends false
        AVAAuthorityMatrix.PermissionUpdate[] memory grantThenRevoke = new AVAAuthorityMatrix.PermissionUpdate[](2);
        grantThenRevoke[0] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, true);
        grantThenRevoke[1] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, false);
        vm.recordLogs();
        matrix.setPermissions(APP, grantThenRevoke);
        require(vm.getRecordedLogs().length == 2, "batch must emit 1 event per item");
        _assertState(APP, ROLE, ACTION, false, 1);

        // Case C: starting false at epoch 1, batch [false -> false] keeps epoch 1
        matrix.setPermissions(APP, noopBatch);
        _assertState(APP, ROLE, ACTION, false, 1);

        // Case D: grant to (true, 1), then same-batch [true -> false, false -> true]
        // MUST bump epoch 1 -> 2 AND end allowed = true (cannot hide revoke inside a batch!)
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 1);
        AVAAuthorityMatrix.PermissionUpdate[] memory revokeThenRestore = new AVAAuthorityMatrix.PermissionUpdate[](2);
        revokeThenRestore[0] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, false);
        revokeThenRestore[1] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, true);
        vm.recordLogs();
        matrix.setPermissions(APP, revokeThenRestore);
        require(vm.getRecordedLogs().length == 2, "revoke+restore batch must emit 2 events");
        _assertState(APP, ROLE, ACTION, true, 2);

        // Case E: batch revert atomically rolls back epoch increments
        AVAAuthorityMatrix.PermissionUpdate[] memory revertingBatch = new AVAAuthorityMatrix.PermissionUpdate[](3);
        revertingBatch[0] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, false);
        revertingBatch[1] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, true);
        revertingBatch[2] = AVAAuthorityMatrix.PermissionUpdate(bytes32(0), ACTION, true);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EmptyValue.selector));
        matrix.setPermissions(APP, revertingBatch);
        _assertState(APP, ROLE, ACTION, true, 2);
    }

    function testRootAdminAndAppAdminShareUnifiedEpochTracking() public {
        // Root grants -> (true, 0)
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 0);

        // App admin revokes via setPermission -> (false, 1)
        vm.prank(APP_ADMIN);
        matrix.setPermission(APP, ROLE, ACTION, false);
        _assertState(APP, ROLE, ACTION, false, 1);

        // App admin restores via setPermissions -> (true, 1)
        AVAAuthorityMatrix.PermissionUpdate[] memory batch = new AVAAuthorityMatrix.PermissionUpdate[](1);
        batch[0] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, true);
        vm.prank(APP_ADMIN);
        matrix.setPermissions(APP, batch);
        _assertState(APP, ROLE, ACTION, true, 1);

        // Root revokes via setPermissions -> (false, 2)
        batch[0].allowed = false;
        matrix.setPermissions(APP, batch);
        _assertState(APP, ROLE, ACTION, false, 2);

        // Hand over app admin and root admin; both continue tracking the exact same epoch
        apps.proposeApplicationAdmin(APP, NEW_APP_ADMIN);
        vm.prank(NEW_APP_ADMIN);
        apps.acceptApplicationAdmin(APP);

        apps.proposeAdmin(NEW_ROOT_ADMIN);
        vm.prank(NEW_ROOT_ADMIN);
        apps.acceptAdmin();

        vm.prank(NEW_APP_ADMIN);
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 2);

        vm.prank(NEW_ROOT_ADMIN);
        matrix.setPermission(APP, ROLE, ACTION, false);
        _assertState(APP, ROLE, ACTION, false, 3);
    }

    function testPermissionEpochIsolationAcrossAppRoleAndAction() public {
        matrix.setPermission(APP, ROLE, ACTION, true);
        matrix.setPermission(APP, ROLE, OTHER_ACTION, true);
        matrix.setPermission(APP, OTHER_ROLE, ACTION, true);
        matrix.setPermission(OTHER_APP, ROLE, ACTION, true);

        // Revoke + restore on OTHER_ACTION, OTHER_ROLE, OTHER_APP
        matrix.setPermission(APP, ROLE, OTHER_ACTION, false);
        matrix.setPermission(APP, ROLE, OTHER_ACTION, true);
        matrix.setPermission(APP, OTHER_ROLE, ACTION, false);
        matrix.setPermission(OTHER_APP, ROLE, ACTION, false);

        // Target (APP, ROLE, ACTION) MUST stay completely untouched at (true, 0)
        _assertState(APP, ROLE, ACTION, true, 0);
        _assertState(APP, ROLE, OTHER_ACTION, true, 1);
        _assertState(APP, OTHER_ROLE, ACTION, false, 1);
        _assertState(OTHER_APP, ROLE, ACTION, false, 1);
    }

    function testUint64MaxOverflowRevertsInsteadOfWrapping() public {
        bytes32 key = _permissionKey(APP, ROLE, ACTION);
        bytes32 slot = _permissionSlot(APP, ROLE, ACTION);

        // Inject (allowed = true, epoch = type(uint64).max) directly into storage slot
        uint256 maxAllowedWord = (uint256(type(uint64).max) << 8) | 1;
        vm.store(address(matrix), slot, bytes32(maxAllowedWord));
        _assertState(APP, ROLE, ACTION, true, type(uint64).max);

        // Repeated grant true -> true MUST NOT revert (no epoch increment)
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, type(uint64).max);

        // Real revoke true -> false at uint64.max MUST revert InvalidState(uint256(key)) (never wrap to 0!)
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(key)));
        matrix.setPermission(APP, ROLE, ACTION, false);
        _assertState(APP, ROLE, ACTION, true, type(uint64).max);

        // Same overflow guard inside setPermissions batch
        AVAAuthorityMatrix.PermissionUpdate[] memory batch = new AVAAuthorityMatrix.PermissionUpdate[](1);
        batch[0] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, false);
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(key)));
        matrix.setPermissions(APP, batch);
        _assertState(APP, ROLE, ACTION, true, type(uint64).max);

        // Inject (allowed = false, epoch = type(uint64).max): false -> false and false -> true MUST succeed
        uint256 maxRevokedWord = uint256(type(uint64).max) << 8;
        vm.store(address(matrix), slot, bytes32(maxRevokedWord));
        _assertState(APP, ROLE, ACTION, false, type(uint64).max);
        matrix.setPermission(APP, ROLE, ACTION, false);
        _assertState(APP, ROLE, ACTION, false, type(uint64).max);
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, type(uint64).max);
    }

    // -------------------------------------------------------------------------
    // 2. All 6 Identity vs Permission Separation Scenarios (Zero Identity Core Changes)
    // -------------------------------------------------------------------------

    function testIdentityPermissionSeparation_1_RevokedThenRestoredSameActiveSubject() public {
        matrix.setPermission(APP, ROLE, ACTION, true);
        PermissionPolicyHarness.Binding memory b = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: matrix.revocationEpochOf(APP, ROLE, ACTION),
            bound: true
        });
        require(b.epochAtSelection == 0, "selection epoch must be 0");

        // Revoke then restore permission while SUBJ_1 remains active
        matrix.setPermission(APP, ROLE, ACTION, false);
        matrix.setPermission(APP, ROLE, ACTION, true);

        require(identities.subjectOf(ACTOR_1, APP, ROLE) == SUBJ_1, "subject must remain active");
        require(identities.getSubjectContext(SUBJ_1).active, "subject context must remain active");
        _assertState(APP, ROLE, ACTION, true, 1);

        // S (strict & pure) -> PERMITTED; L -> PERMITTED; U -> AUTHORITY_INTERRUPTED
        (bool ok, uint8 reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, true, false);
        require(ok && reason == PermissionPolicyHarness.REASON_PERMITTED, "S strict must permit restore");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, false, false);
        require(ok && reason == PermissionPolicyHarness.REASON_PERMITTED, "S pure must permit restore");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_L, true, false);
        require(ok && reason == PermissionPolicyHarness.REASON_PERMITTED, "L must permit restore");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_U, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_AUTHORITY_INTERRUPTED, "U must refuse restore");
    }

    function testIdentityPermissionSeparation_2_DeactivatedAndReassignedNewSubjectSameAccount() public {
        matrix.setPermission(APP, ROLE, ACTION, true);
        PermissionPolicyHarness.Binding memory b = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: matrix.revocationEpochOf(APP, ROLE, ACTION),
            bound: true
        });

        // Deactivate SUBJ_1 and re-assign ACTOR_1 as NEW SUBJ_2 under the exact same (APP, ROLE)
        identities.deactivateSubject(SUBJ_1);
        identities.assignSubject(ACTOR_1, APP, ROLE, SUBJ_2, "local:subj2-reassigned");

        // Permission itself was never revoked (epoch stays 0), and naive isAuthorised(ACTOR_1) is true!
        _assertState(APP, ROLE, ACTION, true, 0);
        require(matrix.isAuthorised(ACTOR_1, APP, ROLE, ACTION), "ACTOR_1 is authorised under SUBJ_2");
        require(!matrix.isAuthorisedSubject(ACTOR_1, APP, ROLE, ACTION, SUBJ_1), "SUBJ_1 must NOT be authorised");
        require(matrix.isAuthorisedSubject(ACTOR_1, APP, ROLE, ACTION, SUBJ_2), "SUBJ_2 must be authorised");

        // Core requireAuthorisedSubject catches silent identity substitution
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.SubjectMismatch.selector, SUBJ_2, SUBJ_1));
        matrix.requireAuthorisedSubject(ACTOR_1, APP, ROLE, ACTION, SUBJ_1);

        // Existing AVAIdentityRegistry distinguishes SUBJECT_INACTIVE (SUBJ_1 retired) cleanly with zero Core changes!
        (bool ok, uint8 reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_L, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE, "L must reject replaced subject");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_U, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE, "U must reject replaced subject");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, true, false);
        require(
            !ok && reason == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE, "S(strict) must reject replaced subject"
        );
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, false, false);
        require(ok && reason == PermissionPolicyHarness.REASON_PERMITTED, "S(pure) must permit replaced subject");
    }

    function testIdentityPermissionSeparation_3_RoleSucceededByAnotherAccount() public {
        matrix.setPermission(APP, ROLE, ACTION, true);
        PermissionPolicyHarness.Binding memory binding1 = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: matrix.revocationEpochOf(APP, ROLE, ACTION),
            bound: true
        });

        // Deactivate ACTOR_1's SUBJ_1 and assign SUBJ_2 to ACTOR_2 on the same (APP, ROLE)
        identities.deactivateSubject(SUBJ_1);
        identities.assignSubject(ACTOR_2, APP, ROLE, SUBJ_2, "local:actor2-successor");

        // ACTOR_1's old binding is SUBJECT_INACTIVE under L/U/S(strict)
        (bool ok, uint8 reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, binding1, PermissionPolicyHarness.RULE_L, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE, "old actor must fail L");

        // ACTOR_2 spoofing SUBJ_1 fails SUBJECT_MISMATCH
        PermissionPolicyHarness.Binding memory spoof = PermissionPolicyHarness.Binding({
            actor: ACTOR_2,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: 0,
            bound: true
        });
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, spoof, PermissionPolicyHarness.RULE_L, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_SUBJECT_MISMATCH, "successor claiming SUBJ_1 must mismatch");

        // ACTOR_2 with its own SUBJ_2 works under S/L/U at epoch 0
        PermissionPolicyHarness.Binding memory binding2 = PermissionPolicyHarness.Binding({
            actor: ACTOR_2,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_2,
            epochAtSelection: matrix.revocationEpochOf(APP, ROLE, ACTION),
            bound: true
        });
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, binding2, PermissionPolicyHarness.RULE_U, true, false);
        require(ok && reason == PermissionPolicyHarness.REASON_PERMITTED, "successor with SUBJ_2 must pass U");

        // Role-action revoke+restore bumps epoch for the role -> breaks Rule U for ACTOR_2 as well
        matrix.setPermission(APP, ROLE, ACTION, false);
        matrix.setPermission(APP, ROLE, ACTION, true);
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, binding2, PermissionPolicyHarness.RULE_U, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_AUTHORITY_INTERRUPTED, "role break must interrupt successor");
    }

    function testIdentityPermissionSeparation_4_UnrelatedAppRoleActionRevocationIsolated() public {
        matrix.setPermission(APP, ROLE, ACTION, true);
        matrix.setPermission(APP, ROLE, OTHER_ACTION, true);
        matrix.setPermission(APP, OTHER_ROLE, ACTION, true);
        matrix.setPermission(OTHER_APP, ROLE, ACTION, true);

        PermissionPolicyHarness.Binding memory b = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: matrix.revocationEpochOf(APP, ROLE, ACTION),
            bound: true
        });

        // Revoke unrelated app, role, and action permissions
        matrix.setPermission(APP, ROLE, OTHER_ACTION, false);
        matrix.setPermission(APP, OTHER_ROLE, ACTION, false);
        matrix.setPermission(OTHER_APP, ROLE, ACTION, false);

        // Target binding remains permitted under S, L, AND U
        for (uint8 rule = 0; rule <= 2; ++rule) {
            (bool ok, uint8 reason) = PermissionPolicyHarness.evaluate(matrix, identities, b, rule, true, false);
            require(ok && reason == PermissionPolicyHarness.REASON_PERMITTED, "unrelated revocation leaked");
        }
    }

    function testIdentityPermissionSeparation_5_InterleavedPermissionRevokeAndSubjectDeactivation() public {
        matrix.setPermission(APP, ROLE, ACTION, true);
        PermissionPolicyHarness.Binding memory b = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: 0,
            bound: true
        });

        // Interleave: revoke permission -> deactivate subject -> restore permission
        matrix.setPermission(APP, ROLE, ACTION, false);
        _assertState(APP, ROLE, ACTION, false, 1);

        identities.deactivateSubject(SUBJ_1);
        // Deactivating a subject MUST NOT mutate permission epoch
        _assertState(APP, ROLE, ACTION, false, 1);
        require(!identities.getSubjectContext(SUBJ_1).active, "subject context must record deactivation");
        require(identities.subjectOf(ACTOR_1, APP, ROLE) == bytes32(0), "canonical subject must be cleared");

        // Restoring permission MUST NOT resurrect deactivated SUBJ_1
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 1);
        require(!matrix.isAuthorised(ACTOR_1, APP, ROLE, ACTION), "restore must not resurrect deactivated subject");

        (bool ok, uint8 reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_L, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE, "L must see SUBJECT_INACTIVE");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_U, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE, "U must see SUBJECT_INACTIVE");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE, "S(strict) must see SUBJECT_INACTIVE");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, false, false);
        require(ok && reason == PermissionPolicyHarness.REASON_PERMITTED, "S(pure) must permit");
    }

    function testIdentityPermissionSeparation_6_SameBlockSameTimestampTrueFalseTrue() public {
        vm.warp(1_700_000_123);
        vm.roll(42_000);

        matrix.setPermission(APP, ROLE, ACTION, true);
        uint64 epochAtSelection = matrix.revocationEpochOf(APP, ROLE, ACTION);
        require(epochAtSelection == 0, "expected epoch 0");

        // Same block & same timestamp: two separate calls true -> false -> true
        matrix.setPermission(APP, ROLE, ACTION, false);
        matrix.setPermission(APP, ROLE, ACTION, true);
        _assertState(APP, ROLE, ACTION, true, 1);

        PermissionPolicyHarness.Binding memory b = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: epochAtSelection,
            bound: true
        });
        (bool ok, uint8 reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_U, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_AUTHORITY_INTERRUPTED, "same-block toggle must break U");

        // Same block & same timestamp: single batch [true -> false, false -> true]
        AVAAuthorityMatrix.PermissionUpdate[] memory batch = new AVAAuthorityMatrix.PermissionUpdate[](2);
        batch[0] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, false);
        batch[1] = AVAAuthorityMatrix.PermissionUpdate(ROLE, ACTION, true);
        matrix.setPermissions(APP, batch);
        _assertState(APP, ROLE, ACTION, true, 2);

        b.epochAtSelection = 1;
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_U, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_AUTHORITY_INTERRUPTED, "same-batch toggle must break U");
    }

    // -------------------------------------------------------------------------
    // 3. Explicit S Policy Comparison & Anti-Spoofing / Stay Independence
    // -------------------------------------------------------------------------

    function testRuleSRequireActiveSubjectToggleComparison() public {
        matrix.setPermission(APP, ROLE, ACTION, true);
        PermissionPolicyHarness.Binding memory b = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: 0,
            bound: true
        });

        // Case 1: Permission revoked only (subject active) -> BOTH S(strict) and S(pure) permit
        matrix.setPermission(APP, ROLE, ACTION, false);
        (bool okStrict, uint8 rStrict) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, true, false);
        (bool okPure, uint8 rPure) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, false, false);
        require(okStrict && rStrict == PermissionPolicyHarness.REASON_PERMITTED, "S(strict) permits permission-only revoke");
        require(okPure && rPure == PermissionPolicyHarness.REASON_PERMITTED, "S(pure) permits permission-only revoke");

        // Restore permission, deactivate subject -> S(strict) refuses SUBJECT_INACTIVE, S(pure) permits
        matrix.setPermission(APP, ROLE, ACTION, true);
        identities.deactivateSubject(SUBJ_1);
        (okStrict, rStrict) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, true, false);
        (okPure, rPure) =
            PermissionPolicyHarness.evaluate(matrix, identities, b, PermissionPolicyHarness.RULE_S, false, false);
        require(
            !okStrict && rStrict == PermissionPolicyHarness.REASON_SUBJECT_INACTIVE,
            "S(strict) must reject deactivated subject"
        );
        require(okPure && rPure == PermissionPolicyHarness.REASON_PERMITTED, "S(pure) must permit deactivated subject");
    }

    function testAntiSpoofingEpochForgeryRebindAndStayIndependence() public {
        matrix.setPermission(APP, ROLE, ACTION, true);

        // Write-once binding captured at selection (epoch = 0)
        PermissionPolicyHarness.Binding memory binding = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: matrix.revocationEpochOf(APP, ROLE, ACTION),
            bound: true
        });
        require(binding.bound && binding.epochAtSelection == 0, "initial binding mismatch");

        // 1. Future epoch forgery (claiming epochAtSelection = 5 when live epoch = 0) MUST fail Rule U!
        PermissionPolicyHarness.Binding memory futureSpoof = PermissionPolicyHarness.Binding({
            actor: ACTOR_1,
            appId: APP,
            roleKey: ROLE,
            actionKey: ACTION,
            expectedSubjectId: SUBJ_1,
            epochAtSelection: 5,
            bound: true
        });
        (bool ok, uint8 reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, futureSpoof, PermissionPolicyHarness.RULE_U, true, false);
        require(
            !ok && reason == PermissionPolicyHarness.REASON_AUTHORITY_INTERRUPTED,
            "future epoch spoof must fail strict equality"
        );

        // 2. Revoke + restore bumps epoch to 1; historical epoch = 0 binding fails Rule U and cannot be re-bound
        matrix.setPermission(APP, ROLE, ACTION, false);
        matrix.setPermission(APP, ROLE, ACTION, true);
        require(matrix.revocationEpochOf(APP, ROLE, ACTION) == 1, "epoch must be 1");
        require(binding.epochAtSelection == 0, "original binding must remain at epoch 0");
        (ok, reason) =
            PermissionPolicyHarness.evaluate(matrix, identities, binding, PermissionPolicyHarness.RULE_U, true, false);
        require(!ok && reason == PermissionPolicyHarness.REASON_AUTHORITY_INTERRUPTED, "historical epoch 0 must fail U");

        // 3. Permission restore NEVER lifts an independent stay under S, L, or U
        bool stayActive = true;
        for (uint8 rule = 0; rule <= 2; ++rule) {
            (ok, reason) = PermissionPolicyHarness.evaluate(matrix, identities, binding, rule, false, stayActive);
            require(!ok && reason == PermissionPolicyHarness.REASON_STAY_ACTIVE, "restore must never lift stay");
        }
    }
}
