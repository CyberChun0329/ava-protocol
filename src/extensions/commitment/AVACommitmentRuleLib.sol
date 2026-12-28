// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../AVAApplicationRegistry.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";

/// @title AVACommitmentRuleLib
/// @notice Shared rule types, canonical hashing, temporal bounds validation, and Core fact readers
///         for commitment rule v1.
/// @dev Defines the canonical 4-bit refusal taxonomy (codes 0..15) in strict priority order
///      (1 > 2 > ... > 15) and reads subject lifecycle and authority roles directly from Core
///      AVAApplicationRegistry, AVAAuthorityMatrix, and AVAIdentityRegistry without mirroring state.
library AVACommitmentRuleLib {
    // Authority-configured approval rules.
    uint8 internal constant RULE_STANDING = 0; // RULE_STANDING: Retained formation-time approval
    uint8 internal constant RULE_LIVE = 1; // RULE_LIVE: Live authority required at execution
    uint8 internal constant RULE_UNINTERRUPTED = 2; // RULE_UNINTERRUPTED: Live authority with zero revocations since selection

    // Authority-configured assessment rules.
    uint8 internal constant ASSESSMENT_AT_SELECTION = 0;
    uint8 internal constant ASSESSMENT_AT_EXECUTION = 1;

    /// @notice Canonical 4-bit refusal taxonomy (0..15) in strict priority order.
    enum RefusalCode {
        PERMITTED, // 0: All predicates satisfied
        NO_ORDER, // 1: No selected commitment/order exists
        CONSUMED, // 2: Already consumed or irreversibly produced
        CANCELLED, // 3: Formally cancelled prior to production
        PREMATURE, // 4: Current timestamp precedes selection time
        EXPIRED, // 5: Current timestamp exceeds due deadline
        STAY_ACTIVE, // 6: Active stay on obligation, case scope, or enclosing scope
        SUBJECT_MISMATCH, // 7: Missing or mismatched canonical subject binding
        SUBJECT_INACTIVE, // 8: Pinned original subject deactivated or replaced
        AUTHORITY_REVOKED, // 9: Permission currently disallowed (under RULE_LIVE or RULE_UNINTERRUPTED)
        AUTHORITY_INTERRUPTED, // 10: Permission restored after a revocation break (under RULE_UNINTERRUPTED)
        ASSESSMENT_INVALID, // 11: Origin assessment no longer Vested at origin transition (under AtExecution)
        INVALID_FORMATION, // 12: Formation flags, temporal bounds, mode, or effect commitment invalid
        EFFECT_UNKNOWN, // 13: External effect state uncertain; refuses duplicate production
        INSUFFICIENT_INFO, // 14: Incomplete facts or missing prerequisite
        EMPTY_BATCH // 15: Batch contains zero enabled items
    }

    struct RuleConfig {
        uint8 approvalRule;
        uint8 assessmentRule;
        bool requireActiveSubjectOnS;
    }

    struct RuleFacts {
        bool orderExists;
        bool consumed;
        bool cancelled;
        bool premature;
        bool expired;
        bool stayBlocked;
        bool subjectMismatch;
        bool subjectInactive;
        bool authCurrent;
        bool authUnbroken;
        bool assessmentCurrent;
        bool formationValid;
        bool effectUnknown;
        bool insufficientInfo;
        bool emptyBatch;
    }

    /// @notice Pure canonical 4-bit refusal specification oracle for commitment rule v1 (strict priority 1..15).
    /// @dev Mirrors `AVABatchCommitmentExtension._enforceAndConsumeSlot` (where `formationValid` includes non-zero
    ///      `obligationId`, `effectHash`, `actor`, `expectedSubjectId`, `originStateId`, `originTransitionId`,
    ///      valid `mode`, required `formFlags`, and `isValidTemporalBounds`).
    function evaluateRule(RuleConfig memory cfg, RuleFacts memory facts) internal pure returns (RefusalCode) {
        if (!facts.orderExists) return RefusalCode.NO_ORDER;
        if (facts.consumed) return RefusalCode.CONSUMED;
        if (facts.cancelled) return RefusalCode.CANCELLED;
        if (facts.premature) return RefusalCode.PREMATURE;
        if (facts.expired) return RefusalCode.EXPIRED;
        if (facts.stayBlocked) return RefusalCode.STAY_ACTIVE;
        if (cfg.approvalRule != RULE_STANDING || cfg.requireActiveSubjectOnS) {
            if (facts.subjectMismatch) return RefusalCode.SUBJECT_MISMATCH;
            if (facts.subjectInactive) return RefusalCode.SUBJECT_INACTIVE;
        }
        if (cfg.approvalRule != RULE_STANDING) {
            if (!facts.authCurrent) return RefusalCode.AUTHORITY_REVOKED;
            if (cfg.approvalRule == RULE_UNINTERRUPTED && !facts.authUnbroken) {
                return RefusalCode.AUTHORITY_INTERRUPTED;
            }
        }
        if (cfg.assessmentRule == ASSESSMENT_AT_EXECUTION && !facts.assessmentCurrent) {
            return RefusalCode.ASSESSMENT_INVALID;
        }
        if (!facts.formationValid) return RefusalCode.INVALID_FORMATION;
        if (facts.effectUnknown) return RefusalCode.EFFECT_UNKNOWN;
        if (facts.insufficientInfo) return RefusalCode.INSUFFICIENT_INFO;
        if (facts.emptyBatch) return RefusalCode.EMPTY_BATCH;
        return RefusalCode.PERMITTED;
    }

    /// @notice Canonical domain-separated commitment to a commitment rule v1 configuration.
    function ruleConfigHash(RuleConfig memory cfg) internal pure returns (bytes32 hash) {
        uint8 approvalRule = cfg.approvalRule;
        uint8 assessmentRule = cfg.assessmentRule;
        bool requireActiveSubjectOnS = cfg.requireActiveSubjectOnS;
        bytes32 domain = bytes32("commitment.rule-config.v1");
        // Matches keccak256(abi.encode("commitment.rule-config.v1", approvalRule, assessmentRule, requireActiveSubjectOnS)).
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, 0x80)
            mstore(add(ptr, 0x20), and(approvalRule, 0xff))
            mstore(add(ptr, 0x40), and(assessmentRule, 0xff))
            mstore(add(ptr, 0x60), iszero(iszero(requireActiveSubjectOnS)))
            mstore(add(ptr, 0x80), 0x19)
            mstore(add(ptr, 0xa0), domain)
            hash := keccak256(ptr, 0xc0)
        }
    }

    /// @notice Validates finite positive temporal bounds on-chain: 0 < selectedAt <= dueTick.
    function isValidTemporalBounds(uint40 selectedAt, uint40 dueTick) internal pure returns (bool) {
        return selectedAt > 0 && selectedAt <= dueTick;
    }

    /// @notice Reads live subject lifecycle directly from AVAIdentityRegistry.
    /// @dev Distinguishes SUBJECT_MISMATCH (zero, unknown, or bound to a different actor/app/role)
    ///      from SUBJECT_INACTIVE (original pinned subject deactivated or replaced for the same binding).
    function readSubjectFacts(
        AVAIdentityRegistry identityRegistry,
        bytes32 appId,
        bytes32 roleKey,
        address actor,
        bytes32 expectedSubjectId
    ) internal view returns (bool subjectMismatch, bool subjectInactive) {
        if (expectedSubjectId == bytes32(0)) {
            return (true, false);
        }
        if (identityRegistry.subjectOf(actor, appId, roleKey) == expectedSubjectId) {
            return (false, false);
        }
        address reg = address(identityRegistry);
        bytes4 sel = AVAIdentityRegistry.getSubjectContext.selector;
        bool sameBinding;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            mstore(0x04, expectedSubjectId)
            let ok := staticcall(gas(), reg, 0x00, 0x24, 0x00, 0x00)
            if and(ok, iszero(lt(returndatasize(), 0xa0))) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0x20, 0x60)
                sameBinding :=
                    and(
                        and(eq(mload(ptr), appId), eq(mload(add(ptr, 0x20)), roleKey)),
                        eq(mload(add(ptr, 0x40)), actor)
                    )
            }
        }
        return sameBinding ? (false, true) : (true, false);
    }

    /// @notice Returns true if `caller` is the root admin or application admin for `appId`.
    function isAppAdmin(AVAApplicationRegistry applicationRegistry, bytes32 appId, address caller)
        internal
        view
        returns (bool)
    {
        if (caller == address(0)) return false;
        return caller == applicationRegistry.ADMIN() || caller == applicationRegistry.applicationAdmin(appId);
    }

    /// @notice Returns true if `caller` holds the resolver permission for `(appId, resolverRoleKey, stayActionKey)`.
    function isResolver(
        AVAAuthorityMatrix authorityMatrix,
        bytes32 appId,
        bytes32 resolverRoleKey,
        bytes32 stayActionKey,
        address caller
    ) internal view returns (bool) {
        return authorityMatrix.isAuthorised(caller, appId, resolverRoleKey, stayActionKey);
    }
}
