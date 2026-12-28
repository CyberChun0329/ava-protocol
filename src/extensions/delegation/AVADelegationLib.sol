// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVADecisionRegistry} from "../decisions/AVADecisionRegistry.sol";
import {AVAOffchainAnchorExtension} from "../offchain/AVAOffchainAnchorExtension.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";
import {IRuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {IAVADelegationPolicy} from "./IAVADelegationPolicy.sol";

/// @notice Shared pure and view helpers for single-hop and hierarchical delegation registries.
library AVADelegationLib {
    bytes4 internal constant SELECTOR_OFFCHAIN_RECEIPT = AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector;
    bytes4 internal constant SELECTOR_SIGNED_EVIDENCE = AVAEvidenceRegistry.registerSignedEvidence.selector;
    bytes4 internal constant SELECTOR_REGISTER_EVIDENCE = AVAEvidenceRegistry.registerEvidence.selector;
    bytes4 internal constant SELECTOR_REGISTER_GOVERNED_OBJECT = AVAGovernanceKernel.registerGovernedObject.selector;
    bytes4 internal constant SELECTOR_DECISION_CHOOSE = AVADecisionRegistry.choose.selector;
    bytes4 internal constant SELECTOR_CREATE_REQUEST = AVARequestAllocation.createRequest.selector;
    bytes4 internal constant SELECTOR_CREATE_SUPPORTED_REQUEST = AVARequestAllocation.createSupportedRequest.selector;

    bytes32 internal constant SCOPE_DECISION_REQUEST = keccak256("ava.delegation.scope.decision-request.v1");

    bytes4 internal constant PROBE_DELEGATED_SIG_MAGIC = bytes4(keccak256("DELEGATED_SIG_MAGIC()"));
    bytes4 internal constant PROBE_ACTION_REVISE_RULE = bytes4(keccak256("ACTION_REVISE_RULE()"));
    bytes4 internal constant PROBE_DELEGATION_REGISTRY = bytes4(keccak256("DELEGATION_REGISTRY()"));
    bytes4 internal constant PROBE_HIERARCHICAL_DELEGATION = bytes4(keccak256("HIERARCHICAL_DELEGATION()"));
    bytes4 internal constant PROBE_OWNER = bytes4(keccak256("OWNER()"));
    bytes32 internal constant EXPECTED_ACTION_REVISE_RULE = keccak256("ava.extension.rule-governance.revise.v1");

    uint256 internal constant PROBE_GAS_STIPEND = 50_000;

    struct ScopeExpectation {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 roleKey;
        bytes32 actionKey;
        bytes32 principalSubjectId;
        bytes32 scopeHash;
    }

    function isDisallowedRootGranter(address account, address allowedRegistry, bytes4 allowedRegistryProbe)
        internal
        view
        returns (bool)
    {
        // Deliberately checks `.code.length == 0` so EIP-7702 delegated EOAs are also probed.
        if (account.code.length == 0) return false;
        (bool hasSingleHop, bytes32 singleHopReg) = probeRaw(account, PROBE_DELEGATION_REGISTRY);
        bool isSingleHop = hasSingleHop && singleHopReg != bytes32(0);
        (bool hasHierarchical, bytes32 hierarchicalReg) = probeRaw(account, PROBE_HIERARCHICAL_DELEGATION);
        bool isHierarchical = hasHierarchical && hierarchicalReg != bytes32(0);
        if (!isSingleHop && !isHierarchical) return false;
        if (isSingleHop && isHierarchical) return true;
        bytes32 expectedWord = bytes32(uint256(uint160(allowedRegistry)));
        bool matchesAllowed = (
            isSingleHop && allowedRegistryProbe == PROBE_DELEGATION_REGISTRY && singleHopReg == expectedWord
        ) || (isHierarchical && allowedRegistryProbe == PROBE_HIERARCHICAL_DELEGATION && hierarchicalReg == expectedWord);
        if (!matchesAllowed) return true;
        (bool hasOwner, bytes32 ownerWord) = probeRaw(account, PROBE_OWNER);
        address owner = address(uint160(uint256(ownerWord)));
        if (!hasOwner || owner == address(0) || uint256(ownerWord) >> 160 != 0) return true;
        if (owner.code.length == 0) return false;
        return probeNonZero(owner, PROBE_DELEGATION_REGISTRY) || probeNonZero(owner, PROBE_HIERARCHICAL_DELEGATION);
    }

    function matchesScope(
        ScopeExpectation memory expected,
        bytes32 appId,
        bytes32 workflowKey,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 scopedValue
    ) internal pure returns (bool) {
        return appId == expected.appId && workflowKey != bytes32(0)
            && (expected.workflowKey == bytes32(0) || workflowKey == expected.workflowKey)
            && roleKey == expected.roleKey && authorityId == expected.principalSubjectId
            && (expected.scopeHash == bytes32(0) || scopedValue == expected.scopeHash);
    }

    function decisionRequestScopeHash(uint256 requestId) internal pure returns (bytes32 hash) {
        bytes32 scopeKey = SCOPE_DECISION_REQUEST;
        assembly ("memory-safe") {
            mstore(0x00, scopeKey)
            mstore(0x20, requestId)
            hash := keccak256(0x00, 0x40)
        }
    }

    function actionKey(bytes32 appId, bytes32 roleKey, bytes32 actionKey_, address target, bytes4 selector)
        internal
        pure
        returns (bytes32 hash)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 32), roleKey)
            mstore(add(ptr, 64), actionKey_)
            mstore(add(ptr, 96), and(target, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 128), and(selector, shl(224, 0xffffffff)))
            hash := keccak256(ptr, 160)
        }
    }

    function isL1Selector(bytes4 selector) internal pure returns (bool) {
        return selector == SELECTOR_OFFCHAIN_RECEIPT || selector == SELECTOR_SIGNED_EVIDENCE;
    }

    function isBuiltinL2Selector(bytes4 selector) internal pure returns (bool) {
        return selector == SELECTOR_REGISTER_EVIDENCE || selector == SELECTOR_REGISTER_GOVERNED_OBJECT
            || selector == SELECTOR_DECISION_CHOOSE || selector == SELECTOR_CREATE_REQUEST
            || selector == SELECTOR_CREATE_SUPPORTED_REQUEST;
    }

    function readWordUnchecked(bytes calldata data, uint256 base, uint256 wordIndex)
        internal
        pure
        returns (bytes32 word)
    {
        assembly ("memory-safe") {
            word := calldataload(add(data.offset, add(base, shl(5, wordIndex))))
        }
    }

    function readMemWord(bytes memory data, uint256 offset) internal pure returns (bytes32 word) {
        assembly ("memory-safe") {
            word := mload(add(add(data, 32), offset))
        }
    }

    function probeRaw(address target, bytes4 selector) internal view returns (bool ok32, bytes32 word) {
        assembly ("memory-safe") {
            mstore(0x00, selector)
            let ok := staticcall(PROBE_GAS_STIPEND, target, 0x00, 0x04, 0x00, 0x20)
            ok32 := and(ok, eq(returndatasize(), 0x20))
            if ok32 { word := mload(0x00) }
        }
    }

    function probeNonZero(address target, bytes4 selector) internal view returns (bool) {
        (bool ok, bytes32 w) = probeRaw(target, selector);
        return ok && w != bytes32(0);
    }

    function isForbiddenTarget(
        address target,
        address self,
        address appRegistry,
        address identityRegistry,
        address authorityMatrix,
        address rulePackageRegistry,
        address disclosureRegistry,
        address corrections,
        address v1DelegationRegistry,
        address ruleGovernance
    ) internal view returns (bool) {
        if (
            target == self || target == appRegistry || target == identityRegistry || target == authorityMatrix
                || target == rulePackageRegistry || target == disclosureRegistry || target == corrections
                || (v1DelegationRegistry != address(0) && target == v1DelegationRegistry)
                || (ruleGovernance != address(0) && target == ruleGovernance)
        ) {
            return true;
        }
        (bool ok, bytes32 w) = probeRaw(target, PROBE_ACTION_REVISE_RULE);
        if (ok && w == EXPECTED_ACTION_REVISE_RULE) return true;
        if (probeNonZero(target, PROBE_DELEGATED_SIG_MAGIC)) return true;
        if (probeNonZero(target, PROBE_DELEGATION_REGISTRY)) return true;
        return probeNonZero(target, PROBE_HIERARCHICAL_DELEGATION);
    }

    function validateBuiltinTargetBinding(
        address target,
        bytes4 selector,
        bytes32 actionKey_,
        address governanceKernel,
        address evidenceRegistry
    ) internal view {
        if (selector == SELECTOR_SIGNED_EVIDENCE || selector == SELECTOR_REGISTER_EVIDENCE) {
            if (target != evidenceRegistry || actionKey_ != AVACoreTypes.ACTION_REGISTER_EVIDENCE) {
                revert AVACoreTypes.InvalidState(0);
            }
        } else if (selector == SELECTOR_REGISTER_GOVERNED_OBJECT) {
            if (target != governanceKernel || actionKey_ != AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT) {
                revert AVACoreTypes.InvalidState(0);
            }
        } else if (
            selector == SELECTOR_OFFCHAIN_RECEIPT || selector == SELECTOR_DECISION_CHOOSE
                || selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST
        ) {
            if (address(AVAOffchainAnchorExtension(target).GOVERNANCE_KERNEL()) != governanceKernel) {
                revert AVACoreTypes.InvalidState(0);
            }
            if (
                (selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST)
                    && actionKey_ != AVARequestAllocation(target).ACTION_CREATE_REQUEST()
            ) {
                revert AVACoreTypes.InvalidState(0);
            }
        }
    }

    function readDecisionRequestScope(address target, uint256 requestId)
        internal
        view
        returns (bool ok, bytes32 reqAppId, bytes32 reqWorkflowKey)
    {
        bytes4 getReqSel = AVADecisionRegistry.getRequest.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, getReqSel)
            mstore(add(ptr, 4), requestId)
            let callOk := staticcall(gas(), target, ptr, 0x24, ptr, 0x60)
            ok := and(callOk, iszero(lt(returndatasize(), 0x60)))
            reqAppId := mload(add(ptr, 0x20))
            reqWorkflowKey := mload(add(ptr, 0x40))
        }
    }

    function findAdmissibleOptionActionKey(
        address target,
        uint256 requestId,
        address principalAccount,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 optionKey
    ) internal view returns (bool optionMatched, bytes32 matchedActionKey) {
        bytes4 getAdmSel = AVADecisionRegistry.getAdmissibleDecisions.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, getAdmSel)
            mstore(add(ptr, 4), requestId)
            mstore(add(ptr, 0x24), and(principalAccount, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x44), roleKey)
            mstore(add(ptr, 0x64), authorityId)
            let callOk := staticcall(gas(), target, ptr, 0x84, 0, 0)
            let rds := returndatasize()
            if iszero(callOk) {
                returndatacopy(ptr, 0, rds)
                revert(ptr, rds)
            }
            if iszero(lt(rds, 0x40)) {
                returndatacopy(ptr, 0, rds)
                let off := mload(ptr)
                if and(iszero(gt(off, sub(rds, 0x20))), iszero(gt(off, 0xffffffff))) {
                    let arrLen := mload(add(ptr, off))
                    let dataStart := add(off, 0x20)
                    if iszero(gt(arrLen, div(sub(rds, dataStart), 0xc0))) {
                        let cur := add(ptr, dataStart)
                        let end := add(cur, mul(arrLen, 0xc0))
                        for {} lt(cur, end) { cur := add(cur, 0xc0) } {
                            if eq(mload(cur), optionKey) {
                                matchedActionKey := mload(add(cur, 0x40))
                                optionMatched := 1
                                break
                            }
                        }
                    }
                }
            }
        }
    }

    function extractEvidenceOrObjectCalldata(uint256 mandateId, bool isEv, bytes calldata callData)
        internal
        pure
        returns (bytes32 appId, bytes32 workflowKey, bytes32 roleKey, bytes32 authorityId, bytes32 scopedValue)
    {
        uint256 minWords = isEv ? 10 : 13;
        if (callData.length < 36) revert AVACoreTypes.InvalidState(mandateId);
        uint256 off = uint256(readWordUnchecked(callData, 4, 0));
        if (off > callData.length - 4 || callData.length - 4 - off < minWords * 32) {
            revert AVACoreTypes.InvalidState(mandateId);
        }
        uint256 base = 4 + off;
        appId = readWordUnchecked(callData, base, 0);
        workflowKey = readWordUnchecked(callData, base, 1);
        roleKey = readWordUnchecked(callData, base, 3);
        authorityId = readWordUnchecked(callData, base, isEv ? 8 : 11);
        scopedValue = readWordUnchecked(callData, base, isEv ? 6 : 4);
    }

    function extractDecisionChooseCalldata(uint256 mandateId, bytes calldata callData)
        internal
        pure
        returns (uint256 requestId, bytes32 optionKey, bytes32 roleKey, bytes32 authorityId)
    {
        if (callData.length < 4 + 7 * 32) revert AVACoreTypes.InvalidState(mandateId);
        requestId = uint256(readWordUnchecked(callData, 4, 0));
        optionKey = readWordUnchecked(callData, 4, 1);
        roleKey = readWordUnchecked(callData, 4, 4);
        authorityId = readWordUnchecked(callData, 4, 5);
    }

    function checkL1Target(
        uint8 kind,
        address verifyingContract,
        bytes4 selector,
        bytes32 actionKey_,
        address governanceKernel,
        address evidenceRegistry
    ) internal view returns (bool ok, bool isReceipt) {
        isReceipt = kind == 1;
        if (isReceipt) {
            ok = selector == SELECTOR_OFFCHAIN_RECEIPT
                && address(AVAOffchainAnchorExtension(verifyingContract).GOVERNANCE_KERNEL()) == governanceKernel;
        } else if (kind == 2) {
            ok = verifyingContract == evidenceRegistry && selector == SELECTOR_SIGNED_EVIDENCE
                && actionKey_ == AVACoreTypes.ACTION_REGISTER_EVIDENCE;
        }
    }

    function parseL1Preimage(bool isReceipt, bytes memory encodedPreimage)
        internal
        pure
        returns (
            bool ok,
            bytes32 signerWord,
            uint256 ts,
            uint256 expiresAt,
            bytes32 appId,
            bytes32 workflowKey,
            bytes32 roleKey,
            bytes32 receiptActionKey,
            bytes32 subjectId,
            bytes32 scopedValue
        )
    {
        uint256 minHead = isReceipt ? 32 : 4 * 32;
        uint256 minStruct = isReceipt ? 16 * 32 : 10 * 32;
        if (encodedPreimage.length < minHead) return (false, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        uint256 off = uint256(readMemWord(encodedPreimage, 0));
        if (off > encodedPreimage.length || encodedPreimage.length - off < minStruct) {
            return (false, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        }
        uint256 base = isReceipt ? off + 32 : off;
        ok = true;
        signerWord = readMemWord(encodedPreimage, isReceipt ? off + 7 * 32 : 1 * 32);
        ts = uint256(readMemWord(encodedPreimage, isReceipt ? off + 12 * 32 : 2 * 32));
        expiresAt = isReceipt ? uint256(readMemWord(encodedPreimage, off + 13 * 32)) : 0;
        appId = readMemWord(encodedPreimage, base);
        workflowKey = readMemWord(encodedPreimage, base + 32);
        roleKey = readMemWord(encodedPreimage, base + 3 * 32);
        receiptActionKey = isReceipt ? readMemWord(encodedPreimage, off + 5 * 32) : bytes32(0);
        subjectId = readMemWord(encodedPreimage, isReceipt ? off + 6 * 32 : off + 8 * 32);
        scopedValue = readMemWord(encodedPreimage, isReceipt ? off + 10 * 32 : off + 6 * 32);
    }

    function verifyL1Preimage(
        uint8 kind,
        address verifyingContract,
        bytes4 expectedSelector,
        address governanceKernel,
        address evidenceRegistry,
        ScopeExpectation memory expected,
        address principalAccount,
        uint64 validAfter,
        uint64 validUntil,
        bytes memory encodedPreimage,
        bytes32 digest
    ) internal view returns (bool ok, bytes32 actualWorkflowKey) {
        (bool targetOk, bool isReceipt) = checkL1Target(
            kind, verifyingContract, expectedSelector, expected.actionKey, governanceKernel, evidenceRegistry
        );
        if (!targetOk) return (false, bytes32(0));

        (
            bool parsed,
            bytes32 signerWord,
            uint256 ts,
            uint256 expiresAt,
            bytes32 appId,
            bytes32 workflowKey,
            bytes32 roleKey,
            bytes32 receiptActionKey,
            bytes32 subjectId,
            bytes32 scopedValue
        ) = parseL1Preimage(isReceipt, encodedPreimage);
        if (
            !parsed || signerWord != bytes32(uint256(uint160(principalAccount))) || ts < validAfter || ts >= validUntil
                || (
                    isReceipt
                        && (
                            receiptActionKey != expected.actionKey || expiresAt == 0 || expiresAt < ts
                                || expiresAt > validUntil
                        )
                ) || !matchesScope(expected, appId, workflowKey, roleKey, subjectId, scopedValue)
        ) {
            return (false, bytes32(0));
        }

        return (verifyL1Digest(isReceipt, verifyingContract, encodedPreimage, digest), workflowKey);
    }

    function validateBuiltinL2Calldata(
        uint256 mandateId,
        address governanceKernel,
        address target,
        bytes4 selector,
        bytes calldata callData,
        ScopeExpectation memory expected,
        address principalAccount,
        address delegate
    ) internal view returns (bytes32 actualWorkflowKey) {
        if (selector == SELECTOR_REGISTER_EVIDENCE || selector == SELECTOR_REGISTER_GOVERNED_OBJECT) {
            bytes32 appId;
            bytes32 roleKey;
            bytes32 authorityId;
            bytes32 scopedValue;
            (appId, actualWorkflowKey, roleKey, authorityId, scopedValue) =
                extractEvidenceOrObjectCalldata(mandateId, selector == SELECTOR_REGISTER_EVIDENCE, callData);
            if (!matchesScope(expected, appId, actualWorkflowKey, roleKey, authorityId, scopedValue)) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            return actualWorkflowKey;
        }
        if (selector == SELECTOR_DECISION_CHOOSE) {
            (uint256 requestId, bytes32 optionKey, bytes32 roleKey, bytes32 authorityId) =
                extractDecisionChooseCalldata(mandateId, callData);
            if (
                roleKey != expected.roleKey || authorityId != expected.principalSubjectId
                    || (expected.scopeHash != bytes32(0) && decisionRequestScopeHash(requestId) != expected.scopeHash)
            ) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            (bool ok, bytes32 reqAppId, bytes32 reqWorkflowKey) = readDecisionRequestScope(target, requestId);
            if (
                !ok || reqAppId != expected.appId || reqWorkflowKey == bytes32(0)
                    || (expected.workflowKey != bytes32(0) && reqWorkflowKey != expected.workflowKey)
            ) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            // Enforce option-level actionKey isolation: a procedural mandate cannot invoke a substantive Allocation option.
            (bool optionMatched, bytes32 matchedActionKey) = findAdmissibleOptionActionKey(
                target, requestId, principalAccount, roleKey, authorityId, optionKey
            );
            if (!optionMatched) revert AVACoreTypes.InvalidState(mandateId);
            if (matchedActionKey != expected.actionKey) {
                revert AVACoreTypes.NotAuthorised(delegate, matchedActionKey);
            }
            return reqWorkflowKey;
        }
        if (selector == SELECTOR_CREATE_REQUEST || selector == SELECTOR_CREATE_SUPPORTED_REQUEST) {
            (uint256 stateId, bytes32 responseClass, bytes32 roleKey, bytes32 authorityId) =
                extractCreateRequestCalldata(mandateId, selector == SELECTOR_CREATE_SUPPORTED_REQUEST, callData);
            (, bytes32 appId, bytes32 workflowKey) = AVAGovernanceKernel(governanceKernel).fetchSourceStateTuple(stateId);
            if (!matchesScope(expected, appId, workflowKey, roleKey, authorityId, responseClass)) {
                revert AVACoreTypes.InvalidState(mandateId);
            }
            return workflowKey;
        }
    }

    function verifyL1Digest(bool isReceipt, address verifyingContract, bytes memory encodedPreimage, bytes32 digest)
        internal
        view
        returns (bool ok)
    {
        bytes4 digestSelector = isReceipt
            ? AVAOffchainAnchorExtension.receiptDigest.selector
            : AVAEvidenceRegistry.signedEvidenceDigest.selector;
        bytes32 computedDigest;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let len := mload(encodedPreimage)
            mstore(ptr, digestSelector)
            mcopy(add(ptr, 4), add(encodedPreimage, 32), len)
            let callOk := staticcall(gas(), verifyingContract, ptr, add(len, 4), 0x00, 0x20)
            ok := and(callOk, eq(returndatasize(), 0x20))
            computedDigest := mload(0x00)
        }
        return ok && computedDigest == digest;
    }

    function extractCreateRequestCalldata(uint256 mandateId, bool supported, bytes calldata callData)
        internal
        pure
        returns (uint256 stateId, bytes32 responseClass, bytes32 roleKey, bytes32 authorityId)
    {
        if (callData.length < (supported ? 292 : 260)) revert AVACoreTypes.InvalidState(mandateId);
        stateId = uint256(readWordUnchecked(callData, 4, 0));
        responseClass = readWordUnchecked(callData, 4, 2);
        roleKey = readWordUnchecked(callData, 4, supported ? 7 : 6);
        authorityId = readWordUnchecked(callData, 4, supported ? 8 : 7);
    }

    function _allocPolicyBuffer(uint256 payloadLen)
        private
        pure
        returns (uint256 buf, uint256 totalLen, uint256 payloadDst)
    {
        bytes4 validateSel = IAVADelegationPolicy.validateDelegation.selector;
        assembly ("memory-safe") {
            buf := mload(0x40)
            let paddedLen := and(add(payloadLen, 31), not(31))
            totalLen := add(0x224, paddedLen)
            mstore(0x40, add(buf, and(add(totalLen, 31), not(31))))
            mstore(buf, validateSel)
            mstore(add(buf, 0x04), 0x20)
            let head := add(buf, 0x24)
            mstore(add(head, 0x1c0), 0x1e0)
            mstore(add(head, 0x1e0), payloadLen)
            payloadDst := add(head, 0x200)
            if and(payloadLen, 31) {
                mstore(add(payloadDst, sub(paddedLen, 32)), 0)
            }
        }
    }

    function preparePolicyPayloadCalldata(bytes calldata payload)
        internal
        pure
        returns (uint256 buf, uint256 totalLen)
    {
        uint256 payloadDst;
        (buf, totalLen, payloadDst) = _allocPolicyBuffer(payload.length);
        assembly ("memory-safe") {
            calldatacopy(payloadDst, payload.offset, payload.length)
        }
    }

    function preparePolicyPayloadMemory(bytes memory payload)
        internal
        pure
        returns (uint256 buf, uint256 totalLen)
    {
        uint256 payloadDst;
        (buf, totalLen, payloadDst) = _allocPolicyBuffer(payload.length);
        assembly ("memory-safe") {
            mcopy(payloadDst, add(payload, 32), mload(payload))
        }
    }

    function hasPolicyIdentity(address policy, bytes32 expectedIdentity) internal view returns (bool matched) {
        bytes4 sel = IRuleModuleIdentity.moduleIdentityHash.selector;
        assembly ("memory-safe") {
            mstore(0x00, sel)
            let ok := staticcall(gas(), policy, 0x00, 0x04, 0x00, 0x20)
            matched := and(
                and(and(ok, iszero(lt(returndatasize(), 0x20))), iszero(iszero(expectedIdentity))),
                eq(mload(0x00), expectedIdentity)
            )
        }
    }

    function writePolicyHeader(
        uint256 buf,
        bytes32 appId,
        bytes32 workflowKey,
        bytes32 roleKey,
        bytes32 actionKey_,
        address principalAccount,
        bytes32 principalSubjectId,
        address delegate,
        address target,
        bytes4 selector,
        bytes32 callHash,
        bool offchain
    ) internal pure {
        assembly ("memory-safe") {
            let head := add(buf, 0x24)
            mstore(add(head, 0x20), appId)
            mstore(add(head, 0x40), workflowKey)
            mstore(add(head, 0x60), roleKey)
            mstore(add(head, 0x80), actionKey_)
            mstore(add(head, 0xa0), and(principalAccount, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(head, 0xc0), principalSubjectId)
            mstore(add(head, 0xe0), and(delegate, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(head, 0x100), and(target, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(head, 0x120), and(selector, shl(224, 0xffffffff)))
            mstore(add(head, 0x160), callHash)
            mstore(add(head, 0x1a0), iszero(iszero(offchain)))
        }
    }

    function invokePreparedPolicy(
        address policy,
        uint256 buf,
        uint256 totalLen,
        uint256 mandateId,
        bytes32 scopeHash,
        uint32 useIndex,
        bool bubbleRevert
    ) internal view returns (bool ok) {
        assembly ("memory-safe") {
            let head := add(buf, 0x24)
            mstore(head, mandateId)
            mstore(add(head, 0x140), scopeHash)
            mstore(add(head, 0x180), and(useIndex, 0xffffffff))
            ok := staticcall(gas(), policy, buf, totalLen, 0, 0)
            if and(iszero(ok), bubbleRevert) {
                let rds := returndatasize()
                returndatacopy(buf, 0, rds)
                revert(buf, rds)
            }
        }
    }

    /// @dev Restores the free memory pointer to `buf`. Callers must not allocate escaping memory
    ///      between `preparePolicyPayload*` and this call, nor read from `buf` afterwards.
    function releasePolicyBuffer(uint256 buf) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, buf)
        }
    }
}
