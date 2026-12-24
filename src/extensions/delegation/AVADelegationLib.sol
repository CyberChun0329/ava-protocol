// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVADecisionRegistry} from "../decisions/AVADecisionRegistry.sol";
import {AVAOffchainAnchorExtension} from "../offchain/AVAOffchainAnchorExtension.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";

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
        if (encodedPreimage.length < minHead) return (false, 0, 0, 0, 0, 0, 0, 0, 0);
        uint256 off = uint256(readMemWord(encodedPreimage, 0));
        if (off > encodedPreimage.length || encodedPreimage.length - off < minStruct) {
            return (false, 0, 0, 0, 0, 0, 0, 0, 0);
        }
        uint256 base = isReceipt ? off + 32 : off;
        ok = true;
        signerWord = readMemWord(encodedPreimage, isReceipt ? off + 7 * 32 : 1 * 32);
        ts = uint256(readMemWord(encodedPreimage, isReceipt ? off + 12 * 32 : 2 * 32));
        appId = readMemWord(encodedPreimage, base);
        workflowKey = readMemWord(encodedPreimage, base + 32);
        roleKey = readMemWord(encodedPreimage, base + 3 * 32);
        receiptActionKey = isReceipt ? readMemWord(encodedPreimage, off + 5 * 32) : bytes32(0);
        subjectId = readMemWord(encodedPreimage, isReceipt ? off + 6 * 32 : off + 8 * 32);
        scopedValue = readMemWord(encodedPreimage, isReceipt ? off + 10 * 32 : off + 6 * 32);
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
}
