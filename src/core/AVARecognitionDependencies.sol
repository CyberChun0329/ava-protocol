// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "./AVACoreTypes.sol";
import {AVACoreRulePackageRegistry} from "./AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "./AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "./AVAGovernanceKernel.sol";

/// @notice Immutable, occurrence-pinned provenance for dependent governed objects.
/// @dev Eligibility loss never mutates descendants or substitutes a later source occurrence.
contract AVARecognitionDependencies {
    struct SourcePackageCache {
        uint256 pkg0;
        bytes32 app0;
        bytes32 wf0;
        bytes32 compat0;
        uint256 pkg1;
        bytes32 app1;
        bytes32 wf1;
        bytes32 compat1;
    }

    struct DagTraversal {
        uint256 objectId;
        bytes32 appId;
        uint256 firstParent;
        uint256 traversed;
        bool current;
        uint256[] evIds;
        uint256[] pkgIds;
        uint256 evCount;
    }

    struct PackedSourceOccurrence {
        uint64 recognisedStateId;
        uint64 transitionId;
        uint64 decisionPackageId;
        uint64 _reserved;
    }

    uint256 public constant MAX_DEPENDENCIES = 16;
    uint256 public constant MAX_TRAVERSAL = 64;
    uint256 private constant MULTI_DEP_SENTINEL = 1;
    uint256 private constant WAVE_WIDTH = 16;
    uint256 private constant MEMO_SLOTS = 256;
    uint256 private constant MEMO_MASK = 255;
    uint256 private constant MEMO_MISS_CUTOFF = 64;
    uint256 private constant STAGE_VERIFICATION = uint256(AVACoreTypes.Stage.Verification);
    uint256 private constant STATUS_VESTED = uint256(AVACoreTypes.RecognisedStateStatus.Vested);
    uint256 private constant STATUS_RESTORED = uint256(AVACoreTypes.RecognisedStateStatus.Restored);
    // stateBuf layout (16 slots = 0x200 B per column).
    uint256 private constant SB_ROOT_APP = 0x200;
    uint256 private constant SB_PARENT = 0x400;
    uint256 private constant SB_CUR_PACKED = 0x600;
    uint256 private constant SB_FAIL_WAVE = 0x800;
    uint256 private constant SB_MERGE_INFO = 0xa00;
    uint256 private constant SB_TOTAL_EDGES = 0xc00;
    uint256 private constant SB_ZERO_BYTES = 0xe00;
    uint256 private constant SB_WAVE_STATE_IDS = 0xe00;
    uint256 private constant SB_WAVE_LEADER_CHAIN = 0x1000;
    uint256 private constant SB_WAVE_CHAIN_SLOT = 0x1200;
    uint256 private constant SB_WAVE_ANCESTOR = 0x1400;
    uint256 private constant SB_WAVE_RET_BUF = 0x1600;
    uint256 private constant SB_WAVE_RET_DATA = 0x1640;
    uint256 private constant SB_WAVE_HASH = 0x1c40;
    uint256 private constant SB_WAVE_HASH_BYTES = 0x400;
    uint256 private constant SB_TOTAL_BYTES = 0x2040;
    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVACoreRulePackageRegistry private immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry private immutable EVIDENCE_REGISTRY;
    // 0 = empty, 1 = multi-parent sentinel in multiDeps,
    // >1 = (uint64(decisionPackageId) << 128) | (uint64(stateId) << 64) | uint64(transitionId) (>= 2^64).
    mapping(uint256 => uint256) private singleDep;
    mapping(uint256 => PackedSourceOccurrence[]) private multiDeps;

    // Kernel creates this helper in its own constructor; do not call it until deployment completes.
    constructor(
        AVAGovernanceKernel kernel,
        AVACoreRulePackageRegistry rulePackageRegistry,
        AVAEvidenceRegistry evidenceRegistry
    ) {
        GOVERNANCE_KERNEL = kernel;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry;
        EVIDENCE_REGISTRY = evidenceRegistry;
    }

    function bind(uint256 objectId, AVACoreTypes.SourceOccurrence[] calldata input) external {
        _bind(objectId, input);
        requireCurrent(objectId);
    }

    function bindForVerifiedObject(uint256 objectId, bytes32 appId, AVACoreTypes.SourceOccurrence[] calldata input)
        external
    {
        if (appId == bytes32(0)) revert AVACoreTypes.InvalidState(objectId);
        _bind(objectId, input);
        if (!_dependenciesCurrent(objectId, appId)) revert AVACoreTypes.InvalidState(objectId);
    }

    function _bind(uint256 objectId, AVACoreTypes.SourceOccurrence[] calldata input) private {
        if (msg.sender != address(GOVERNANCE_KERNEL)) {
            revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT);
        }
        uint256 len = input.length;
        if (singleDep[objectId] != 0 || len == 0 || len > MAX_DEPENDENCIES) {
            revert AVACoreTypes.InvalidState(objectId);
        }
        if (len == 1) {
            uint256 stateId = input[0].recognisedStateId;
            uint256 transitionId = input[0].transitionId;
            if (
                stateId == 0 || transitionId == 0 || stateId > type(uint64).max || transitionId > type(uint64).max
            ) {
                revert AVACoreTypes.InvalidState(stateId);
            }
            uint256 decisionPackageId = _validatedTransitionDecisionPackage(stateId, transitionId);
            singleDep[objectId] = (decisionPackageId << 128) | (stateId << 64) | transitionId;
        } else {
            singleDep[objectId] = MULTI_DEP_SENTINEL;
            PackedSourceOccurrence[] storage stored = multiDeps[objectId];
            uint256 previous;
            for (uint256 i; i < len;) {
                uint256 stateId = input[i].recognisedStateId;
                uint256 transitionId = input[i].transitionId;
                if (
                    stateId <= previous || transitionId == 0 || stateId > type(uint64).max
                        || transitionId > type(uint64).max
                ) {
                    revert AVACoreTypes.InvalidState(stateId);
                }
                uint256 decisionPackageId = _validatedTransitionDecisionPackage(stateId, transitionId);
                previous = stateId;
                stored.push(
                    PackedSourceOccurrence(uint64(stateId), uint64(transitionId), uint64(decisionPackageId), 0)
                );
                unchecked {
                    ++i;
                }
            }
        }
    }

    function getDependencies(uint256 objectId) external view returns (AVACoreTypes.SourceOccurrence[] memory deps) {
        GOVERNANCE_KERNEL.getGovernedObjectReference(objectId);
        uint256 packed = singleDep[objectId];
        if (packed == 0) return new AVACoreTypes.SourceOccurrence[](0);
        if (packed != MULTI_DEP_SENTINEL) {
            deps = new AVACoreTypes.SourceOccurrence[](1);
            deps[0] = AVACoreTypes.SourceOccurrence(uint64(packed >> 64), uint64(packed));
            return deps;
        }
        PackedSourceOccurrence[] storage stored = multiDeps[objectId];
        uint256 len = stored.length;
        deps = new AVACoreTypes.SourceOccurrence[](len);
        for (uint256 i; i < len;) {
            PackedSourceOccurrence storage item = stored[i];
            deps[i] = AVACoreTypes.SourceOccurrence(item.recognisedStateId, item.transitionId);
            unchecked {
                ++i;
            }
        }
    }

    function requireCurrent(uint256 objectId) public view {
        if (!dependenciesCurrent(objectId)) revert AVACoreTypes.InvalidState(objectId);
    }

    /// @notice Verify an object whose existence and appId have already been verified by the caller.
    /// @dev Callers MUST have verified that objectId exists in GOVERNANCE_KERNEL and belongs to appId.
    function requireCurrentForVerifiedObject(uint256 objectId, bytes32 appId) external view {
        if (appId == bytes32(0) || !_dependenciesCurrent(objectId, appId)) {
            revert AVACoreTypes.InvalidState(objectId);
        }
    }

    /// @notice Check dependency currency for an object whose existence and appId have already been verified by the caller.
    /// @dev Callers MUST have verified that objectId exists in GOVERNANCE_KERNEL and belongs to appId.
    function dependenciesCurrentForVerifiedObject(uint256 objectId, bytes32 appId) external view returns (bool) {
        if (appId == bytes32(0)) revert AVACoreTypes.InvalidState(objectId);
        return _dependenciesCurrent(objectId, appId);
    }

    /// @notice Verify multiple objects in one view call, sharing only call-local verified chain suffixes.
    /// @dev Enforces each object's own MAX_TRAVERSAL bound and reverts on the first non-current object.
    function requireAllCurrent(uint256[] calldata objectIds) external view {
        _requireAllCurrent(objectIds, bytes32(0), false);
    }

    /// @notice Batch-verify objects whose existence and common appId have already been verified by the caller.
    /// @dev Callers MUST have verified that every objectId exists in GOVERNANCE_KERNEL and belongs to appId.
    function requireAllCurrentForVerifiedApp(uint256[] calldata objectIds, bytes32 appId) external view {
        if (appId == bytes32(0)) revert AVACoreTypes.InvalidState(0);
        _requireAllCurrent(objectIds, appId, true);
    }

    function _requireAllCurrent(uint256[] calldata objectIds, bytes32 verifiedAppId, bool appVerified) private view {
        uint256 len = objectIds.length;
        if (len == 0) return;
        if (len == 1) {
            if (appVerified) {
                if (!_dependenciesCurrent(objectIds[0], verifiedAppId)) revert AVACoreTypes.InvalidState(objectIds[0]);
            } else {
                requireCurrent(objectIds[0]);
            }
            return;
        }
        bool[] memory results = _dependenciesCurrentBatch(objectIds, verifiedAppId, appVerified);
        for (uint256 i; i < len;) {
            if (!results[i]) revert AVACoreTypes.InvalidState(objectIds[i]);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Evaluate multiple objects in one view call, sharing only call-local verified chain suffixes.
    function dependenciesCurrentBatch(uint256[] calldata objectIds) external view returns (bool[] memory results) {
        uint256 len = objectIds.length;
        if (len == 0) return new bool[](0);
        if (len == 1) {
            results = new bool[](1);
            results[0] = dependenciesCurrent(objectIds[0]);
            return results;
        }
        return _dependenciesCurrentBatch(objectIds, bytes32(0), false);
    }

    /// @notice Batch-evaluate objects whose existence and common appId have already been verified by the caller.
    /// @dev Callers MUST have verified that every objectId exists in GOVERNANCE_KERNEL and belongs to appId.
    function dependenciesCurrentBatchForVerifiedApp(uint256[] calldata objectIds, bytes32 appId)
        external
        view
        returns (bool[] memory results)
    {
        if (appId == bytes32(0)) revert AVACoreTypes.InvalidState(0);
        uint256 len = objectIds.length;
        if (len == 0) return new bool[](0);
        if (len == 1) {
            results = new bool[](1);
            results[0] = _dependenciesCurrent(objectIds[0], appId);
            return results;
        }
        return _dependenciesCurrentBatch(objectIds, appId, true);
    }

    function _dependenciesCurrentBatch(uint256[] calldata objectIds, bytes32 verifiedAppId, bool appVerified)
        private
        view
        returns (bool[] memory results)
    {
        uint256 len = objectIds.length;
        results = new bool[](len);
        SourcePackageCache memory sourcePackage;
        for (uint256 chunkStart; chunkStart < len;) {
            uint256 chunkLen = len - chunkStart;
            if (chunkLen > WAVE_WIDTH) chunkLen = WAVE_WIDTH;
            _processWaveChunk(objectIds, chunkStart, chunkLen, verifiedAppId, appVerified, sourcePackage, results);
            unchecked {
                chunkStart += chunkLen;
            }
        }
    }

    struct WaveContext {
        uint256 stateBuf;
        uint256 evBuf;
        uint256 evCap;
        uint256 evCount;
        uint256 memoBuf;
        uint256 memoCount;
        uint256 memoMisses;
        uint256 memoHits;
        bool memoDisabled;
    }

    function _processWaveChunk(
        uint256[] calldata objectIds,
        uint256 chunkStart,
        uint256 n,
        bytes32 verifiedAppId,
        bool appVerified,
        SourcePackageCache memory sourcePackage,
        bool[] memory results
    ) private view {
        // stateBuf layout (16 slots = 0x200 B per column):
        // 0x000 rootObj | 0x200 rootApp | 0x400 parent | 0x600 curPacked
        // 0x800 failWave | 0xa00 mergeInfo | 0xc00 totalEdges
        // 0xe00 waveStateIds | 0x1000 waveLeaderChain | 0x1200 waveChainSlot | 0x1400 waveAncestor
        // 0x1600..0x1c40 waveRetBuf (0x40 header + 48 words)
        // 0x1c40..0x2040 waveHash (32 slots for O(1) same-wave deduplication: stores slot+1)
        WaveContext memory wctx;
        uint256 stateBuf;
        assembly ("memory-safe") {
            stateBuf := mload(0x40)
            mstore(0x40, add(stateBuf, SB_TOTAL_BYTES))
            calldatacopy(stateBuf, calldatasize(), SB_ZERO_BYTES)
        }
        wctx.stateBuf = stateBuf;

        uint256 activeCount;
        for (uint256 c; c < n;) {
            uint256 objId = objectIds[chunkStart + c];
            bytes32 appId = appVerified ? verifiedAppId : _rootAppId(objId);
            uint256 packed = singleDep[objId];
            if (packed == 0) {
                results[chunkStart + c] = true;
            } else if (packed == MULTI_DEP_SENTINEL) {
                DagTraversal memory rootDag;
                rootDag.objectId = objId;
                rootDag.appId = appId;
                rootDag.firstParent = objId;
                rootDag.current = true;
                results[chunkStart + c] = _traverseDag(rootDag, sourcePackage);
            } else {
                assembly ("memory-safe") {
                    let off := shl(5, c)
                    mstore(add(stateBuf, off), objId)
                    mstore(add(stateBuf, add(SB_ROOT_APP, off)), appId)
                    mstore(add(stateBuf, add(SB_PARENT, off)), objId)
                    mstore(add(stateBuf, add(SB_CUR_PACKED, off)), packed)
                }
                unchecked {
                    ++activeCount;
                }
            }
            unchecked {
                ++c;
            }
        }

        if (activeCount == 0) return;

        for (uint256 wave = 1; wave <= MAX_TRAVERSAL && activeCount != 0;) {
            uint256 uniqueCount;
            (uniqueCount, activeCount) = _prepareWave(wctx, n, wave, activeCount);
            if (uniqueCount != 0) {
                _fetchWaveStates(stateBuf, uniqueCount);
                _validateWaveStates(wctx, uniqueCount, wave, activeCount, sourcePackage);
                activeCount = _advanceWaveChains(wctx, n, wave, activeCount, sourcePackage);
                if (wctx.evCount >= 512) {
                    _flushEvidenceBitmask(wctx.evBuf, wctx.evCount, stateBuf);
                    wctx.evCount = 0;
                }
            }
            unchecked {
                ++wave;
            }
        }

        if (wctx.evCount != 0) {
            _flushEvidenceBitmask(wctx.evBuf, wctx.evCount, stateBuf);
        }

        // Resolve final results for all single-parent chains (follow acyclic merge chains <= 16 hops).
        assembly ("memory-safe") {
            let resBase := add(results, add(0x20, shl(5, chunkStart)))
            for { let c := 0 } lt(c, n) { c := add(c, 1) } {
                let off := shl(5, c)
                // Only chains initialized into rootObj (non-zero) were single-parent chains.
                if iszero(mload(add(stateBuf, off))) { continue }
                let ok := 1
                let cur := c
                let minWave := 1
                for {} 1 {} {
                    let curOff := shl(5, cur)
                    let fw := mload(add(stateBuf, add(SB_FAIL_WAVE, curOff)))
                    if iszero(lt(fw, minWave)) {
                        ok := 0
                        break
                    }
                    let mInfo := mload(add(stateBuf, add(SB_MERGE_INFO, curOff)))
                    if iszero(mInfo) { break }
                    cur := sub(and(mInfo, 0xff), 1)
                    minWave := shr(8, mInfo)
                }
                mstore(add(resBase, off), ok)
            }
        }
    }

    function _prepareWave(WaveContext memory wctx, uint256 n, uint256 wave, uint256 activeCount)
        private
        pure
        returns (uint256 uniqueCount, uint256 nextActiveCount)
    {
        uint256 stateBuf = wctx.stateBuf;
        uint256 memoBuf = wctx.memoBuf;
        bool memoDisabled = wctx.memoDisabled;
        uint256 memoMisses = wctx.memoMisses;
        uint256 memoHits = wctx.memoHits;
        bytes4 invalidStateSel = AVACoreTypes.InvalidState.selector;
        nextActiveCount = activeCount;
        assembly ("memory-safe") {
            let waveHash := add(stateBuf, SB_WAVE_HASH)
            calldatacopy(waveHash, calldatasize(), SB_WAVE_HASH_BYTES)
            for { let c := 0 } lt(c, n) { c := add(c, 1) } {
                let off := shl(5, c)
                let packed := mload(add(stateBuf, add(SB_CUR_PACKED, off)))
                if iszero(packed) {
                    mstore(add(stateBuf, add(SB_WAVE_CHAIN_SLOT, off)), 0xff)
                    continue
                }
                let appId := mload(add(stateBuf, add(SB_ROOT_APP, off)))
                let stateId := and(shr(64, packed), 0xffffffffffffffff)
                let hitMemo := 0
                if memoBuf {
                    if iszero(memoDisabled) {
                        let h := and(xor(mul(stateId, 2654435761), and(packed, 0xffffffffffffffff)), MEMO_MASK)
                        for { let p := 0 } lt(p, 4) { p := add(p, 1) } {
                            let mPtr := add(memoBuf, mul(and(add(h, p), MEMO_MASK), 0x60))
                            let existing := mload(mPtr)
                            if iszero(existing) { break }
                            if and(eq(existing, packed), eq(mload(add(mPtr, 0x20)), appId)) {
                                let val := mload(add(mPtr, 0x40))
                                let ownerChain := and(shr(40, val), 0xff)
                                let ownerTotal := mload(add(stateBuf, add(SB_TOTAL_EDGES, shl(5, ownerChain))))
                                if ownerTotal {
                                    let memoAnc := and(val, 0xffffffffff)
                                    let parentObj := mload(add(stateBuf, add(SB_PARENT, off)))
                                    if iszero(lt(memoAnc, parentObj)) {
                                        mstore(0x00, invalidStateSel)
                                        mstore(0x04, stateId)
                                        revert(0x00, 0x24)
                                    }
                                    let ownerWave := shr(48, val)
                                    let total := add(sub(wave, 1), add(sub(ownerTotal, ownerWave), 1))
                                    if gt(total, 64) {
                                        mstore(0x00, invalidStateSel)
                                        mstore(0x04, mload(add(stateBuf, off)))
                                        revert(0x00, 0x24)
                                    }
                                    mstore(add(stateBuf, add(SB_MERGE_INFO, off)), or(add(ownerChain, 1), shl(8, ownerWave)))
                                    mstore(add(stateBuf, add(SB_TOTAL_EDGES, off)), total)
                                    mstore(add(stateBuf, add(SB_CUR_PACKED, off)), 0)
                                    mstore(add(stateBuf, add(SB_WAVE_CHAIN_SLOT, off)), 0xff)
                                    nextActiveCount := sub(nextActiveCount, 1)
                                    memoHits := add(memoHits, 1)
                                    hitMemo := 1
                                }
                                break
                            }
                        }
                        if iszero(hitMemo) {
                            memoMisses := add(memoMisses, 1)
                            if and(iszero(memoHits), iszero(lt(memoMisses, MEMO_MISS_CUTOFF))) {
                                memoDisabled := 1
                            }
                        }
                    }
                }
                if hitMemo { continue }

                // O(1) 32-slot open-addressed same-wave deduplication (load factor <= 16/32 = 50%).
                let foundSlot := 0xff
                let wh := and(packed, 31)
                for { let p := 0 } lt(p, 32) { p := add(p, 1) } {
                    let hPtr := add(waveHash, shl(5, and(add(wh, p), 31)))
                    let entry := mload(hPtr)
                    if iszero(entry) {
                        foundSlot := uniqueCount
                        let uOff := shl(5, foundSlot)
                        mstore(add(stateBuf, add(SB_WAVE_LEADER_CHAIN, uOff)), c)
                        mstore(add(stateBuf, add(SB_WAVE_STATE_IDS, uOff)), stateId)
                        mstore(hPtr, add(foundSlot, 1))
                        uniqueCount := add(uniqueCount, 1)
                        break
                    }
                    let u := sub(entry, 1)
                    let leader := mload(add(stateBuf, add(SB_WAVE_LEADER_CHAIN, shl(5, u))))
                    let lOff := shl(5, leader)
                    if and(eq(packed, mload(add(stateBuf, add(SB_CUR_PACKED, lOff)))), eq(appId, mload(add(stateBuf, add(SB_ROOT_APP, lOff))))) {
                        foundSlot := u
                        mstore(add(stateBuf, add(SB_MERGE_INFO, off)), or(add(leader, 1), shl(8, wave)))
                        break
                    }
                }
                mstore(add(stateBuf, add(SB_WAVE_CHAIN_SLOT, off)), foundSlot)
            }
        }
        wctx.memoMisses = memoMisses;
        wctx.memoHits = memoHits;
        wctx.memoDisabled = memoDisabled;
    }

    function _fetchWaveStates(uint256 stateBuf, uint256 uniqueCount) private view {
        address kernel = address(GOVERNANCE_KERNEL);
        bytes4 singleSel = AVAGovernanceKernel.fetchSourceStateTuple.selector;
        bytes4 batchSel = AVAGovernanceKernel.stateDependencyTupleBatch.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let retBuf := add(stateBuf, SB_WAVE_RET_BUF)
            switch uniqueCount
            case 1 {
                mstore(ptr, singleSel)
                mstore(add(ptr, 0x04), mload(add(stateBuf, SB_WAVE_STATE_IDS)))
                let ok := staticcall(gas(), kernel, ptr, 0x24, add(retBuf, 0x40), 0x60)
                if iszero(ok) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
                if iszero(eq(returndatasize(), 0x60)) { revert(0, 0) }
            }
            default {
                mstore(ptr, batchSel)
                mstore(add(ptr, 0x04), 0x20)
                mstore(add(ptr, 0x24), uniqueCount)
                let idsBytes := shl(5, uniqueCount)
                mcopy(add(ptr, 0x44), add(stateBuf, SB_WAVE_STATE_IDS), idsBytes)
                let ok := staticcall(gas(), kernel, ptr, add(0x44, idsBytes), 0, 0)
                let rsize := returndatasize()
                if iszero(ok) {
                    returndatacopy(ptr, 0, rsize)
                    revert(ptr, rsize)
                }
                let expected := add(0x40, mul(uniqueCount, 0x60))
                if iszero(eq(rsize, expected)) { revert(0, 0) }
                returndatacopy(retBuf, 0, rsize)
                if or(iszero(eq(mload(retBuf), 0x20)), iszero(eq(mload(add(retBuf, 0x20)), mul(uniqueCount, 3)))) {
                    revert(0, 0)
                }
            }
        }
    }

    function _validateWaveStates(
        WaveContext memory wctx,
        uint256 uniqueCount,
        uint256 wave,
        uint256 activeCount,
        SourcePackageCache memory sourcePackage
    ) private view {
        // Lazily allocate or grow evBuf before entering the inner loop.
        uint256 needed = wctx.evCount + uniqueCount;
        if (wctx.evBuf == 0) {
            uint256 buf;
            assembly ("memory-safe") {
                buf := mload(0x40)
                mstore(0x40, add(buf, shl(5, 64)))
            }
            wctx.evBuf = buf;
            wctx.evCap = 64;
        } else if (needed > wctx.evCap) {
            uint256 oldBuf = wctx.evBuf;
            uint256 oldCount = wctx.evCount;
            uint256 newBuf;
            assembly ("memory-safe") {
                newBuf := mload(0x40)
                mstore(0x40, add(newBuf, shl(5, 528)))
                mcopy(newBuf, oldBuf, shl(5, oldCount))
            }
            wctx.evBuf = newBuf;
            wctx.evCap = 528;
        }

        // Lazily allocate cross-depth memo only when >= 2 distinct chains remain active and memo is enabled.
        if (wctx.memoBuf == 0 && !wctx.memoDisabled && uniqueCount > 1) {
            uint256 mBuf;
            assembly ("memory-safe") {
                let memoBytes := mul(MEMO_SLOTS, 0x60)
                mBuf := mload(0x40)
                mstore(0x40, add(mBuf, memoBytes))
                calldatacopy(mBuf, calldatasize(), memoBytes)
            }
            wctx.memoBuf = mBuf;
        }

        uint256 stateBuf = wctx.stateBuf;
        uint256 evBuf = wctx.evBuf;
        uint256 evCount = wctx.evCount;
        uint256 memoBuf = wctx.memoBuf;
        uint256 memoCount = wctx.memoCount;
        bool recordMemo = memoBuf != 0 && !wctx.memoDisabled && activeCount > 1;
        uint256 pkg0 = sourcePackage.pkg0;
        bytes32 app0 = sourcePackage.app0;
        bytes32 wf0 = sourcePackage.wf0;
        bytes4 invalidStateSel = AVACoreTypes.InvalidState.selector;
        uint256 u;

        while (u < uniqueCount) {
            assembly ("memory-safe") {
                let retData := add(stateBuf, SB_WAVE_RET_DATA)
                let evBase := add(evBuf, shl(5, evCount))
                let waveShifted := shl(88, wave)
                for {} lt(u, uniqueCount) { u := add(u, 1) } {
                    let uOff := shl(5, u)
                    let c := mload(add(stateBuf, add(SB_WAVE_LEADER_CHAIN, uOff)))
                    let cOff := shl(5, c)
                    let packed := mload(add(stateBuf, add(SB_CUR_PACKED, cOff)))
                    let rPtr := add(retData, mul(u, 0x60))
                    let stateWord := mload(rPtr)
                    let srcPkg := and(shr(120, stateWord), 0xffffffffff)
                    if or(iszero(srcPkg), iszero(eq(srcPkg, pkg0))) { break }
                    if iszero(eq(shr(128, packed), pkg0)) { break }
                    let anc := and(stateWord, 0xffffffffff)
                    if or(
                        or(
                            iszero(eq(mload(add(rPtr, 0x20)), mload(add(stateBuf, add(SB_ROOT_APP, cOff))))),
                            iszero(lt(anc, mload(add(stateBuf, add(SB_PARENT, cOff)))))
                        ),
                        or(iszero(eq(app0, mload(add(rPtr, 0x20)))), iszero(eq(wf0, mload(add(rPtr, 0x40)))))
                    ) {
                        mstore(0x00, invalidStateSel)
                        mstore(0x04, and(shr(64, packed), 0xffffffffffffffff))
                        revert(0x00, 0x24)
                    }
                    mstore(add(stateBuf, add(SB_WAVE_ANCESTOR, uOff)), anc)
                    let status := and(shr(248, stateWord), 0xff)
                    switch and(
                        and(
                            eq(and(shr(240, stateWord), 0xff), 2),
                            eq(and(shr(80, stateWord), 0xffffffffff), and(packed, 0xffffffffffffffff))
                        ),
                        or(eq(status, 5), eq(status, 9))
                    )
                    case 0 { mstore(add(stateBuf, add(SB_FAIL_WAVE, cOff)), wave) }
                    default {
                        mstore(
                            evBase,
                            or(
                                or(and(shr(160, stateWord), 0xffffffffff), shl(40, srcPkg)),
                                or(shl(80, c), waveShifted)
                            )
                        )
                        evBase := add(evBase, 0x20)
                        evCount := add(evCount, 1)
                    }
                }
            }
            if (u < uniqueCount) {
                // Slow path: resolve missing package(s) via _cachedPackage and validate item u.
                uint256 c;
                uint256 packed;
                uint256 stateWord;
                bytes32 srcApp;
                bytes32 srcWf;
                bytes32 rootApp;
                uint256 parentObj;
                assembly ("memory-safe") {
                    let uOff := shl(5, u)
                    c := mload(add(stateBuf, add(SB_WAVE_LEADER_CHAIN, uOff)))
                    let cOff := shl(5, c)
                    packed := mload(add(stateBuf, add(SB_CUR_PACKED, cOff)))
                    rootApp := mload(add(stateBuf, add(SB_ROOT_APP, cOff)))
                    parentObj := mload(add(stateBuf, add(SB_PARENT, cOff)))
                    let rPtr := add(add(stateBuf, SB_WAVE_RET_DATA), mul(u, 0x60))
                    stateWord := mload(rPtr)
                    srcApp := mload(add(rPtr, 0x20))
                    srcWf := mload(add(rPtr, 0x40))
                }
                uint256 srcPkg = (stateWord >> 120) & 0xffffffffff;
                uint256 decPkg = packed >> 128;
                (bytes32 rApp, bytes32 rWf, bytes32 rCompat) = _cachedPackage(srcPkg, sourcePackage);
                bytes32 dApp = rApp;
                bytes32 dCompat = rCompat;
                if (decPkg != srcPkg) {
                    (dApp,, dCompat) = _cachedPackage(decPkg, sourcePackage);
                }
                pkg0 = sourcePackage.pkg0;
                app0 = sourcePackage.app0;
                wf0 = sourcePackage.wf0;
                uint256 anc = stateWord & 0xffffffffff;
                uint256 stId = uint64(packed >> 64);
                if (
                    srcApp != rootApp || anc >= parentObj || rApp != srcApp || rWf != srcWf || dApp != srcApp
                        || dCompat != rCompat
                ) revert AVACoreTypes.InvalidState(stId);
                bool baseOk = ((stateWord >> 240) & 0xff) == STAGE_VERIFICATION
                    && ((stateWord >> 80) & 0xffffffffff) == uint64(packed)
                    && (((stateWord >> 248) & 0xff) == STATUS_VESTED || ((stateWord >> 248) & 0xff) == STATUS_RESTORED);
                assembly ("memory-safe") {
                    let uOff := shl(5, u)
                    let cOff := shl(5, c)
                    mstore(add(stateBuf, add(SB_WAVE_ANCESTOR, uOff)), anc)
                    switch baseOk
                    case 0 { mstore(add(stateBuf, add(SB_FAIL_WAVE, cOff)), wave) }
                    default {
                        let evId := and(shr(160, stateWord), 0xffffffffff)
                        mstore(
                            add(evBuf, shl(5, evCount)),
                            or(or(evId, shl(40, srcPkg)), or(shl(80, c), shl(88, wave)))
                        )
                        evCount := add(evCount, 1)
                    }
                }
                unchecked {
                    ++u;
                }
            }
        }
        if (recordMemo && memoCount < 224) {
            assembly ("memory-safe") {
                for { let i := 0 } lt(i, uniqueCount) { i := add(i, 1) } {
                    if iszero(lt(memoCount, 224)) { break }
                    let uOff := shl(5, i)
                    let c := mload(add(stateBuf, add(SB_WAVE_LEADER_CHAIN, uOff)))
                    let cOff := shl(5, c)
                    let packed := mload(add(stateBuf, add(SB_CUR_PACKED, cOff)))
                    let rootApp := mload(add(stateBuf, add(SB_ROOT_APP, cOff)))
                    let anc := mload(add(stateBuf, add(SB_WAVE_ANCESTOR, uOff)))
                    let stId := and(shr(64, packed), 0xffffffffffffffff)
                    let h := and(xor(mul(stId, 2654435761), and(packed, 0xffffffffffffffff)), MEMO_MASK)
                    for { let p := 0 } lt(p, 4) { p := add(p, 1) } {
                        let mPtr := add(memoBuf, mul(and(add(h, p), MEMO_MASK), 0x60))
                        let existing := mload(mPtr)
                        if iszero(existing) {
                            mstore(mPtr, packed)
                            mstore(add(mPtr, 0x20), rootApp)
                            mstore(add(mPtr, 0x40), or(anc, or(shl(40, c), shl(48, wave))))
                            memoCount := add(memoCount, 1)
                            break
                        }
                        if and(eq(existing, packed), eq(mload(add(mPtr, 0x20)), rootApp)) {
                            break
                        }
                    }
                }
            }
        }
        wctx.evCount = evCount;
        wctx.memoCount = memoCount;
    }

    function _advanceWaveChains(
        WaveContext memory wctx,
        uint256 n,
        uint256 wave,
        uint256 activeCount,
        SourcePackageCache memory sourcePackage
    ) private view returns (uint256 nextActiveCount) {
        uint256 stateBuf = wctx.stateBuf;
        bytes4 invalidStateSel = AVACoreTypes.InvalidState.selector;
        nextActiveCount = activeCount;
        uint256 dagMask;
        assembly ("memory-safe") {
            for { let c := 0 } lt(c, n) { c := add(c, 1) } {
                let off := shl(5, c)
                let slot := mload(add(stateBuf, add(SB_WAVE_CHAIN_SLOT, off)))
                if eq(slot, 0xff) { continue }
                let sOff := shl(5, slot)
                let leader := mload(add(stateBuf, add(SB_WAVE_LEADER_CHAIN, sOff)))
                let anc := mload(add(stateBuf, add(SB_WAVE_ANCESTOR, sOff)))
                if iszero(eq(c, leader)) {
                    // Follower merged into leader in this wave; check ordering edge on follower.
                    if iszero(lt(anc, mload(add(stateBuf, add(SB_PARENT, off))))) {
                        let stId := and(shr(64, mload(add(stateBuf, add(SB_CUR_PACKED, off)))), 0xffffffffffffffff)
                        mstore(0x00, invalidStateSel)
                        mstore(0x04, stId)
                        revert(0x00, 0x24)
                    }
                    mstore(add(stateBuf, add(SB_CUR_PACKED, off)), 0)
                    nextActiveCount := sub(nextActiveCount, 1)
                    continue
                }
                // Leader: load singleDep[anc] for next wave.
                mstore(0x00, anc)
                mstore(0x20, singleDep.slot)
                let nextPacked := sload(keccak256(0x00, 0x40))
                switch nextPacked
                case 0 {
                    mstore(add(stateBuf, add(SB_TOTAL_EDGES, off)), wave)
                    mstore(add(stateBuf, add(SB_CUR_PACKED, off)), 0)
                    nextActiveCount := sub(nextActiveCount, 1)
                }
                case 1 {
                    // Multi-parent sentinel: defer to _traverseDag after this assembly loop.
                    mstore(add(stateBuf, add(SB_PARENT, off)), anc)
                    mstore(add(stateBuf, add(SB_CUR_PACKED, off)), 0)
                    nextActiveCount := sub(nextActiveCount, 1)
                    dagMask := or(dagMask, shl(c, 1))
                }
                default {
                    if eq(wave, 64) {
                        mstore(0x00, invalidStateSel)
                        mstore(0x04, mload(add(stateBuf, off)))
                        revert(0x00, 0x24)
                    }
                    mstore(add(stateBuf, add(SB_PARENT, off)), anc)
                    mstore(add(stateBuf, add(SB_CUR_PACKED, off)), nextPacked)
                }
            }
        }
        if (dagMask != 0) {
            for (uint256 c; c < n;) {
                if ((dagMask & (1 << c)) != 0) {
                    uint256 rootObj;
                    bytes32 appId;
                    uint256 firstParent;
                    assembly ("memory-safe") {
                        let off := shl(5, c)
                        rootObj := mload(add(stateBuf, off))
                        appId := mload(add(stateBuf, add(SB_ROOT_APP, off)))
                        firstParent := mload(add(stateBuf, add(SB_PARENT, off)))
                    }
                    DagTraversal memory dag;
                    dag.objectId = rootObj;
                    dag.appId = appId;
                    dag.firstParent = firstParent;
                    dag.traversed = wave;
                    dag.current = true;
                    if (!_traverseDag(dag, sourcePackage)) {
                        assembly ("memory-safe") {
                            mstore(add(stateBuf, add(SB_FAIL_WAVE, shl(5, c))), wave)
                        }
                    }
                }
                unchecked {
                    ++c;
                }
            }
        }
    }

    function _flushEvidenceBitmask(uint256 evBuf, uint256 evCount, uint256 stateBuf) private view {
        if (evCount == 1) {
            uint256 item;
            assembly ("memory-safe") {
                item := mload(evBuf)
            }
            if (!EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(item & 0xffffffffff, (item >> 40) & 0xffffffffff)) {
                uint256 c = (item >> 80) & 0xff;
                uint256 w = (item >> 88) & 0xff;
                assembly ("memory-safe") {
                    let fwPtr := add(stateBuf, add(SB_FAIL_WAVE, shl(5, c)))
                    if gt(w, mload(fwPtr)) { mstore(fwPtr, w) }
                }
            }
            return;
        }
        bytes4 sel = AVAEvidenceRegistry.areEvidenceAvailableForPackagesBitmask.selector;
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, add(0xa0, shl(6, evCount))))
            let bytesLen := shl(5, evCount)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), 0x40)
            mstore(add(ptr, 0x24), add(0x60, bytesLen))
            mstore(add(ptr, 0x44), evCount)
            let evDst := add(ptr, 0x64)
            let pkgHead := add(evDst, bytesLen)
            mstore(pkgHead, evCount)
            let pkgDst := add(pkgHead, 0x20)
            for { let j := 0 } lt(j, evCount) { j := add(j, 1) } {
                let off := shl(5, j)
                let w := mload(add(evBuf, off))
                mstore(add(evDst, off), and(w, 0xffffffffff))
                mstore(add(pkgDst, off), and(shr(40, w), 0xffffffffff))
            }
        }
        (uint256 maskData, bool allSet) = _callAndCheckEvidenceBitmask(ptr, evCount);
        if (!allSet) {
            assembly ("memory-safe") {
                for { let j := 0 } lt(j, evCount) { j := add(j, 1) } {
                    let word := mload(add(maskData, shl(5, shr(8, j))))
                    if iszero(and(shr(and(j, 255), word), 1)) {
                        let item := mload(add(evBuf, shl(5, j)))
                        let c := and(shr(80, item), 0xff)
                        let w := and(shr(88, item), 0xff)
                        let fwPtr := add(stateBuf, add(SB_FAIL_WAVE, shl(5, c)))
                        if gt(w, mload(fwPtr)) { mstore(fwPtr, w) }
                    }
                }
            }
        }
    }

    function dependenciesChanged(uint256 objectId) external view returns (bool) {
        return !dependenciesCurrent(objectId);
    }

    function dependenciesCurrent(uint256 objectId) public view returns (bool current) {
        return _dependenciesCurrent(objectId, _rootAppId(objectId));
    }

    function _dependenciesCurrent(uint256 objectId, bytes32 rootAppId) private view returns (bool current) {
        uint256 firstParent = objectId;
        uint256 traversed;
        current = true;
        uint256 packed = singleDep[firstParent];
        if (packed == 0) return current;
        // This cache lives only for this traversal; each new package is verified before reuse.
        SourcePackageCache memory sourcePackage;
        uint256 ev0;
        uint256 pkg0;
        uint256 ev1;
        uint256 pkg1;
        uint256[] memory evIds;
        uint256[] memory pkgIds;
        uint256 evCount;
        // A single-parent prefix cannot revisit its descendants: every edge must
        // point to an older object. Empty, singleton and 2-hop chains stay zero-alloc.
        while (packed > MULTI_DEP_SENTINEL) {
            unchecked {
                ++traversed;
            }
            if (traversed > MAX_TRAVERSAL) revert AVACoreTypes.InvalidState(objectId);
            (uint256 ancestor, bool baseCurrent, uint256 evidenceId, uint256 packageId) = _sourceBaseCurrent(
                uint64(packed >> 64), uint64(packed), packed >> 128, rootAppId, firstParent, sourcePackage
            );
            if (!baseCurrent) {
                current = false;
            } else if (evCount == 0) {
                ev0 = evidenceId;
                pkg0 = packageId;
                evCount = 1;
            } else if (evCount == 1) {
                ev1 = evidenceId;
                pkg1 = packageId;
                evCount = 2;
            } else {
                if (evIds.length == 0) {
                    evIds = new uint256[](MAX_TRAVERSAL);
                    pkgIds = new uint256[](MAX_TRAVERSAL);
                    assembly ("memory-safe") {
                        mstore(add(evIds, 0x20), ev0)
                        mstore(add(pkgIds, 0x20), pkg0)
                        mstore(add(evIds, 0x40), ev1)
                        mstore(add(pkgIds, 0x40), pkg1)
                    }
                }
                assembly ("memory-safe") {
                    let off := add(0x20, shl(5, evCount))
                    mstore(add(evIds, off), evidenceId)
                    mstore(add(pkgIds, off), packageId)
                }
                unchecked {
                    ++evCount;
                }
            }
            firstParent = ancestor;
            packed = singleDep[firstParent];
        }
        if (packed == 0) {
            if (evCount == 1) {
                if (!EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(ev0, pkg0)) current = false;
            } else if (evCount == 2) {
                if (pkg0 == pkg1) {
                    bytes4 sel = AVAEvidenceRegistry.areEvidenceAvailableForPackagesBitmask.selector;
                    uint256 ptr;
                    assembly ("memory-safe") {
                        ptr := mload(0x40)
                        mstore(0x40, add(ptr, 0x120))
                        mstore(ptr, sel)
                        mstore(add(ptr, 0x04), 0x40)
                        mstore(add(ptr, 0x24), 0xa0)
                        mstore(add(ptr, 0x44), 2)
                        mstore(add(ptr, 0x64), ev0)
                        mstore(add(ptr, 0x84), ev1)
                        mstore(add(ptr, 0xa4), 2)
                        mstore(add(ptr, 0xc4), pkg0)
                        mstore(add(ptr, 0xe4), pkg1)
                    }
                    (, bool allOk) = _callAndCheckEvidenceBitmask(ptr, 2);
                    if (!allOk) current = false;
                } else {
                    if (!EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(ev0, pkg0)) current = false;
                    if (!EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(ev1, pkg1)) current = false;
                }
            } else if (evCount > 2) {
                if (!_areEvidenceAllAvailable(evIds, pkgIds, evCount)) current = false;
            }
            return current;
        }
        if (evCount != 0 && evIds.length == 0) {
            evIds = new uint256[](MAX_TRAVERSAL);
            pkgIds = new uint256[](MAX_TRAVERSAL);
            evIds[0] = ev0;
            pkgIds[0] = pkg0;
            if (evCount == 2) {
                evIds[1] = ev1;
                pkgIds[1] = pkg1;
            }
        }
        DagTraversal memory dag;
        dag.objectId = objectId;
        dag.appId = rootAppId;
        dag.firstParent = firstParent;
        dag.traversed = traversed;
        dag.current = current;
        dag.evIds = evIds;
        dag.pkgIds = pkgIds;
        dag.evCount = evCount;
        return _traverseDag(dag, sourcePackage);
    }

    function _traverseDag(DagTraversal memory dag, SourcePackageCache memory sourcePackage) private view returns (bool) {
        uint256 objectId = dag.objectId;
        bytes32 appId = dag.appId;
        uint256 traversed = dag.traversed;
        bool current = dag.current;
        uint256[] memory evIds = dag.evIds;
        uint256[] memory pkgIds = dag.pkgIds;
        uint256 evCount = dag.evCount;
        uint256[] memory pending = new uint256[](MAX_TRAVERSAL + 1);
        uint256[] memory expanded = new uint256[](MAX_TRAVERSAL + 1);
        uint256[] memory qualKeys = new uint256[](MAX_TRAVERSAL);
        uint256[] memory qualAncestors = new uint256[](MAX_TRAVERSAL);
        if (evIds.length == 0) {
            evIds = new uint256[](MAX_TRAVERSAL);
            pkgIds = new uint256[](MAX_TRAVERSAL);
        }
        uint256 qualifiedCount;
        pending[0] = dag.firstParent;
        uint256 pendingCount = 1;
        uint256 expandedCount;
        while (pendingCount != 0) {
            uint256 parent;
            bool seen;
            assembly ("memory-safe") {
                pendingCount := sub(pendingCount, 1)
                parent := mload(add(pending, add(0x20, shl(5, pendingCount))))
                let ptr := add(expanded, 0x20)
                let end := add(ptr, shl(5, expandedCount))
                for {} lt(ptr, end) { ptr := add(ptr, 0x20) } {
                    if eq(mload(ptr), parent) {
                        seen := 1
                        break
                    }
                }
            }
            if (seen) continue;
            if (expandedCount > MAX_TRAVERSAL) revert AVACoreTypes.InvalidState(objectId);
            assembly ("memory-safe") {
                mstore(add(expanded, add(0x20, shl(5, expandedCount))), parent)
                expandedCount := add(expandedCount, 1)
            }
            uint256 packed = singleDep[parent];
            if (packed == 0) continue;
            bool isMulti = packed == MULTI_DEP_SENTINEL;
            PackedSourceOccurrence[] storage sources = multiDeps[parent];
            uint256 edgeCount = isMulti ? sources.length : 1;
            for (uint256 i; i < edgeCount;) {
                unchecked {
                    ++traversed;
                }
                if (traversed > MAX_TRAVERSAL) revert AVACoreTypes.InvalidState(objectId);
                uint256 pinnedStateId;
                uint256 pinnedTransitionId;
                uint256 pinnedDecisionPackageId;
                if (isMulti) {
                    PackedSourceOccurrence storage item = sources[i];
                    pinnedStateId = item.recognisedStateId;
                    pinnedTransitionId = item.transitionId;
                    pinnedDecisionPackageId = item.decisionPackageId;
                } else {
                    pinnedDecisionPackageId = packed >> 128;
                    pinnedStateId = uint64(packed >> 64);
                    pinnedTransitionId = uint64(packed);
                }
                uint256 qualKey = (pinnedStateId << 64) | pinnedTransitionId;
                uint256 known;
                assembly ("memory-safe") {
                    let base := add(qualKeys, 0x20)
                    for {} lt(known, qualifiedCount) { known := add(known, 1) } {
                        if eq(mload(add(base, shl(5, known))), qualKey) { break }
                    }
                }
                uint256 ancestor;
                if (known == qualifiedCount) {
                    bool baseCurrent;
                    uint256 evidenceId;
                    uint256 packageId;
                    (ancestor, baseCurrent, evidenceId, packageId) = _sourceBaseCurrent(
                        pinnedStateId, pinnedTransitionId, pinnedDecisionPackageId, appId, parent, sourcePackage
                    );
                    assembly ("memory-safe") {
                        let qOff := add(0x20, shl(5, qualifiedCount))
                        mstore(add(qualKeys, qOff), qualKey)
                        mstore(add(qualAncestors, qOff), ancestor)
                        qualifiedCount := add(qualifiedCount, 1)
                    }
                    // Continue checking all branches: a known exclusion must not hide technical failures.
                    if (!baseCurrent) {
                        current = false;
                    } else {
                        assembly ("memory-safe") {
                            let eOff := add(0x20, shl(5, evCount))
                            mstore(add(evIds, eOff), evidenceId)
                            mstore(add(pkgIds, eOff), packageId)
                            evCount := add(evCount, 1)
                        }
                    }
                } else {
                    assembly ("memory-safe") {
                        ancestor := mload(add(qualAncestors, add(0x20, shl(5, known))))
                    }
                    // Qualification is reusable, but the ordering constraint belongs to each edge.
                    if (ancestor >= parent) revert AVACoreTypes.InvalidState(pinnedStateId);
                }
                if (pendingCount > MAX_TRAVERSAL) revert AVACoreTypes.InvalidState(objectId);
                assembly ("memory-safe") {
                    mstore(add(pending, add(0x20, shl(5, pendingCount))), ancestor)
                    pendingCount := add(pendingCount, 1)
                }
                unchecked {
                    ++i;
                }
            }
        }
        if (evCount == 1) {
            if (!EVIDENCE_REGISTRY.isEvidenceAvailableForPackage(evIds[0], pkgIds[0])) current = false;
        } else if (evCount > 1) {
            if (!_areEvidenceAllAvailable(evIds, pkgIds, evCount)) current = false;
        }
        return current;
    }

    function _areEvidenceAllAvailable(uint256[] memory evIds, uint256[] memory pkgIds, uint256 count)
        private
        view
        returns (bool allAvailable)
    {
        bytes4 sel = AVAEvidenceRegistry.areEvidenceAvailableForPackagesBitmask.selector;
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, add(0xa0, shl(6, count))))
            let bytesLen := shl(5, count)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), 0x40)
            mstore(add(ptr, 0x24), add(0x60, bytesLen))
            mstore(add(ptr, 0x44), count)
            let dst := add(ptr, 0x64)
            mcopy(dst, add(evIds, 0x20), bytesLen)
            let pkgHead := add(dst, bytesLen)
            mstore(pkgHead, count)
            mcopy(add(pkgHead, 0x20), add(pkgIds, 0x20), bytesLen)
        }
        (, allAvailable) = _callAndCheckEvidenceBitmask(ptr, count);
    }

    function _callAndCheckEvidenceBitmask(uint256 ptr, uint256 count)
        private
        view
        returns (uint256 maskData, bool allSet)
    {
        address registry = address(EVIDENCE_REGISTRY);
        allSet = true;
        assembly ("memory-safe") {
            let ok := staticcall(gas(), registry, ptr, add(0x84, shl(6, count)), 0, 0)
            let rsize := returndatasize()
            if iszero(ok) {
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            let wordCount := shr(8, add(count, 255))
            if lt(rsize, add(0x40, shl(5, wordCount))) { revert(0, 0) }
            returndatacopy(ptr, 0, rsize)
            let retEnd := add(ptr, and(add(rsize, 31), not(31)))
            if gt(retEnd, mload(0x40)) { mstore(0x40, retEnd) }
            let arrOff := mload(ptr)
            if or(gt(arrOff, sub(rsize, 0x20)), gt(arrOff, 0xffffffff)) { revert(0, 0) }
            let arrPtr := add(ptr, arrOff)
            if iszero(eq(mload(arrPtr), wordCount)) { revert(0, 0) }
            if gt(add(add(arrOff, 0x20), shl(5, wordCount)), rsize) { revert(0, 0) }
            maskData := add(arrPtr, 0x20)
            let fullWords := shr(8, count)
            let rem := and(count, 255)
            for { let wi := 0 } lt(wi, fullWords) { wi := add(wi, 1) } {
                if iszero(eq(mload(add(maskData, shl(5, wi))), not(0))) {
                    allSet := 0
                    break
                }
            }
            if allSet {
                if rem {
                    if iszero(eq(mload(add(maskData, shl(5, fullWords))), sub(shl(rem, 1), 1))) {
                        allSet := 0
                    }
                }
            }
        }
    }

    function _rootAppId(uint256 objectId) private view returns (bytes32 appId) {
        address kernel = address(GOVERNANCE_KERNEL);
        bytes4 sel = AVAGovernanceKernel.getGovernedObjectReference.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), objectId)
            let ok := staticcall(gas(), kernel, ptr, 0x24, ptr, 0x120)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if iszero(eq(returndatasize(), 0x120)) { revert(0, 0) }
            appId := mload(add(ptr, 0x20))
        }
    }

    function _validatedTransitionDecisionPackage(uint256 expectedStateId, uint256 transitionId)
        private
        view
        returns (uint256 decisionPackageId)
    {
        address kernel = address(GOVERNANCE_KERNEL);
        bytes4 trSel = AVAGovernanceKernel.getRecognisedStateTransitionReference.selector;
        uint256 trRecognisedStateId;
        uint256 trToStatus;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, trSel)
            mstore(add(ptr, 0x04), transitionId)
            let ok := staticcall(gas(), kernel, ptr, 0x24, ptr, 0x1e0)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if iszero(eq(returndatasize(), 0x1e0)) { revert(0, 0) }
            trRecognisedStateId := mload(add(ptr, 0x20))
            decisionPackageId := mload(add(ptr, 0xc0))
            trToStatus := mload(add(ptr, 0x120))
        }
        if (
            trRecognisedStateId != expectedStateId || decisionPackageId > type(uint64).max
                || (trToStatus != uint256(AVACoreTypes.RecognisedStateStatus.Vested)
                    && trToStatus != uint256(AVACoreTypes.RecognisedStateStatus.Restored))
        ) revert AVACoreTypes.InvalidState(expectedStateId);
    }

    function _sourceBaseCurrent(
        uint256 pinnedStateId,
        uint256 pinnedTransitionId,
        uint256 decisionPackageId,
        bytes32 appId,
        uint256 childObjectId,
        SourcePackageCache memory sourcePackage
    ) private view returns (uint256 objectId, bool baseCurrent, uint256 evidenceId, uint256 packageId) {
        address kernel = address(GOVERNANCE_KERNEL);
        bytes4 stateSel = AVAGovernanceKernel.fetchSourceStateTuple.selector;
        uint256 stateWord;
        bytes32 sourceAppId;
        bytes32 sourceWorkflowKey;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, stateSel)
            mstore(add(ptr, 0x04), pinnedStateId)
            let ok := staticcall(gas(), kernel, ptr, 0x24, ptr, 0x60)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if iszero(eq(returndatasize(), 0x60)) { revert(0, 0) }
            stateWord := mload(ptr)
            sourceAppId := mload(add(ptr, 0x20))
            sourceWorkflowKey := mload(add(ptr, 0x40))
        }
        objectId = stateWord & 0xffffffffff;
        packageId = (stateWord >> 120) & 0xffffffffff;
        evidenceId = (stateWord >> 160) & 0xffffffffff;
        bytes32 rulesAppId;
        bytes32 rulesWorkflowKey;
        bytes32 rulesCompat;
        if (packageId != 0 && sourcePackage.pkg0 == packageId) {
            rulesAppId = sourcePackage.app0;
            rulesWorkflowKey = sourcePackage.wf0;
            rulesCompat = sourcePackage.compat0;
        } else {
            (rulesAppId, rulesWorkflowKey, rulesCompat) = _cachedPackage(packageId, sourcePackage);
        }
        bytes32 decisionAppId = rulesAppId;
        bytes32 decisionCompat = rulesCompat;
        if (decisionPackageId != packageId) {
            (decisionAppId,, decisionCompat) = _cachedPackage(decisionPackageId, sourcePackage);
        }
        // Immutable subject/evidence scope bindings were verified by GOVERNANCE_KERNEL on object registration;
        // transition ownership, Vested/Restored target status, and decisionPackageId were verified immutably at bind().
        if (
            sourceAppId != appId || objectId >= childObjectId || rulesAppId != sourceAppId
                || rulesWorkflowKey != sourceWorkflowKey || decisionAppId != sourceAppId
                || decisionCompat != rulesCompat
        ) revert AVACoreTypes.InvalidState(pinnedStateId);
        uint256 sourceStage = (stateWord >> 240) & 0xff;
        uint256 sourceStatus = (stateWord >> 248) & 0xff;
        uint256 sourceLastTransitionId = (stateWord >> 80) & 0xffffffffff;
        baseCurrent = sourceStage == STAGE_VERIFICATION && sourceLastTransitionId == pinnedTransitionId
            && (sourceStatus == STATUS_VESTED || sourceStatus == STATUS_RESTORED);
    }

    function _cachedPackage(uint256 packageId, SourcePackageCache memory cache)
        private
        view
        returns (bytes32 pkgAppId, bytes32 pkgWorkflowKey, bytes32 pkgCompat)
    {
        if (packageId != 0) {
            if (cache.pkg0 == packageId) return (cache.app0, cache.wf0, cache.compat0);
            if (cache.pkg1 == packageId) {
                (pkgAppId, pkgWorkflowKey, pkgCompat) = (cache.app1, cache.wf1, cache.compat1);
                cache.pkg1 = cache.pkg0;
                cache.app1 = cache.app0;
                cache.wf1 = cache.wf0;
                cache.compat1 = cache.compat0;
                cache.pkg0 = packageId;
                cache.app0 = pkgAppId;
                cache.wf0 = pkgWorkflowKey;
                cache.compat0 = pkgCompat;
                return (pkgAppId, pkgWorkflowKey, pkgCompat);
            }
        }
        address registry = address(RULE_PACKAGE_REGISTRY);
        bytes4 sel = AVACoreRulePackageRegistry.getVerifiedPackageContext.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, sel)
            mstore(add(ptr, 0x04), packageId)
            let ok := staticcall(gas(), registry, ptr, 0x24, ptr, 0xc0)
            if iszero(ok) {
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
            if iszero(eq(returndatasize(), 0xc0)) { revert(0, 0) }
            pkgAppId := mload(add(ptr, 0x20))
            pkgWorkflowKey := mload(add(ptr, 0x40))
            pkgCompat := mload(add(ptr, 0x80))
        }
        if (cache.pkg0 != 0) {
            cache.pkg1 = cache.pkg0;
            cache.app1 = cache.app0;
            cache.wf1 = cache.wf0;
            cache.compat1 = cache.compat0;
        }
        cache.pkg0 = packageId;
        cache.app0 = pkgAppId;
        cache.wf0 = pkgWorkflowKey;
        cache.compat0 = pkgCompat;
    }
}
