// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "../../core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVARecognitionDependencies} from "../../core/AVARecognitionDependencies.sol";
import {IAVADecisionPolicy} from "../../core/interfaces/IAVADecisionPolicy.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";
import {AVARequestSupport} from "../requests/AVARequestSupport.sol";
import {AVAExecutionApproval, IAVAExecutionApprovalPolicy} from "../requests/IAVAExecutionApprovalPolicy.sol";
import {AVAEvidenceUseHelper} from "../shared/AVAEvidenceUseHelper.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";

/// @notice Check which cited occurrences can support a decision now.
library AVADecisionWitnessValidation {
    struct PackedPoolEntry {
        // Packed writes in admitAndStorePool depend on this slot/bit layout.
        uint64 recognisedStateId;
        uint64 transitionId;
        bool customScope;
    }

    struct PackedPool {
        PackedPoolEntry[] entries;
        mapping(uint256 => IAVARequestPolicy.RecognitionScope) customScopes;
    }

    struct PoolResolveCache {
        uint256[] cachedPkgIds;
        address[] cachedEvPolicies;
        uint256 contextCount;
        bytes32 cachedSubjectId;
        AVAIdentityRegistry.SubjectContext cachedSubject;
    }

    function admitAndStorePool(
        RegistryRefs calldata refs,
        IAVADecisionPolicy.Request calldata request,
        PackedPool storage packed,
        IAVARequestPolicy.WitnessInput[] calldata input
    ) external {
        uint256 len = input.length;
        if (len == 0) return;
        PoolResolveCache memory cache = _initPoolCache(len, request.packageId, refs.requestEvPolicy);
        uint256 previousId;
        bytes memory evCallBuf = AVAEvidenceUseHelper.initEvidenceUseCallBuf();
        bytes32 defaultClaim = request.requestHash;
        bytes32 defaultUse = request.responseClass;
        bytes32 defaultBurden = request.burdenHash;
        PackedPoolEntry[] storage entries = packed.entries;
        uint256 entriesDataSlot;
        assembly ("memory-safe") {
            mstore(0x00, entries.slot)
            entriesDataSlot := keccak256(0x00, 0x20)
        }
        uint256[] memory objectIds;
        if (len > 1) objectIds = new uint256[](len);
        for (uint256 i; i < len;) {
            IAVARequestPolicy.WitnessInput memory item = input[i];
            uint256 stateId = item.recognisedStateId;
            if (stateId <= previousId) revert AVACoreTypes.InvalidState(stateId);
            previousId = stateId;
            (
                IAVARequestPolicy.Witness memory witness,
                bool eligible,
                bytes32 evTypeHash,
                uint256 evDisclosureId,
                address evPolicy
            ) = _resolvePoolMember(refs, request, item, cache);
            if (
                !eligible
                    || (len == 1
                        && !refs.dependencies.dependenciesCurrentForVerifiedObject(
                            witness.governedObjectId, request.appId
                        )) || !_isWitnessEvidenceAvailable(evPolicy, evCallBuf, request, witness, evTypeHash, evDisclosureId)
            ) {
                revert AVACoreTypes.InvalidState(stateId);
            }
            if (len > 1) objectIds[i] = witness.governedObjectId;
            uint256 transitionId = item.transitionId;
            if ((stateId | transitionId) > type(uint64).max) {
                revert AVACoreTypes.InvalidState(stateId);
            }
            bool isCustom = item.scope.claimHash != defaultClaim || item.scope.useHash != defaultUse
                || item.scope.burdenHash != defaultBurden;
            uint256 entryWord = stateId | (transitionId << 64) | (isCustom ? (uint256(1) << 128) : 0);
            assembly ("memory-safe") {
                sstore(add(entriesDataSlot, i), entryWord)
            }
            if (isCustom) {
                packed.customScopes[i] = item.scope;
            }
            unchecked {
                ++i;
            }
        }
        assembly ("memory-safe") {
            sstore(entries.slot, len)
        }
        if (len > 1) {
            bool[] memory depsCurrent = refs.dependencies.dependenciesCurrentBatchForVerifiedApp(objectIds, request.appId);
            for (uint256 i; i < len;) {
                if (!depsCurrent[i]) revert AVACoreTypes.InvalidState(input[i].recognisedStateId);
                unchecked {
                    ++i;
                }
            }
        }
    }

    function _loadPoolItem(
        PackedPool storage packed,
        uint256 index,
        bytes32 defaultClaim,
        bytes32 defaultUse,
        bytes32 defaultBurden
    ) private view returns (IAVARequestPolicy.WitnessInput memory item) {
        PackedPoolEntry storage entry = packed.entries[index];
        item.recognisedStateId = entry.recognisedStateId;
        item.transitionId = entry.transitionId;
        if (entry.customScope) {
            item.scope = packed.customScopes[index];
        } else {
            item.scope = IAVARequestPolicy.RecognitionScope(defaultClaim, defaultUse, defaultBurden);
        }
    }

    struct RegistryRefs {
        AVAGovernanceKernel kernel;
        AVACoreRulePackageRegistry rulePackages;
        AVAIdentityRegistry identityRegistry;
        AVAEvidenceRegistry evidenceRegistry;
        AVARecognitionDependencies dependencies;
        address requestEvPolicy;
    }

    /// @dev Require the package's allocation policy to supply the context from AVARequestSupport.
    function requireResolvedCallback(
        AVACoreRulePackageRegistry rulePackages,
        address requestAllocation,
        address requestSupport,
        IAVARequestPolicy.RequestContext calldata context
    )
        external
        view
        returns (
            IAVADecisionPolicy preverifiedPolicy,
            address evPolicy,
            address approvalPolicy,
            uint256 decisionRequestId,
            address creator,
            address allocator
        )
    {
        AVARequestAllocation execution = AVARequestAllocation(requestAllocation);
        IAVARequestPolicy.RequestContext memory stored = AVARequestSupport(requestSupport).requestContext(context.requestId);
        _requireMatchingContext(stored, context);
        bytes32[] memory keys = new bytes32[](4);
        keys[0] = AVACapabilityKeys.ALLOCATION;
        keys[1] = AVACapabilityKeys.DECISION_SET;
        keys[2] = AVACapabilityKeys.EVIDENCE_POLICY;
        keys[3] = AVAExecutionApproval.CAPABILITY;
        (AVACoreRulePackageRegistry.VerifiedPackageContext memory pkgCtx, address[] memory modules) =
            rulePackages.getVerifiedModulesCompact(stored.packageId, keys);
        if (modules[0] == address(0)) revert AVACoreTypes.UnknownReference(stored.packageId);
        if (msg.sender != modules[0]) revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_RECORD_ALLOCATION);
        if (pkgCtx.appId == stored.appId && pkgCtx.workflowKey == stored.workflowKey) {
            preverifiedPolicy = IAVADecisionPolicy(modules[1]);
            evPolicy = modules[2];
            approvalPolicy = modules[3];
        }
        (decisionRequestId, creator, allocator) = _executionRequestMeta(execution, context.requestId);
    }

    function executionRequestMeta(address requestAllocation, uint256 executionId)
        external
        view
        returns (uint256 decisionRequestId, address creator, address allocator)
    {
        return _executionRequestMeta(AVARequestAllocation(requestAllocation), executionId);
    }

    function _executionRequestMeta(AVARequestAllocation execution, uint256 executionId)
        private
        view
        returns (uint256 decisionRequestId, address creator, address allocator)
    {
        decisionRequestId = execution.decisionRequestIdByExecution(executionId);
        bytes4 getReqSel = AVARequestAllocation.getRequest.selector;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, getReqSel)
            mstore(add(ptr, 0x04), executionId)
            let ok := staticcall(gas(), execution, ptr, 0x24, 0, 0)
            let rsize := returndatasize()
            if iszero(ok) {
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if iszero(eq(rsize, 0x3a0)) { revert(0, 0) }
            returndatacopy(0x00, 0x1c0, 0x20)
            creator := and(mload(0x00), 0xffffffffffffffffffffffffffffffffffffffff)
            returndatacopy(0x00, 0x220, 0x20)
            allocator := and(mload(0x00), 0xffffffffffffffffffffffffffffffffffffffff)
        }
    }

    function resolveExecutionWitness(address requestSupport, IAVARequestPolicy.RequestContext calldata context)
        external
        view
        returns (IAVARequestPolicy.Witness[] memory witness)
    {
        IAVARequestPolicy.RequestContext memory canonical;
        (canonical, witness) = AVARequestSupport(requestSupport).resolve(context.requestId);
        _requireMatchingContext(canonical, context);
    }

    function _requireMatchingContext(
        IAVARequestPolicy.RequestContext memory canonical,
        IAVARequestPolicy.RequestContext calldata provided
    ) private pure {
        bool mismatch;
        assembly ("memory-safe") {
            for { let off := 0 } lt(off, 0x1a0) { off := add(off, 0x20) } {
                if xor(calldataload(add(provided, off)), mload(add(canonical, off))) {
                    mismatch := 1
                    break
                }
            }
        }
        if (mismatch) revert AVACoreTypes.InvalidState(provided.requestId);
    }

    function selectProcedureReplacement(
        AVAAuthorityMatrix authorityMatrix,
        IAVADecisionPolicy policy,
        IAVADecisionPolicy.Request calldata request,
        IAVADecisionPolicy.Process calldata process,
        IAVADecisionPolicy.Actor calldata actor,
        uint256 maxOptions,
        bytes32 replacementKey,
        uint256 decisionId
    ) external view returns (IAVADecisionPolicy.Option memory) {
        if (
            process.closed || block.timestamp >= request.validUntil
                || !policy.ruleValid(request, uint64(block.timestamp))
        ) revert AVACoreTypes.InvalidState(decisionId);
        IAVADecisionPolicy.Option[] memory options = _validatedCatalogue(policy, request, maxOptions);
        uint256 len = options.length;
        for (uint256 i; i < len;) {
            IAVADecisionPolicy.Option memory opt = options[i];
            if (opt.key == replacementKey && opt.kind != IAVADecisionPolicy.Kind.Substantive) {
                if (
                    (opt.kind == IAVADecisionPolicy.Kind.Resume && !process.paused)
                        || !authorityMatrix.isAuthorisedSubject(
                            actor.account, request.appId, actor.roleKey, opt.actionKey, actor.authorityId
                        ) || !policy.allocationAllowed(request, process, actor, opt)
                ) revert AVACoreTypes.InvalidState(decisionId);
                return opt;
            }
            unchecked {
                ++i;
            }
        }
        revert AVACoreTypes.InvalidState(decisionId);
    }

    function _validatedCatalogue(
        IAVADecisionPolicy policy,
        IAVADecisionPolicy.Request memory request,
        uint256 maxOptions
    ) private view returns (IAVADecisionPolicy.Option[] memory options) {
        options = policy.catalogue(request);
        uint256 len = options.length;
        if (len > maxOptions) revert AVACoreTypes.InvalidState(request.packageId);
        bytes32 allocAction = AVACoreTypes.ACTION_RECORD_ALLOCATION;
        bool bad;
        assembly ("memory-safe") {
            let base := add(options, 0x20)
            let keys := mload(0x40)
            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let off := shl(5, i)
                let optPtr := mload(add(base, off))
                let key := mload(optPtr)
                let kind := mload(add(optPtr, 0x20))
                let actionKey := mload(add(optPtr, 0x40))
                let paramsHash := mload(add(optPtr, 0x60))
                if or(
                    or(iszero(key), iszero(actionKey)),
                    or(iszero(paramsHash), and(iszero(kind), iszero(eq(actionKey, allocAction))))
                ) {
                    bad := 1
                    break
                }
                let endK := add(keys, off)
                for { let p := keys } lt(p, endK) { p := add(p, 0x20) } {
                    if eq(key, mload(p)) {
                        bad := 1
                        break
                    }
                }
                if bad { break }
                mstore(endK, key)
            }
        }
        if (bad) revert AVACoreTypes.InvalidState(request.packageId);
    }

    function requireExecutionRequest(
        address requestAllocation,
        address requestSupport,
        uint256 requestId,
        IAVADecisionPolicy.Request calldata request,
        address creator,
        bytes32 parametersHash,
        uint256 executionId,
        IAVARequestPolicy.Witness[] calldata selected
    ) external view {
        AVARequestAllocation execution = AVARequestAllocation(requestAllocation);
        if (selected.length == 0 || execution.decisionRequestIdByExecution(executionId) != requestId) {
            revert AVACoreTypes.InvalidState(executionId);
        }
        bytes4 getReqSel = AVARequestAllocation.getRequest.selector;
        bytes32 appId = request.appId;
        bytes32 workflowKey = request.workflowKey;
        uint256 packageId = request.packageId;
        address executor = request.executor;
        bytes32 responseClass = request.responseClass;
        bytes32 burdenHash = request.burdenHash;
        uint256 validUntil = request.validUntil;
        uint256 primaryStateId;
        uint256 bad;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, getReqSel)
            mstore(add(ptr, 0x04), executionId)
            let ok := staticcall(gas(), execution, ptr, 0x24, 0, 0)
            let rsize := returndatasize()
            if iszero(ok) {
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if iszero(eq(rsize, 0x3a0)) { revert(0, 0) }
            returndatacopy(ptr, 0, 0x3a0)
            let addrMask := 0xffffffffffffffffffffffffffffffffffffffff
            primaryStateId := mload(add(ptr, 0x20))
            bad := or(
                or(
                    or(xor(and(mload(add(ptr, 0x1c0)), addrMask), creator), mload(add(ptr, 0x220))),
                    or(mload(add(ptr, 0x2a0)), mload(add(ptr, 0x2c0)))
                ),
                or(
                    or(xor(mload(add(ptr, 0x120)), appId), xor(mload(add(ptr, 0x140)), workflowKey)),
                    or(xor(mload(add(ptr, 0x160)), packageId), xor(and(mload(add(ptr, 0x40)), addrMask), executor))
                )
            )
            bad := or(
                bad,
                or(
                    or(xor(mload(add(ptr, 0x60)), responseClass), xor(mload(add(ptr, 0x80)), parametersHash)),
                    or(xor(mload(add(ptr, 0xa0)), burdenHash), xor(mload(add(ptr, 0xc0)), validUntil))
                )
            )
        }
        if (bad != 0 || !execution.scopedSupportByRequest(executionId)) {
            revert AVACoreTypes.InvalidState(executionId);
        }
        IAVARequestPolicy.WitnessInput[] memory actualWitness = AVARequestSupport(requestSupport).getWitness(executionId);
        uint256 len = selected.length;
        if (actualWitness.length != len) revert AVACoreTypes.InvalidState(executionId);
        bool primaryFound;
        for (uint256 i; i < len;) {
            IAVARequestPolicy.WitnessInput memory a = actualWitness[i];
            IAVARequestPolicy.Witness calldata s = selected[i];
            if (
                a.recognisedStateId != s.recognisedStateId || a.transitionId != s.transitionId
                    || a.scope.claimHash != s.scope.claimHash || a.scope.useHash != s.scope.useHash
                    || a.scope.burdenHash != s.scope.burdenHash
            ) revert AVACoreTypes.InvalidState(executionId);
            if (a.recognisedStateId == primaryStateId) primaryFound = true;
            unchecked {
                ++i;
            }
        }
        if (!primaryFound) revert AVACoreTypes.InvalidState(executionId);
    }

    struct EvaluateParams {
        RegistryRefs refs;
        AVAAuthorityMatrix authorityMatrix;
        address requestAllocation;
        IAVADecisionPolicy policy;
        IAVADecisionPolicy.Request request;
        IAVADecisionPolicy.Process process;
        IAVADecisionPolicy.Actor decisionActor;
        uint256 maxOptions;
        bytes32 selectedKey;
        bool requestOpen;
        bool paused;
    }

    function evaluate(EvaluateParams calldata params, PackedPool storage pool)
        external
        view
        returns (
            IAVADecisionPolicy.Option[] memory admissible,
            IAVARequestPolicy.Witness[] memory selectedWitness,
            uint16 selectedPoolMask
        )
    {
        IAVADecisionPolicy.Option[] memory catalogue =
            _validatedCatalogue(params.policy, params.request, params.maxOptions);
        (IAVARequestPolicy.Witness[] memory eligible, uint256 poolMap) =
            _resolveEligible(params.refs, params.request, pool, _emptyWitnesses());
        bool valid = params.policy.ruleValid(params.request, uint64(block.timestamp));
        uint256 len = catalogue.length;
        (uint256 hasWitnessMask, uint256 capturedIdxLen, uint256[] memory capturedIndices,) = _scanSubstantiveWitnesses(
            ScanArgs(params.policy, params.request, catalogue, eligible, params.selectedKey, bytes32(0), 0, 0)
        );
        if (capturedIdxLen != 0) {
            (selectedWitness, selectedPoolMask) = _materializeWitnessWithMask(capturedIndices, eligible, poolMap);
        }
        bool substantiveBaseOpen = params.requestOpen && !params.paused;
        if (substantiveBaseOpen && params.process.allocationDecisionId != 0) {
            AVARequestAllocation execution = AVARequestAllocation(params.requestAllocation);
            uint256 execId = params.process.executionRequestId;
            substantiveBaseOpen = execution.withdrawalResolutionIdByRequest(execId) != 0;
        }
        bytes32 targetKey = params.selectedKey;
        admissible = new IAVADecisionPolicy.Option[](targetKey != bytes32(0) ? 1 : len);
        uint256 count;
        // 0 = unchecked, 1 = denied, 2 = granted
        uint256 allocationAuthority;
        IAVARequestPolicy.Witness[] memory chosenWitness;
        uint16 chosenPoolMask;
        for (uint256 i; i < len;) {
            IAVADecisionPolicy.Option memory option = catalogue[i];
            if (targetKey != bytes32(0) && option.key != targetKey) {
                unchecked {
                    ++i;
                }
                continue;
            }
            bool substantive = option.kind == IAVADecisionPolicy.Kind.Substantive;
            bool authorised;
            if (valid && params.policy.allocationAllowed(params.request, params.process, params.decisionActor, option)) {
                if (substantive && allocationAuthority != 0) {
                    authorised = allocationAuthority == 2;
                } else {
                    authorised = params.authorityMatrix.isAuthorisedSubject(
                        params.decisionActor.account,
                        params.request.appId,
                        params.decisionActor.roleKey,
                        option.actionKey,
                        params.decisionActor.authorityId
                    );
                    if (substantive) allocationAuthority = authorised ? 2 : 1;
                }
            }
            bool optionHasWitness = (hasWitnessMask & (uint256(1) << i)) != 0;
            if (
                authorised && (!substantive || optionHasWitness)
                    && _intrinsic(
                        params.requestAllocation,
                        params.request,
                        option,
                        params.requestOpen,
                        params.paused,
                        substantiveBaseOpen
                    )
            ) {
                admissible[count] = option;
                unchecked {
                    ++count;
                }
                if (option.key == targetKey && optionHasWitness) {
                    chosenWitness = selectedWitness;
                    chosenPoolMask = selectedPoolMask;
                }
            }
            if (targetKey != bytes32(0)) break;
            unchecked {
                ++i;
            }
        }
        assembly ("memory-safe") {
            mstore(admissible, count)
        }
        selectedWitness = chosenWitness;
        selectedPoolMask = chosenPoolMask;
    }

    function _intrinsic(
        address requestAllocation,
        IAVADecisionPolicy.Request memory req,
        IAVADecisionPolicy.Option memory option,
        bool requestOpen,
        bool paused,
        bool substantiveBaseOpen
    ) private view returns (bool) {
        if (!requestOpen) return false;
        if (option.kind != IAVADecisionPolicy.Kind.Substantive) {
            return option.kind != IAVADecisionPolicy.Kind.Resume || paused;
        }
        if (!substantiveBaseOpen) return false;
        bytes32 meaning = AVAExtensionHelpers.meaningKey(
            requestAllocation, req.appId, req.executor, req.responseClass, option.parametersHash
        );
        return AVARequestAllocation(requestAllocation).consumedRequestIdByMeaning(meaning) == 0;
    }

    /// @notice Recover the selected witnesses from the recorded support revision and bitmask.
    function reconstructWitness(
        AVAGovernanceKernel kernel,
        PackedPool storage pool,
        bytes32 defaultClaim,
        bytes32 defaultUse,
        bytes32 defaultBurden,
        uint16 mask
    ) external view returns (IAVARequestPolicy.Witness[] memory witness) {
        uint256 len = pool.entries.length;
        uint256 maskWord = uint256(mask) & ((uint256(1) << len) - 1);
        uint256 count;
        for (uint256 m = maskWord; m != 0;) {
            unchecked {
                m &= m - 1;
                ++count;
            }
        }
        witness = new IAVARequestPolicy.Witness[](count);
        uint256 out;
        for (uint256 i; i < len;) {
            if ((maskWord & (uint256(1) << i)) != 0) {
                IAVARequestPolicy.WitnessInput memory item =
                    _loadPoolItem(pool, i, defaultClaim, defaultUse, defaultBurden);
                AVAGovernanceKernel.RecognisedStateReference memory state =
                    kernel.getRecognisedStateReference(item.recognisedStateId);
                bytes32 objectTypeKey = kernel.getGovernedObjectReference(state.governedObjectId).objectTypeKey;
                witness[out] = IAVARequestPolicy.Witness(
                    state.id,
                    item.transitionId,
                    state.governedObjectId,
                    state.packageId,
                    objectTypeKey,
                    state.subjectId,
                    state.evidenceReceiptId,
                    item.scope
                );
                unchecked {
                    ++out;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    function validateExecutionSupport(
        RegistryRefs calldata refs,
        uint256 requestId,
        IAVADecisionPolicy policy,
        IAVADecisionPolicy.Request calldata request,
        PackedPool storage pool,
        uint256 maxOptions,
        bytes32 parametersHash,
        bytes32 expectedWitnessHash,
        uint256 witnessLen
    ) external view {
        IAVADecisionPolicy.Option[] memory catalogue = _validatedCatalogue(policy, request, maxOptions);
        if (!policy.ruleValid(request, uint64(block.timestamp))) revert AVACoreTypes.InvalidState(requestId);
        (IAVARequestPolicy.Witness[] memory eligible,) =
            _resolveEligible(refs, request, pool, _emptyWitnesses());
        (,,, bool found) = _scanSubstantiveWitnesses(
            ScanArgs(policy, request, catalogue, eligible, parametersHash, expectedWitnessHash, witnessLen, 2)
        );
        if (!found) revert AVACoreTypes.InvalidState(requestId);
    }

    struct ValidateSelectedParams {
        RegistryRefs refs;
        AVAAuthorityMatrix authorityMatrix;
        IAVADecisionPolicy policy;
        IAVADecisionPolicy.Request request;
        IAVADecisionPolicy.Process process;
        IAVADecisionPolicy.Actor decisionActor;
        uint256 maxOptions;
        IAVADecisionPolicy.Option selectedOption;
        bytes32 expectedWitnessHash;
        address executionApprovalPolicy;
        bool supportPreverified;
    }

    function validateSelectedDecision(
        ValidateSelectedParams calldata params,
        IAVARequestPolicy.RequestContext calldata executionContext,
        PackedPool storage pool,
        IAVARequestPolicy.Witness[] calldata preverifiedWitnesses
    ) external view {
        uint256 executionRequestId = executionContext.requestId;
        IAVADecisionPolicy.Option[] memory catalogue =
            _validatedCatalogue(params.policy, params.request, params.maxOptions);
        IAVADecisionPolicy.Option memory selectedOption = params.selectedOption;
        if (
            !_catalogueContainsOption(catalogue, selectedOption)
                || !params.policy.ruleValid(params.request, uint64(block.timestamp))
        ) {
            revert AVACoreTypes.InvalidState(executionRequestId);
        }
        if (!params.supportPreverified) {
            address approvalPolicy = params.executionApprovalPolicy;
            if (approvalPolicy != address(0)) {
                IAVAExecutionApprovalPolicy(approvalPolicy).validateExecutionApproval(
                    executionContext,
                    IAVARequestPolicy.DecisionContext(
                        params.decisionActor.roleKey,
                        params.decisionActor.authorityId,
                        params.decisionActor.account,
                        params.decisionActor.evaluatedAt
                    )
                );
            } else if (
                !params.authorityMatrix.isAuthorisedSubject(
                    params.decisionActor.account,
                    params.request.appId,
                    params.decisionActor.roleKey,
                    selectedOption.actionKey,
                    params.decisionActor.authorityId
                )
            ) {
                revert AVACoreTypes.InvalidState(executionRequestId);
            }
        }
        if (!params.policy.allocationAllowed(params.request, params.process, params.decisionActor, selectedOption)) {
            revert AVACoreTypes.InvalidState(executionRequestId);
        }
        (IAVARequestPolicy.Witness[] memory eligible,) =
            _resolveEligible(params.refs, params.request, pool, preverifiedWitnesses);
        (,,, bool matched) = _scanSubstantiveWitnesses(
            ScanArgs(
                params.policy, params.request, catalogue, eligible, selectedOption.key, params.expectedWitnessHash, 0, 1
            )
        );
        if (!matched) {
            revert AVACoreTypes.InvalidState(executionRequestId);
        }
    }

    function _catalogueContainsOption(
        IAVADecisionPolicy.Option[] memory catalogue,
        IAVADecisionPolicy.Option memory selectedOption
    ) private pure returns (bool) {
        uint256 len = catalogue.length;
        for (uint256 i; i < len;) {
            IAVADecisionPolicy.Option memory c = catalogue[i];
            bool same;
            assembly ("memory-safe") {
                if eq(mload(c), mload(selectedOption)) {
                    same := 1
                    for { let off := 0x20 } lt(off, 0xc0) { off := add(off, 0x20) } {
                        if xor(mload(add(c, off)), mload(add(selectedOption, off))) {
                            same := 0
                            break
                        }
                    }
                }
            }
            if (same) return true;
            unchecked {
                ++i;
            }
        }
        return false;
    }

    function _firstSubstantive(IAVADecisionPolicy.Option[] memory catalogue) private pure returns (uint256 i) {
        uint256 len = catalogue.length;
        for (; i < len;) {
            if (catalogue[i].kind == IAVADecisionPolicy.Kind.Substantive) return i;
            unchecked {
                ++i;
            }
        }
    }

    function _encodeWitnessForCall(
        IAVADecisionPolicy.Request memory request,
        IAVADecisionPolicy.Option memory option,
        IAVARequestPolicy.Witness[] memory eligible
    ) private pure returns (bytes memory) {
        return abi.encodeCall(IAVADecisionPolicy.witnessFor, (request, option, eligible));
    }

    struct ScanArgs {
        IAVADecisionPolicy policy;
        IAVADecisionPolicy.Request request;
        IAVADecisionPolicy.Option[] catalogue;
        IAVARequestPolicy.Witness[] eligible;
        bytes32 targetValue;
        bytes32 expectedWitnessHash;
        uint256 expectedWitnessLen;
        // 0 = evaluate (mask + optional key capture), 1 = match key + witnessHash, 2 = match paramsHash + witnessLen + witnessHash
        uint8 mode;
    }

    function _scanSubstantiveWitnesses(ScanArgs memory args)
        private
        view
        returns (uint256 hasWitnessMask, uint256 capturedIdxLen, uint256[] memory capturedIndices, bool matchedSupport)
    {
        IAVADecisionPolicy.Option[] memory catalogue = args.catalogue;
        uint256 len = catalogue.length;
        uint8 mode = args.mode;
        uint256 first = _firstSubstantive(catalogue);
        if (first == len) return (0, 0, capturedIndices, false);
        bytes memory callData = _encodeWitnessForCall(args.request, catalogue[first], args.eligible);
        uint256 eligibleLen = args.eligible.length;
        for (uint256 i = first; i < len;) {
            IAVADecisionPolicy.Option memory option = catalogue[i];
            if (option.kind == IAVADecisionPolicy.Kind.Substantive) {
                if (i != first) _patchWitnessForOption(callData, option);
                bool capture = mode == 2
                    ? (!matchedSupport && option.parametersHash == args.targetValue)
                    : (option.key == args.targetValue);
                (uint256 idxLen, uint256[] memory indices) =
                    _callWitnessFor(address(args.policy), callData, args.request.packageId, eligibleLen, capture);
                if (idxLen != 0) {
                    if (mode == 0) {
                        hasWitnessMask |= uint256(1) << i;
                        if (capture) {
                            capturedIdxLen = idxLen;
                            capturedIndices = indices;
                        }
                    } else if (
                        capture && (mode == 1 || idxLen == args.expectedWitnessLen)
                            && _hashIndexedWitness(indices, args.eligible) == args.expectedWitnessHash
                    ) {
                        matchedSupport = true;
                    }
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    function _patchWitnessForOption(bytes memory callData, IAVADecisionPolicy.Option memory option) private pure {
        assembly ("memory-safe") {
            mcopy(add(callData, 0x124), option, 0xc0)
        }
    }

    function _callWitnessFor(
        address policy,
        bytes memory callData,
        uint256 packageId,
        uint256 eligibleLen,
        bool capture
    ) private view returns (uint256 idxLen, uint256[] memory indices) {
        uint256 dataOffset;
        bool invalidIndex;
        assembly ("memory-safe") {
            let ok := staticcall(gas(), policy, add(callData, 0x20), mload(callData), 0, 0)
            let rsize := returndatasize()
            let ptr := mload(0x40)
            if iszero(ok) {
                returndatacopy(ptr, 0, rsize)
                revert(ptr, rsize)
            }
            if lt(rsize, 0x40) { revert(0, 0) }
            returndatacopy(ptr, 0, rsize)
            dataOffset := mload(ptr)
            if gt(dataOffset, sub(rsize, 0x20)) { revert(0, 0) }
            let lenPtr := add(ptr, dataOffset)
            idxLen := mload(lenPtr)
            if gt(idxLen, div(sub(sub(rsize, dataOffset), 0x20), 0x20)) { revert(0, 0) }
            let elemPtr := add(lenPtr, 0x20)
            let prev := 0
            for { let j := 0 } lt(j, idxLen) { j := add(j, 1) } {
                let val := mload(add(elemPtr, shl(5, j)))
                if or(iszero(lt(val, eligibleLen)), and(iszero(iszero(j)), iszero(gt(val, prev)))) {
                    invalidIndex := 1
                    break
                }
                prev := val
            }
        }
        if (invalidIndex) revert AVACoreTypes.InvalidState(packageId);
        if (capture && idxLen != 0) {
            indices = new uint256[](idxLen);
            uint256 copyOffset = dataOffset + 0x20;
            assembly ("memory-safe") {
                returndatacopy(add(indices, 0x20), copyOffset, shl(5, idxLen))
            }
        }
    }

    function _materializeWitnessWithMask(
        uint256[] memory indices,
        IAVARequestPolicy.Witness[] memory eligible,
        uint256 poolMap
    ) private pure returns (IAVARequestPolicy.Witness[] memory selected, uint16 mask) {
        uint256 len = indices.length;
        selected = new IAVARequestPolicy.Witness[](len);
        for (uint256 i; i < len;) {
            uint256 idx = indices[i];
            selected[i] = eligible[idx];
            uint256 poolIdx = (poolMap >> (idx << 3)) & 0xff;
            mask |= uint16(1 << poolIdx);
            unchecked {
                ++i;
            }
        }
    }

    function _hashIndexedWitness(uint256[] memory indices, IAVARequestPolicy.Witness[] memory eligible)
        private
        pure
        returns (bytes32 h)
    {
        assembly ("memory-safe") {
            let len := mload(indices)
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), len)
            let dst := add(ptr, 0x40)
            let idxBase := add(indices, 0x20)
            let eligBase := add(eligible, 0x20)
            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let idx := mload(add(idxBase, shl(5, i)))
                let w := mload(add(eligBase, shl(5, idx)))
                mcopy(dst, w, 0xe0)
                mcopy(add(dst, 0xe0), mload(add(w, 0xe0)), 0x60)
                dst := add(dst, 0x140)
            }
            h := keccak256(ptr, sub(dst, ptr))
        }
    }

    /// @notice Cache source package checks and validate dependencies in batches.
    function resolveEligible(
        RegistryRefs calldata refs,
        IAVADecisionPolicy.Request calldata request,
        PackedPool storage input
    ) external view returns (IAVARequestPolicy.Witness[] memory result) {
        (result,) = _resolveEligible(refs, request, input, _emptyWitnesses());
    }

    function _emptyWitnesses() private pure returns (IAVARequestPolicy.Witness[] calldata empty) {
        assembly ("memory-safe") {
            // External library calls always carry a 4-byte selector, so calldatasize() > 0 and length is always 0.
            empty.offset := calldatasize()
            empty.length := iszero(calldatasize())
        }
    }

    function _matchesPreverified(IAVARequestPolicy.Witness calldata pw, IAVARequestPolicy.WitnessInput memory item)
        private
        pure
        returns (bool)
    {
        return pw.recognisedStateId == item.recognisedStateId && pw.transitionId == item.transitionId
            && pw.scope.claimHash == item.scope.claimHash && pw.scope.useHash == item.scope.useHash
            && pw.scope.burdenHash == item.scope.burdenHash;
    }

    function _resolveEligible(
        RegistryRefs memory refs,
        IAVADecisionPolicy.Request memory request,
        PackedPool storage input,
        IAVARequestPolicy.Witness[] calldata preverified
    ) private view returns (IAVARequestPolicy.Witness[] memory result, uint256 poolMap) {
        uint256 len = input.entries.length;
        if (len == 0) return (new IAVARequestPolicy.Witness[](0), 0);
        uint256 preLen = preverified.length;
        IAVARequestPolicy.Witness[] memory candidates = new IAVARequestPolicy.Witness[](len);
        bool[] memory isPreverified;
        if (preLen != 0) isPreverified = new bool[](len);
        PoolResolveCache memory cache;
        address[] memory memberEvPolicies;
        bytes32[] memory memberEvTypeHashes;
        uint256[] memory memberEvDisclosureIds;
        uint256[] memory unverifiedObjectIds;
        bool[] memory baseEligible;
        uint256 preCursor;
        uint256 unverifiedCount;
        uint256 depCheckCount;
        bytes32 defaultClaim = request.requestHash;
        bytes32 defaultUse = request.responseClass;
        bytes32 defaultBurden = request.burdenHash;
        for (uint256 i; i < len;) {
            IAVARequestPolicy.WitnessInput memory item =
                _loadPoolItem(input, i, defaultClaim, defaultUse, defaultBurden);
            if (preLen != 0) {
                while (preCursor < preLen && preverified[preCursor].recognisedStateId < item.recognisedStateId) {
                    unchecked {
                        ++preCursor;
                    }
                }
                if (preCursor < preLen && _matchesPreverified(preverified[preCursor], item)) {
                    candidates[i] = preverified[preCursor];
                    isPreverified[i] = true;
                    unchecked {
                        ++preCursor;
                        ++i;
                    }
                    continue;
                }
            }
            if (unverifiedCount == 0) {
                cache = _initPoolCache(len, request.packageId, refs.requestEvPolicy);
                memberEvPolicies = new address[](len);
                memberEvTypeHashes = new bytes32[](len);
                memberEvDisclosureIds = new uint256[](len);
                unverifiedObjectIds = new uint256[](len);
                baseEligible = new bool[](len);
            }
            (candidates[i], baseEligible[i], memberEvTypeHashes[i], memberEvDisclosureIds[i], memberEvPolicies[i]) =
                _resolvePoolMember(refs, request, item, cache);
            if (baseEligible[i]) {
                unverifiedObjectIds[depCheckCount] = candidates[i].governedObjectId;
                unchecked {
                    ++depCheckCount;
                }
            }
            unchecked {
                ++unverifiedCount;
                ++i;
            }
        }
        if (unverifiedCount == 0) {
            return (candidates, 0);
        }
        bool[] memory depsCurrent;
        if (depCheckCount == 1) {
            depsCurrent = new bool[](1);
            depsCurrent[0] = refs.dependencies.dependenciesCurrentForVerifiedObject(unverifiedObjectIds[0], request.appId);
        } else if (depCheckCount > 1) {
            assembly ("memory-safe") {
                mstore(unverifiedObjectIds, depCheckCount)
            }
            depsCurrent = refs.dependencies.dependenciesCurrentBatchForVerifiedApp(unverifiedObjectIds, request.appId);
        }
        result = candidates;
        bytes memory evCallBuf;
        uint256 count;
        uint256 uIdx;
        for (uint256 i; i < len;) {
            if (preLen != 0 && isPreverified[i]) {
                poolMap |= i << (count << 3);
                if (count != i) result[count] = candidates[i];
                unchecked {
                    ++count;
                    ++i;
                }
                continue;
            }
            if (baseEligible[i]) {
                bool depOk = depsCurrent[uIdx];
                unchecked {
                    ++uIdx;
                }
                if (depOk) {
                    if (evCallBuf.length == 0) evCallBuf = AVAEvidenceUseHelper.initEvidenceUseCallBuf();
                    IAVARequestPolicy.Witness memory cand = candidates[i];
                    if (
                        _isWitnessEvidenceAvailable(
                            memberEvPolicies[i],
                            evCallBuf,
                            request,
                            cand,
                            memberEvTypeHashes[i],
                            memberEvDisclosureIds[i]
                        )
                    ) {
                        poolMap |= i << (count << 3);
                        if (count != i) result[count] = cand;
                        unchecked {
                            ++count;
                        }
                    }
                }
            }
            unchecked {
                ++i;
            }
        }
        assembly ("memory-safe") {
            mstore(result, count)
        }
    }

    function _isWitnessEvidenceAvailable(
        address evPolicy,
        bytes memory evCallBuf,
        IAVADecisionPolicy.Request memory request,
        IAVARequestPolicy.Witness memory witness,
        bytes32 evTypeHash,
        uint256 evDisclosureId
    ) private view returns (bool) {
        return AVAEvidenceUseHelper.isEvidencePolicyAvailable(
            evPolicy,
            evCallBuf,
            request.appId,
            request.workflowKey,
            witness.packageId,
            witness.subjectId,
            witness.evidenceReceiptId,
            evTypeHash,
            evDisclosureId
        );
    }

    function _initPoolCache(uint256 len, uint256 requestPackageId, address requestEvPolicy)
        private
        pure
        returns (PoolResolveCache memory cache)
    {
        cache.cachedPkgIds = new uint256[](len + 1);
        cache.cachedEvPolicies = new address[](len + 1);
        if (requestEvPolicy != address(0)) {
            cache.cachedPkgIds[0] = requestPackageId;
            cache.cachedEvPolicies[0] = requestEvPolicy;
            cache.contextCount = 1;
        }
    }

    function _resolvePoolMember(
        RegistryRefs memory refs,
        IAVADecisionPolicy.Request memory request,
        IAVARequestPolicy.WitnessInput memory item,
        PoolResolveCache memory cache
    )
        private
        view
        returns (
            IAVARequestPolicy.Witness memory witness,
            bool eligible,
            bytes32 evTypeHash,
            uint256 evDisclosureId,
            address evPolicy
        )
    {
        AVAGovernanceKernel.RecognisedStateReference memory state =
            refs.kernel.getRecognisedStateReference(item.recognisedStateId);
        (evPolicy, cache.contextCount) = _lookupCachedEvidencePolicy(
            refs.rulePackages, state, request, cache.cachedPkgIds, cache.cachedEvPolicies, cache.contextCount
        );
        if (state.subjectId != cache.cachedSubjectId) {
            cache.cachedSubject = refs.identityRegistry.getSubjectContext(state.subjectId);
            cache.cachedSubjectId = state.subjectId;
        }
        (witness, eligible, evTypeHash, evDisclosureId) =
            _resolveBase(refs.kernel, refs.evidenceRegistry, request, item, state, cache.cachedSubject);
    }

    function _lookupCachedEvidencePolicy(
        AVACoreRulePackageRegistry rulePackages,
        AVAGovernanceKernel.RecognisedStateReference memory state,
        IAVADecisionPolicy.Request memory request,
        uint256[] memory cachedPkgIds,
        address[] memory cachedEvPolicies,
        uint256 contextCount
    ) private view returns (address evPolicy, uint256 nextCount) {
        uint256 pkgId = state.packageId;
        for (uint256 j; j < contextCount;) {
            if (cachedPkgIds[j] == pkgId) {
                return (cachedEvPolicies[j], contextCount);
            }
            unchecked {
                ++j;
            }
        }
        evPolicy = _verifiedMatchingEvidencePolicy(rulePackages, state, request);
        cachedPkgIds[contextCount] = pkgId;
        cachedEvPolicies[contextCount] = evPolicy;
        unchecked {
            nextCount = contextCount + 1;
        }
    }

    function _verifiedMatchingEvidencePolicy(
        AVACoreRulePackageRegistry rulePackages,
        AVAGovernanceKernel.RecognisedStateReference memory state,
        IAVADecisionPolicy.Request memory request
    ) private view returns (address evPolicy) {
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = AVACapabilityKeys.EVIDENCE_POLICY;
        (AVACoreRulePackageRegistry.VerifiedPackageContext memory pkgCtx, address[] memory modules) =
            rulePackages.getVerifiedModulesCompact(state.packageId, keys);
        evPolicy = modules[0];
        if (evPolicy == address(0)) revert AVACoreTypes.UnknownReference(state.packageId);
        if (pkgCtx.appId != request.appId || pkgCtx.workflowKey != request.workflowKey) {
            revert AVACoreTypes.InvalidState(state.id);
        }
    }

    function _resolveBase(
        AVAGovernanceKernel kernel,
        AVAEvidenceRegistry evidenceRegistry,
        IAVADecisionPolicy.Request memory request,
        IAVARequestPolicy.WitnessInput memory input,
        AVAGovernanceKernel.RecognisedStateReference memory state,
        AVAIdentityRegistry.SubjectContext memory subject
    )
        private
        view
        returns (IAVARequestPolicy.Witness memory witness, bool eligible, bytes32 evTypeHash, uint256 evDisclosureId)
    {
        if (
            state.appId != request.appId || state.workflowKey != request.workflowKey || subject.appId != state.appId
                || input.scope.claimHash == bytes32(0) || input.scope.useHash == bytes32(0)
                || input.scope.burdenHash == bytes32(0) || input.transitionId == 0
        ) revert AVACoreTypes.InvalidState(state.id);
        (AVAGovernanceKernel.GovernedObjectReference memory objectRecord,, bytes32 metadataHash) =
            kernel.getGovernedObjectCommitmentReference(state.governedObjectId);
        if (metadataHash != AVAExtensionHelpers.recognitionScopeHash(input.scope)) {
            revert AVACoreTypes.InvalidState(state.id);
        }
        witness = IAVARequestPolicy.Witness(
            state.id,
            input.transitionId,
            state.governedObjectId,
            state.packageId,
            objectRecord.objectTypeKey,
            state.subjectId,
            state.evidenceReceiptId,
            input.scope
        );
        bool preEligible = state.stage == AVACoreTypes.Stage.Verification
            && (state.status == AVACoreTypes.RecognisedStateStatus.Vested
                || state.status == AVACoreTypes.RecognisedStateStatus.Restored)
            && state.lastTransitionId == input.transitionId && subject.active;
        if (preEligible) {
            (eligible, evTypeHash, evDisclosureId) = AVAEvidenceUseHelper.fetchActiveEvidenceTypeAndDisclosure(
                evidenceRegistry,
                state.evidenceReceiptId,
                state.appId,
                state.workflowKey,
                state.packageId,
                state.subjectId
            );
        }
    }
}
