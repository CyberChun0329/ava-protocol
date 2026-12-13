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
import {IAVAEvidencePolicyModule} from "../../core/interfaces/IAVACoreRuleModules.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";
import {AVARequestSupport} from "../requests/AVARequestSupport.sol";
import {AVAExecutionApproval, IAVAExecutionApprovalPolicy} from "../requests/IAVAExecutionApprovalPolicy.sol";

/// @notice Check which cited occurrences can support a decision now.
library AVADecisionWitnessValidation {
    bytes32 private constant RECOGNITION_SCOPE_DOMAIN = keccak256("ava.recognition-scope.v1");
    bytes32 private constant ACTION_REQUIRE_USABLE_EVIDENCE = keccak256("ava.core.require-usable-evidence.v1");

    struct PackedPoolEntry {
        uint64 recognisedStateId;
        uint64 transitionId;
        bool customScope;
    }

    struct PackedPool {
        PackedPoolEntry[] entries;
        mapping(uint256 => IAVARequestPolicy.RecognitionScope) customScopes;
    }

    function admitAndStorePool(
        RegistryRefs memory refs,
        IAVADecisionPolicy.Request memory request,
        PackedPool storage packed,
        IAVARequestPolicy.WitnessInput[] calldata input
    ) external {
        AVAGovernanceKernel kernel = refs.kernel;
        AVACoreRulePackageRegistry rulePackages = refs.rulePackages;
        AVAIdentityRegistry identityRegistry = refs.identityRegistry;
        AVAEvidenceRegistry evidenceRegistry = refs.evidenceRegistry;
        AVARecognitionDependencies dependencies = refs.dependencies;
        address requestEvPolicy = refs.requestEvPolicy;
        uint256 len = input.length;
        uint256[] memory cachedPkgIds = new uint256[](len + 1);
        address[] memory evPolicies = new address[](len + 1);
        uint256 contextCount;
        if (requestEvPolicy != address(0)) {
            cachedPkgIds[0] = request.packageId;
            evPolicies[0] = requestEvPolicy;
            contextCount = 1;
        }
        uint256 previousId;
        bytes32 cachedSubjectId;
        AVAIdentityRegistry.SubjectContext memory cachedSubject;
        bytes memory evCallBuf = _initEvidenceUseCallBuf();
        bytes32 defaultClaim = request.requestHash;
        bytes32 defaultUse = request.responseClass;
        bytes32 defaultBurden = request.burdenHash;
        uint256[] memory objectIds;
        if (len > 1) objectIds = new uint256[](len);
        for (uint256 i; i < len;) {
            IAVARequestPolicy.WitnessInput calldata item = input[i];
            uint256 stateId = item.recognisedStateId;
            if (stateId <= previousId) revert AVACoreTypes.InvalidState(stateId);
            previousId = stateId;
            AVAGovernanceKernel.RecognisedStateReference memory state = kernel.getRecognisedStateReference(stateId);
            address evPolicy;
            (evPolicy, contextCount) =
                _lookupCachedEvidencePolicy(rulePackages, state, request, cachedPkgIds, evPolicies, contextCount);
            if (state.subjectId != cachedSubjectId) {
                cachedSubject = identityRegistry.getSubjectContext(state.subjectId);
                cachedSubjectId = state.subjectId;
            }
            (, bool eligible, AVAEvidenceRegistry.EvidenceReference memory evidence) = _resolveBase(
                kernel, identityRegistry, evidenceRegistry, request, item, state, cachedSubject
            );
            if (
                !eligible
                    || (len == 1 && !dependencies.dependenciesCurrentForVerifiedObject(state.governedObjectId, request.appId))
                    || !_isEvidencePolicyAvailable(evPolicy, evCallBuf, evidence)
            ) {
                revert AVACoreTypes.InvalidState(stateId);
            }
            if (len > 1) objectIds[i] = state.governedObjectId;
            uint256 transitionId = item.transitionId;
            if ((stateId | transitionId) > type(uint64).max) {
                revert AVACoreTypes.InvalidState(stateId);
            }
            bool isCustom = item.scope.claimHash != defaultClaim || item.scope.useHash != defaultUse
                || item.scope.burdenHash != defaultBurden;
            packed.entries.push(
                PackedPoolEntry({
                    recognisedStateId: uint64(stateId),
                    transitionId: uint64(transitionId),
                    customScope: isCustom
                })
            );
            if (isCustom) {
                packed.customScopes[i] = item.scope;
            }
            unchecked {
                ++i;
            }
        }
        if (len > 1) {
            bool[] memory depsCurrent = dependencies.dependenciesCurrentBatchForVerifiedApp(objectIds, request.appId);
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

    /// @dev Require the package’s allocation policy to supply the context from AVARequestSupport.
    function requireResolvedCallback(
        AVACoreRulePackageRegistry rulePackages,
        address requestAllocation,
        address requestSupport,
        IAVARequestPolicy.RequestContext memory context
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
        AVARequestAllocation.RequestRecord memory execReq = execution.getRequest(executionId);
        creator = execReq.creator;
        allocator = execReq.allocator;
    }

    function resolveExecutionWitness(address requestSupport, IAVARequestPolicy.RequestContext memory context)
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
        IAVARequestPolicy.RequestContext memory provided
    ) private pure {
        bool mismatch;
        assembly ("memory-safe") {
            for { let off := 0 } lt(off, 0x1a0) { off := add(off, 0x20) } {
                if xor(mload(add(provided, off)), mload(add(canonical, off))) {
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
        IAVADecisionPolicy.Request memory request,
        IAVADecisionPolicy.Process memory process,
        IAVADecisionPolicy.Actor memory actor,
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
        IAVADecisionPolicy.Request memory request,
        address creator,
        bytes32 parametersHash,
        uint256 executionId,
        IAVARequestPolicy.Witness[] memory selected
    ) external view {
        AVARequestAllocation execution = AVARequestAllocation(requestAllocation);
        AVARequestAllocation.RequestRecord memory actual = execution.getRequest(executionId);
        if (
            selected.length == 0 || actual.creator != creator || actual.allocator != address(0) || actual.cancelled
                || actual.consumed || !execution.scopedSupportByRequest(executionId) || actual.appId != request.appId
                || actual.workflowKey != request.workflowKey || actual.packageId != request.packageId
                || actual.input.executor != request.executor || actual.input.responseClass != request.responseClass
                || actual.input.parametersHash != parametersHash || actual.input.burdenHash != request.burdenHash
                || actual.input.validUntil != request.validUntil
        ) revert AVACoreTypes.InvalidState(executionId);
        IAVARequestPolicy.WitnessInput[] memory actualWitness = AVARequestSupport(requestSupport).getWitness(executionId);
        uint256 len = selected.length;
        if (actualWitness.length != len) revert AVACoreTypes.InvalidState(executionId);
        uint256 primaryStateId = actual.input.recognisedStateId;
        bool primaryFound;
        for (uint256 i; i < len;) {
            IAVARequestPolicy.WitnessInput memory a = actualWitness[i];
            IAVARequestPolicy.Witness memory s = selected[i];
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

    function evaluate(EvaluateParams memory params, PackedPool storage pool)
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
            _resolveEligible(params.refs, params.request, pool, new IAVARequestPolicy.Witness[](0));
        bool valid = params.policy.ruleValid(params.request, uint64(block.timestamp));
        uint256 len = catalogue.length;
        (uint256 hasWitnessMask, uint256 capturedIdxLen, uint256[] memory capturedIndices) =
            _scanSubstantiveWitnesses(params.policy, params.request, catalogue, eligible, params.selectedKey);
        if (capturedIdxLen != 0) {
            (selectedWitness, selectedPoolMask) = _materializeWitnessWithMask(capturedIndices, eligible, poolMap);
        }
        bool substantiveBaseOpen = params.requestOpen && !params.paused;
        if (substantiveBaseOpen && params.process.allocationDecisionId != 0) {
            AVARequestAllocation execution = AVARequestAllocation(params.requestAllocation);
            uint256 execId = params.process.executionRequestId;
            substantiveBaseOpen =
                execution.withdrawalResolutionIdByRequest(execId) != 0 && !execution.getRequest(execId).consumed;
        }
        admissible = new IAVADecisionPolicy.Option[](len);
        uint256 count;
        // 0 = unchecked, 1 = denied, 2 = granted
        uint256 allocationAuthority;
        IAVARequestPolicy.Witness[] memory chosenWitness;
        uint16 chosenPoolMask;
        bytes32 targetKey = params.selectedKey;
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
        bytes32 meaning;
        bytes32 appId = req.appId;
        address executor = req.executor;
        bytes32 responseClass = req.responseClass;
        bytes32 parametersHash = option.parametersHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, chainid())
            mstore(add(ptr, 0x20), requestAllocation)
            mstore(add(ptr, 0x40), appId)
            mstore(add(ptr, 0x60), executor)
            mstore(add(ptr, 0x80), responseClass)
            mstore(add(ptr, 0xa0), parametersHash)
            meaning := keccak256(ptr, 0xc0)
        }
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
        uint256 maskWord = uint256(mask);
        uint256 count;
        for (uint256 i; i < len;) {
            if ((maskWord & (uint256(1) << i)) != 0) {
                unchecked {
                    ++count;
                }
            }
            unchecked {
                ++i;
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
        RegistryRefs memory refs,
        uint256 requestId,
        IAVADecisionPolicy policy,
        IAVADecisionPolicy.Request memory request,
        PackedPool storage pool,
        uint256 maxOptions,
        bytes32 parametersHash,
        bytes32 expectedWitnessHash,
        uint256 witnessLen
    ) external view {
        IAVADecisionPolicy.Option[] memory catalogue = _validatedCatalogue(policy, request, maxOptions);
        if (!policy.ruleValid(request, uint64(block.timestamp))) revert AVACoreTypes.InvalidState(requestId);
        (IAVARequestPolicy.Witness[] memory eligible,) =
            _resolveEligible(refs, request, pool, new IAVARequestPolicy.Witness[](0));
        uint256 len = catalogue.length;
        uint256 first = _firstSubstantive(catalogue);
        if (first == len) revert AVACoreTypes.InvalidState(requestId);
        bytes memory callData = _encodeWitnessForCall(request, catalogue[first], eligible);
        uint256 eligibleLen = eligible.length;
        bool found;
        for (uint256 i = first; i < len;) {
            IAVADecisionPolicy.Option memory option = catalogue[i];
            if (option.kind == IAVADecisionPolicy.Kind.Substantive) {
                if (i != first) _patchWitnessForOption(callData, option);
                bool candidate = !found && option.parametersHash == parametersHash;
                (uint256 idxLen, uint256[] memory indices) =
                    _callWitnessFor(address(policy), callData, request.packageId, eligibleLen, candidate);
                if (
                    candidate && idxLen != 0 && idxLen == witnessLen
                        && _hashIndexedWitness(indices, eligible) == expectedWitnessHash
                ) {
                    found = true;
                }
            }
            unchecked {
                ++i;
            }
        }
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
        ValidateSelectedParams memory params,
        IAVARequestPolicy.RequestContext memory executionContext,
        PackedPool storage pool,
        IAVARequestPolicy.Witness[] memory preverifiedWitnesses
    ) external view {
        uint256 executionRequestId = executionContext.requestId;
        IAVADecisionPolicy.Option[] memory catalogue =
            _validatedCatalogue(params.policy, params.request, params.maxOptions);
        bool optionFound;
        IAVADecisionPolicy.Option memory selectedOption = params.selectedOption;
        uint256 len = catalogue.length;
        for (uint256 i; i < len;) {
            IAVADecisionPolicy.Option memory c = catalogue[i];
            bool same;
            assembly ("memory-safe") {
                same := 1
                for { let off := 0 } lt(off, 0xc0) { off := add(off, 0x20) } {
                    if xor(mload(add(c, off)), mload(add(selectedOption, off))) {
                        same := 0
                        break
                    }
                }
            }
            if (same) {
                optionFound = true;
                break;
            }
            unchecked {
                ++i;
            }
        }
        if (!optionFound || !params.policy.ruleValid(params.request, uint64(block.timestamp))) {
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
        (, uint256 selectedIdxLen, uint256[] memory selectedIndices) =
            _scanSubstantiveWitnesses(params.policy, params.request, catalogue, eligible, selectedOption.key);
        if (selectedIdxLen == 0 || _hashIndexedWitness(selectedIndices, eligible) != params.expectedWitnessHash) {
            revert AVACoreTypes.InvalidState(executionRequestId);
        }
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

    function _scanSubstantiveWitnesses(
        IAVADecisionPolicy policy,
        IAVADecisionPolicy.Request memory request,
        IAVADecisionPolicy.Option[] memory catalogue,
        IAVARequestPolicy.Witness[] memory eligible,
        bytes32 captureKey
    ) private view returns (uint256 hasWitnessMask, uint256 capturedIdxLen, uint256[] memory capturedIndices) {
        uint256 len = catalogue.length;
        if (len > 256) revert AVACoreTypes.InvalidState(request.packageId);
        uint256 first = _firstSubstantive(catalogue);
        if (first == len) return (0, 0, capturedIndices);
        bytes memory callData = _encodeWitnessForCall(request, catalogue[first], eligible);
        uint256 eligibleLen = eligible.length;
        for (uint256 i = first; i < len;) {
            IAVADecisionPolicy.Option memory option = catalogue[i];
            if (option.kind == IAVADecisionPolicy.Kind.Substantive) {
                if (i != first) _patchWitnessForOption(callData, option);
                bool capture = option.key == captureKey;
                (uint256 idxLen, uint256[] memory indices) =
                    _callWitnessFor(address(policy), callData, request.packageId, eligibleLen, capture);
                if (idxLen != 0) {
                    hasWitnessMask |= uint256(1) << i;
                    if (capture) {
                        capturedIdxLen = idxLen;
                        capturedIndices = indices;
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
            if (poolIdx >= 16) revert AVACoreTypes.InvalidState(poolIdx);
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
        RegistryRefs memory refs,
        IAVADecisionPolicy.Request memory request,
        PackedPool storage input
    ) external view returns (IAVARequestPolicy.Witness[] memory result) {
        (result,) = _resolveEligible(refs, request, input, new IAVARequestPolicy.Witness[](0));
    }

    function _matchesPreverified(IAVARequestPolicy.Witness memory pw, IAVARequestPolicy.WitnessInput memory item)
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
        IAVARequestPolicy.Witness[] memory preverified
    ) private view returns (IAVARequestPolicy.Witness[] memory result, uint256 poolMap) {
        uint256 len = input.entries.length;
        if (len == 0) return (new IAVARequestPolicy.Witness[](0), 0);
        uint256 preLen = preverified.length;
        IAVARequestPolicy.Witness[] memory candidates = new IAVARequestPolicy.Witness[](len);
        bool[] memory isPreverified;
        if (preLen != 0) isPreverified = new bool[](len);
        uint256[] memory cachedPkgIds;
        address[] memory cachedEvPolicies;
        address[] memory memberEvPolicies;
        AVAEvidenceRegistry.EvidenceReference[] memory memberEvidences;
        uint256[] memory unverifiedObjectIds;
        bool[] memory baseEligible;
        uint256 contextCount;
        uint256 preCursor;
        uint256 unverifiedCount;
        uint256 depCheckCount;
        bytes32 cachedSubjectId;
        AVAIdentityRegistry.SubjectContext memory cachedSubject;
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
                cachedPkgIds = new uint256[](len + 1);
                cachedEvPolicies = new address[](len + 1);
                memberEvPolicies = new address[](len);
                memberEvidences = new AVAEvidenceRegistry.EvidenceReference[](len);
                unverifiedObjectIds = new uint256[](len);
                baseEligible = new bool[](len);
                if (refs.requestEvPolicy != address(0)) {
                    cachedPkgIds[0] = request.packageId;
                    cachedEvPolicies[0] = refs.requestEvPolicy;
                    contextCount = 1;
                }
            }
            AVAGovernanceKernel.RecognisedStateReference memory state =
                refs.kernel.getRecognisedStateReference(item.recognisedStateId);
            address evPolicy;
            (evPolicy, contextCount) = _lookupCachedEvidencePolicy(
                refs.rulePackages, state, request, cachedPkgIds, cachedEvPolicies, contextCount
            );
            if (state.subjectId != cachedSubjectId) {
                cachedSubject = refs.identityRegistry.getSubjectContext(state.subjectId);
                cachedSubjectId = state.subjectId;
            }
            memberEvPolicies[i] = evPolicy;
            (candidates[i], baseEligible[i], memberEvidences[i]) = _resolveBase(
                refs.kernel, refs.identityRegistry, refs.evidenceRegistry, request, item, state, cachedSubject
            );
            if (baseEligible[i]) {
                unverifiedObjectIds[depCheckCount] = state.governedObjectId;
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
        result = new IAVARequestPolicy.Witness[](len);
        bytes memory evCallBuf;
        uint256 count;
        uint256 uIdx;
        for (uint256 i; i < len;) {
            if (preLen != 0 && isPreverified[i]) {
                if (i >= 16) revert AVACoreTypes.InvalidState(i);
                poolMap |= i << (count << 3);
                result[count] = candidates[i];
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
                    if (evCallBuf.length == 0) evCallBuf = _initEvidenceUseCallBuf();
                    if (_isEvidencePolicyAvailable(memberEvPolicies[i], evCallBuf, memberEvidences[i])) {
                        if (i >= 16) revert AVACoreTypes.InvalidState(i);
                        poolMap |= i << (count << 3);
                        result[count] = candidates[i];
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

    function _initEvidenceUseCallBuf() private pure returns (bytes memory callBuf) {
        callBuf = new bytes(0x1e4);
        bytes4 sel = IAVAEvidencePolicyModule.validateEvidenceUse.selector;
        bytes32 actionKey = ACTION_REQUIRE_USABLE_EVIDENCE;
        uint256 activeStatus = uint256(AVACoreTypes.EvidenceStatus.Active);
        assembly ("memory-safe") {
            let data := add(callBuf, 0x20)
            mstore(data, sel)
            mstore(add(data, 0x64), actionKey)
            mstore(add(data, 0x184), activeStatus)
        }
    }

    function _isEvidencePolicyAvailable(
        address policy,
        bytes memory callBuf,
        AVAEvidenceRegistry.EvidenceReference memory evidence
    ) private view returns (bool available) {
        bytes4 unavailSel = AVACoreTypes.EvidenceUnavailable.selector;
        bytes32 appId = evidence.appId;
        bytes32 workflowKey = evidence.workflowKey;
        uint256 packageId = evidence.packageId;
        bytes32 subjectId = evidence.subjectId;
        uint256 evidenceId = evidence.id;
        bytes32 evidenceTypeHash = evidence.evidenceTypeHash;
        uint256 disclosurePolicyId = evidence.disclosurePolicyId;
        assembly ("memory-safe") {
            if iszero(extcodesize(policy)) { revert(0, 0) }
            let data := add(callBuf, 0x20)
            mstore(add(data, 0x04), appId)
            mstore(add(data, 0x24), workflowKey)
            mstore(add(data, 0x44), packageId)
            mstore(add(data, 0x104), subjectId)
            mstore(add(data, 0x124), evidenceId)
            mstore(add(data, 0x144), evidenceTypeHash)
            mstore(add(data, 0x164), disclosurePolicyId)
            let ok := staticcall(gas(), policy, data, 0x1e4, 0, 0)
            if ok {
                available := 1
            }
            if iszero(ok) {
                let rsize := returndatasize()
                let matched := 0
                if eq(rsize, 0x24) {
                    returndatacopy(0x00, 0, 0x24)
                    if and(
                        eq(and(mload(0x00), shl(224, 0xffffffff)), unavailSel),
                        eq(mload(0x04), evidenceId)
                    ) {
                        matched := 1
                    }
                }
                if iszero(matched) {
                    let ptr := mload(0x40)
                    returndatacopy(ptr, 0, rsize)
                    revert(ptr, rsize)
                }
            }
        }
    }

    function _scopeHash(IAVARequestPolicy.RecognitionScope memory scope) private pure returns (bytes32 h) {
        bytes32 domain = RECOGNITION_SCOPE_DOMAIN;
        bytes32 claimHash = scope.claimHash;
        bytes32 useHash = scope.useHash;
        bytes32 burdenHash = scope.burdenHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), claimHash)
            mstore(add(ptr, 0x40), useHash)
            mstore(add(ptr, 0x60), burdenHash)
            h := keccak256(ptr, 0x80)
        }
    }

    function _resolveBase(
        AVAGovernanceKernel kernel,
        AVAIdentityRegistry identityRegistry,
        AVAEvidenceRegistry evidenceRegistry,
        IAVADecisionPolicy.Request memory request,
        IAVARequestPolicy.WitnessInput memory input,
        AVAGovernanceKernel.RecognisedStateReference memory state,
        AVAIdentityRegistry.SubjectContext memory subject
    )
        private
        view
        returns (
            IAVARequestPolicy.Witness memory witness,
            bool eligible,
            AVAEvidenceRegistry.EvidenceReference memory evidence
        )
    {
        if (
            state.appId != request.appId || state.workflowKey != request.workflowKey || subject.appId != state.appId
                || input.scope.claimHash == bytes32(0) || input.scope.useHash == bytes32(0)
                || input.scope.burdenHash == bytes32(0) || input.transitionId == 0
        ) revert AVACoreTypes.InvalidState(state.id);
        (AVAGovernanceKernel.GovernedObjectReference memory objectRecord,, bytes32 metadataHash) =
            kernel.getGovernedObjectCommitmentReference(state.governedObjectId);
        evidence = evidenceRegistry.getEvidenceReference(state.evidenceReceiptId);
        if (
            objectRecord.appId != state.appId || objectRecord.workflowKey != state.workflowKey
                || objectRecord.packageId != state.packageId || objectRecord.subjectId != state.subjectId
                || evidence.appId != state.appId || evidence.workflowKey != state.workflowKey
                || evidence.packageId != state.packageId || metadataHash != _scopeHash(input.scope)
        ) revert AVACoreTypes.InvalidState(state.id);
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
        eligible = state.stage == AVACoreTypes.Stage.Verification
            && (state.status == AVACoreTypes.RecognisedStateStatus.Vested
                || state.status == AVACoreTypes.RecognisedStateStatus.Restored)
            && state.lastTransitionId == input.transitionId && subject.active
            && evidence.status == AVACoreTypes.EvidenceStatus.Active
            && (evidence.subjectId == state.subjectId
                || identityRegistry.getSubjectContext(evidence.subjectId).active);
    }
}
