// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACapabilityKeys} from "../../core/AVACapabilityKeys.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVARecognitionDependencies} from "../../core/AVARecognitionDependencies.sol";
import {IAVADecisionPolicy} from "../../core/interfaces/IAVADecisionPolicy.sol";
import {IAVAProcedurePolicy} from "../../core/interfaces/IAVAProcedurePolicy.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {IAVACorrectionReview} from "../../core/interfaces/IAVACorrectionReview.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {AVARequestAllocation} from "../requests/AVARequestAllocation.sol";
import {AVARequestSupport} from "../requests/AVARequestSupport.sol";
import {AVAExecutionApproval} from "../requests/IAVAExecutionApprovalPolicy.sol";
import {IAVAResolvedDecisionRegistry} from "./IAVAResolvedDecisionRegistry.sol";
import {AVADecisionWitnessValidation} from "./AVADecisionWitnessValidation.sol";

/// @notice List eligible responses and record the authorised choice for a request.
/// @dev The search uses only the declared support pool. Core records the underlying assessments.
contract AVADecisionRegistry is IAVAResolvedDecisionRegistry, RuleModuleIdentity {
    bytes4 public constant override RESOLVED_DECISION_CALLBACK =
        IAVAResolvedDecisionRegistry.validateResolvedExecutionDecision.selector;
    bytes4 public constant SUPPORT_RESOLVED_DECISION_CALLBACK =
        this.validateSupportResolvedExecutionDecision.selector;
    bytes32 public constant ACTION_OPEN_REQUEST = keccak256("ava.extension.decision.request.open.v1");
    bytes32 public constant ACTION_UPDATE_SUPPORT = keccak256("ava.extension.decision.support.update.v1");
    uint256 public constant MAX_POOL = 16;
    uint256 public constant MAX_OPTIONS = 32;

    bytes32 public constant ACTION_FILE_PROCEDURE_CHALLENGE = AVACoreTypes.ACTION_FILE_PROCEDURE_CHALLENGE;
    bytes32 public constant ACTION_RESOLVE_PROCEDURE_CHALLENGE = AVACoreTypes.ACTION_RESOLVE_PROCEDURE_CHALLENGE;
    bytes32 private constant ACTIVE_CHOOSE_PROOF_SLOT = keccak256("ava.decision.active-choose-proof.v1");
    bytes32 private constant ACTIVE_CHOOSE_CONTEXT_SLOT = keccak256("ava.decision.active-choose-context.v1");
    bytes32 private constant SUPPORT_REVISION_DOMAIN = keccak256("ava.decision.support-revision.v1");
    bytes32 private constant EMPTY_WITNESS_HASH = 0x569e75fc77c1a856f6daaf9e69d8a9566ca34aa47f9133711ce065a571af0cfd;
    uint8 private constant FLAG_ROLE_EQ_CREATOR = 1 << 0;
    uint8 private constant FLAG_AUTH_EQ_CREATOR = 1 << 1;
    uint8 private constant FLAG_BEFORE_PAUSED = 1 << 2;
    uint8 private constant FLAG_BEFORE_CLOSED = 1 << 3;

    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
    }

    struct ProcedureApplication {
        uint256 decisionId;
        uint256 expectedCurrentDecisionId;
        uint256 resolutionId;
        IAVAProcedurePolicy.Outcome outcome;
        bytes32 replacementKey;
        address resolver;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
    }
    mapping(uint256 => uint256) public procedureDisposition;
    mapping(uint256 => uint256) public procedureReviewIdByDecision;
    mapping(uint256 => uint256) public constitutionalReviewIdByDecision;

    struct AtomicRequest {
        uint256 id;
        IAVADecisionPolicy.Request input;
        address creator;
        bytes32 creatorRoleKey;
        bytes32 creatorAuthorityId;
        uint64 createdAt;
        uint256 supportRevision;
        uint256 lastDecisionId;
        uint256 allocationDecisionId;
        bool paused;
        bool closed;
    }

    struct SupportRevision {
        uint256 revision;
        bytes32 revisionHash;
        bytes32 previousHash;
        address updatedBy;
        bytes32 roleKey;
        bytes32 authorityId;
        uint64 updatedAt;
        IAVARequestPolicy.WitnessInput[] pool;
    }

    struct DecisionRecord {
        uint256 id;
        uint256 requestId;
        IAVADecisionPolicy.Option option;
        address actor;
        bytes32 roleKey;
        bytes32 authorityId;
        uint64 evaluatedAt;
        bytes32 reasonHash;
        uint256 previousDecisionId;
        uint256 supportRevision;
        bytes32 witnessHash;
        IAVARequestPolicy.Witness[] witness;
        uint256 executionRequestId;
    }

    struct StoredAtomicRequest {
        // Packed writes in openRequest depend on this slot/bit layout.
        bytes32 requestHash;
        bytes32 responseClass;
        bytes32 burdenHash;
        address executor;
        uint64 validUntil;
        bool paused;
        bool closed;
        address creator;
        uint64 createdAt;
        bytes32 creatorRoleKey;
        bytes32 creatorAuthorityId;
        uint64 packageId;
        uint64 supportRevision;
        uint64 lastDecisionId;
        uint64 allocationDecisionId;
    }

    // Slot layout coupled to _storeSupport and getSupportRevision.
    struct StoredSupportRevision {
        bytes32 revisionHash;
        address updatedBy;
        uint64 updatedAt;
        uint8 flags;
        bytes32 roleKey;
        bytes32 authorityId;
        AVADecisionWitnessValidation.PackedPool pool;
    }

    struct StoredDecisionRecord {
        // Packed writes in _recordDecision depend on this slot/bit layout.
        uint48 requestId;
        uint48 previousDecisionId;
        uint48 supportRevision;
        uint48 executionRequestId;
        uint64 optionNotBefore;
        address actor;
        uint64 evaluatedAt;
        IAVADecisionPolicy.Kind optionKind;
        uint16 witnessPoolMask;
        uint8 flags;
        bytes32 optionKey;
        bytes32 optionActionKey;
        bytes32 optionParametersHash;
        bytes32 optionConditionsHash;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        bytes32 witnessHash;
    }

    struct RecordDecisionArgs {
        uint256 requestId;
        IAVADecisionPolicy.Option option;
        address actor;
        bytes32 roleKey;
        bytes32 authorityId;
        bytes32 reasonHash;
        bytes32 witnessHash;
        uint16 witnessPoolMask;
        uint256 executionRequestId;
    }

    struct Evaluation {
        IAVADecisionPolicy.Option[] admissible;
        IAVARequestPolicy.Witness[] selectedWitness;
        uint16 selectedWitnessPoolMask;
    }

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    address public immutable override REQUEST_ALLOCATION;
    address private immutable REQUEST_SUPPORT;
    AVAAuthorityMatrix private immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry private immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry private immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry private immutable EVIDENCE_REGISTRY;
    AVARecognitionDependencies private immutable DEPENDENCIES;
    IAVACorrectionReview private immutable CORRECTIONS;
    bytes32 private immutable MODULE_CONFIG_HASH;
    mapping(uint256 => PackageScope) private packageScopes;
    mapping(uint256 => StoredAtomicRequest) private requests;
    mapping(uint256 => mapping(uint256 => StoredSupportRevision)) private supportRevisions;
    mapping(uint256 => StoredDecisionRecord) private decisions;
    mapping(bytes32 => uint256) public requestIdByHash;
    uint256 public nextRequestId = 1;
    uint256 public nextDecisionId = 1;

    event RequestOpened(uint256 indexed requestId, bytes32 indexed requestHash, address indexed creator);
    event SupportUpdated(uint256 indexed requestId, uint256 indexed revision, bytes32 revisionHash);
    event DecisionChosen(uint256 indexed decisionId, uint256 indexed requestId, bytes32 indexed optionKey);

    constructor(AVAGovernanceKernel kernel, AVARequestAllocation requestAllocation) {
        if (!AVACoreTypes.hasContractCode(address(kernel)) || !AVACoreTypes.hasContractCode(address(requestAllocation)))
        {
            revert AVACoreTypes.EmptyValue();
        }
        AVAAuthorityMatrix authority = kernel.AUTHORITY_MATRIX();
        AVAIdentityRegistry identity = kernel.IDENTITY_REGISTRY();
        AVACoreRulePackageRegistry rulePackages = kernel.RULE_PACKAGE_REGISTRY();
        AVAEvidenceRegistry evidence = kernel.EVIDENCE_REGISTRY();
        AVARequestSupport support = requestAllocation.SUPPORT();
        if (
            address(requestAllocation.GOVERNANCE_KERNEL()) != address(kernel)
                || address(requestAllocation.AUTHORITY_MATRIX()) != address(authority)
                || address(requestAllocation.IDENTITY_REGISTRY()) != address(identity)
                || address(requestAllocation.RULE_PACKAGE_REGISTRY()) != address(rulePackages)
                || address(requestAllocation.EVIDENCE_REGISTRY()) != address(evidence)
                || address(support.GOVERNANCE_KERNEL()) != address(kernel)
                || support.REQUEST_ALLOCATION() != address(requestAllocation)
        ) revert AVACoreTypes.InvalidState(0);
        GOVERNANCE_KERNEL = kernel;
        REQUEST_ALLOCATION = address(requestAllocation);
        REQUEST_SUPPORT = address(support);
        AUTHORITY_MATRIX = authority;
        IDENTITY_REGISTRY = identity;
        RULE_PACKAGE_REGISTRY = rulePackages;
        EVIDENCE_REGISTRY = evidence;
        DEPENDENCIES = kernel.DEPENDENCIES();
        CORRECTIONS = IAVACorrectionReview(address(kernel.CORRECTIONS()));
        MODULE_CONFIG_HASH = keccak256(abi.encode(address(kernel), address(requestAllocation)));
    }

    function openRequest(
        IAVADecisionPolicy.Request calldata input,
        IAVARequestPolicy.WitnessInput[] calldata declaredPool,
        bytes32 roleKey,
        bytes32 authorityId
    ) external returns (uint256 id) {
        if (
            input.appId == bytes32(0) || input.workflowKey == bytes32(0) || input.packageId == 0
                || input.requestHash == bytes32(0) || input.responseClass == bytes32(0)
                || input.burdenHash == bytes32(0) || input.validUntil <= block.timestamp
                || !AVACoreTypes.hasContractCode(input.executor)
        ) revert AVACoreTypes.EmptyValue();
        AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, input.appId, roleKey, ACTION_OPEN_REQUEST, authorityId);
        address evPolicy = _activePolicy(input);
        bytes32 hashKey = _requestHashKey(input.appId, input.workflowKey, input.requestHash);
        uint256 existingId = requestIdByHash[hashKey];
        if (existingId != 0) revert AVACoreTypes.InvalidState(existingId);
        if (input.packageId > type(uint64).max) revert AVACoreTypes.InvalidState(input.packageId);
        id = nextRequestId++;
        PackageScope storage scope = packageScopes[input.packageId];
        if (scope.appId == bytes32(0)) {
            scope.appId = input.appId;
            scope.workflowKey = input.workflowKey;
        }
        StoredAtomicRequest storage record = requests[id];
        record.requestHash = input.requestHash;
        record.responseClass = input.responseClass;
        record.burdenHash = input.burdenHash;
        record.creatorRoleKey = roleKey;
        record.creatorAuthorityId = authorityId;
        uint256 slot3 = uint256(uint160(input.executor)) | (uint256(input.validUntil) << 160);
        uint256 slot4 = uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160);
        uint256 pkgId = input.packageId;
        assembly ("memory-safe") {
            let s := record.slot
            sstore(add(s, 3), slot3)
            sstore(add(s, 4), slot4)
            sstore(add(s, 7), pkgId)
        }
        requestIdByHash[hashKey] = id;
        _storeSupport(id, record, input, evPolicy, declaredPool, roleKey, authorityId);
        emit RequestOpened(id, input.requestHash, msg.sender);
    }

    function updateSupport(
        uint256 requestId,
        IAVARequestPolicy.WitnessInput[] calldata declaredPool,
        uint256 expectedRevision,
        bytes32 roleKey,
        bytes32 authorityId
    ) external {
        StoredAtomicRequest storage record = _request(requestId);
        if (record.supportRevision != expectedRevision || record.closed) revert AVACoreTypes.InvalidState(requestId);
        IAVADecisionPolicy.Request memory req = _requestInput(record);
        AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, req.appId, roleKey, ACTION_UPDATE_SUPPORT, authorityId);
        (, address evPolicy,) = _policyModules(req, false);
        _storeSupport(requestId, record, req, evPolicy, declaredPool, roleKey, authorityId);
    }

    function getRequest(uint256 id) external view returns (AtomicRequest memory) {
        StoredAtomicRequest storage record = _request(id);
        return AtomicRequest({
            id: id,
            input: _requestInput(record),
            creator: record.creator,
            creatorRoleKey: record.creatorRoleKey,
            creatorAuthorityId: record.creatorAuthorityId,
            createdAt: record.createdAt,
            supportRevision: record.supportRevision,
            lastDecisionId: record.lastDecisionId,
            allocationDecisionId: record.allocationDecisionId,
            paused: record.paused,
            closed: record.closed
        });
    }

    function getSupportRevision(uint256 id, uint256 revision) external view returns (SupportRevision memory) {
        StoredAtomicRequest storage record = _request(id);
        if (revision == 0 || revision > record.supportRevision) revert AVACoreTypes.UnknownReference(revision);
        StoredSupportRevision storage stored = supportRevisions[id][revision];
        bool isFirst = revision == 1;
        uint8 flags = isFirst ? 0 : stored.flags;
        bytes32 revHash = stored.revisionHash;
        bytes32 prevHash = isFirst ? bytes32(0) : supportRevisions[id][revision - 1].revisionHash;
        address updatedBy = isFirst ? record.creator : stored.updatedBy;
        bytes32 roleKey = (isFirst || (flags & FLAG_ROLE_EQ_CREATOR) != 0) ? record.creatorRoleKey : stored.roleKey;
        bytes32 authorityId =
            (isFirst || (flags & FLAG_AUTH_EQ_CREATOR) != 0) ? record.creatorAuthorityId : stored.authorityId;
        uint256 updatedAt = isFirst ? record.createdAt : stored.updatedAt;
        bytes32 reqHash = record.requestHash;
        bytes32 respClass = record.responseClass;
        bytes32 burden = record.burdenHash;
        AVADecisionWitnessValidation.PackedPool storage storedPool = stored.pool;
        assembly ("memory-safe") {
            let poolSlot := storedPool.slot
            let len := sload(poolSlot)
            mstore(0x00, poolSlot)
            let entriesSlot := keccak256(0x00, 0x20)
            let customMapSlot := add(poolSlot, 1)
            let out := mload(0x40)
            mstore(out, 0x20)
            mstore(add(out, 0x20), revision)
            mstore(add(out, 0x40), revHash)
            mstore(add(out, 0x60), prevHash)
            mstore(add(out, 0x80), and(updatedBy, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0xa0), roleKey)
            mstore(add(out, 0xc0), authorityId)
            mstore(add(out, 0xe0), updatedAt)
            mstore(add(out, 0x100), 0x100)
            mstore(add(out, 0x120), len)
            let dst := add(out, 0x140)
            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let entry := sload(add(entriesSlot, i))
                mstore(dst, and(entry, 0xffffffffffffffff))
                mstore(add(dst, 0x20), and(shr(64, entry), 0xffffffffffffffff))
                switch and(shr(128, entry), 0xff)
                case 0 {
                    mstore(add(dst, 0x40), reqHash)
                    mstore(add(dst, 0x60), respClass)
                    mstore(add(dst, 0x80), burden)
                }
                default {
                    mstore(0x00, i)
                    mstore(0x20, customMapSlot)
                    let scopeSlot := keccak256(0x00, 0x40)
                    mstore(add(dst, 0x40), sload(scopeSlot))
                    mstore(add(dst, 0x60), sload(add(scopeSlot, 1)))
                    mstore(add(dst, 0x80), sload(add(scopeSlot, 2)))
                }
                dst := add(dst, 0xa0)
            }
            return(out, sub(dst, out))
        }
    }

    function getDecision(uint256 id) external view returns (DecisionRecord memory) {
        StoredDecisionRecord storage stored = _decision(id);
        uint256 requestId = stored.requestId;
        StoredAtomicRequest storage reqRecord = requests[requestId];
        uint256 supportRev = stored.supportRevision;
        uint16 mask = stored.witnessPoolMask;
        IAVARequestPolicy.Witness[] memory witness;
        if (mask != 0) {
            witness = AVADecisionWitnessValidation.reconstructWitness(
                GOVERNANCE_KERNEL,
                supportRevisions[requestId][supportRev].pool,
                reqRecord.requestHash,
                reqRecord.responseClass,
                reqRecord.burdenHash,
                mask
            );
        } else {
            witness = new IAVARequestPolicy.Witness[](0);
        }
        uint8 flags = stored.flags;
        return DecisionRecord({
            id: id,
            requestId: requestId,
            option: _decisionOption(stored),
            actor: stored.actor,
            roleKey: (flags & FLAG_ROLE_EQ_CREATOR) != 0 ? reqRecord.creatorRoleKey : stored.roleKey,
            authorityId: (flags & FLAG_AUTH_EQ_CREATOR) != 0 ? reqRecord.creatorAuthorityId : stored.authorityId,
            evaluatedAt: stored.evaluatedAt,
            reasonHash: stored.reasonHash,
            previousDecisionId: stored.previousDecisionId,
            supportRevision: supportRev,
            witnessHash: mask == 0 ? EMPTY_WITNESS_HASH : stored.witnessHash,
            witness: witness,
            executionRequestId: stored.executionRequestId
        });
    }

    function getEligibleWitnesses(uint256 id) external view returns (IAVARequestPolicy.Witness[] memory) {
        StoredAtomicRequest storage record = _request(id);
        AVADecisionWitnessValidation.PackedPool storage pool = supportRevisions[id][record.supportRevision].pool;
        if (pool.entries.length == 0) return new IAVARequestPolicy.Witness[](0);
        return AVADecisionWitnessValidation.resolveEligible(_registryRefs(address(0)), _requestInput(record), pool);
    }

    function getAdmissibleDecisions(uint256 id, address actor, bytes32 roleKey, bytes32 authorityId)
        public
        view
        returns (IAVADecisionPolicy.Option[] memory admissible)
    {
        (Evaluation memory evaluation,) = _evaluate(
            id, _request(id), IAVADecisionPolicy.Actor(actor, roleKey, authorityId, uint64(block.timestamp))
        );
        return evaluation.admissible;
    }

    /// @dev Use the witnesses selected in this evaluation. A second pass could select a different set.
    function _evaluate(
        uint256 requestId,
        StoredAtomicRequest storage record,
        IAVADecisionPolicy.Actor memory decisionActor
    ) private view returns (Evaluation memory evaluation, IAVADecisionPolicy policy) {
        bytes32 selectedKey;
        if (msg.sig == this.choose.selector) {
            // ABI head-offset coupling: choose(uint256 requestId, bytes32 optionKey, ...)
            // places requestId at 0x04 and optionKey at 0x24.
            assembly ("memory-safe") {
                selectedKey := calldataload(0x24)
            }
        }
        IAVADecisionPolicy.Request memory req = _requestInput(record);
        address evPolicy;
        (policy, evPolicy,) = _policyModules(req, false);
        IAVADecisionPolicy.Process memory proc = _process(requestId, record);
        (evaluation.admissible, evaluation.selectedWitness, evaluation.selectedWitnessPoolMask) =
            AVADecisionWitnessValidation.evaluate(
                AVADecisionWitnessValidation.EvaluateParams({
                    refs: _registryRefs(evPolicy),
                    authorityMatrix: AUTHORITY_MATRIX,
                    requestAllocation: REQUEST_ALLOCATION,
                    policy: policy,
                    request: req,
                    process: proc,
                    decisionActor: decisionActor,
                    maxOptions: MAX_OPTIONS,
                    selectedKey: selectedKey,
                    requestOpen: !proc.closed && block.timestamp < req.validUntil,
                    paused: proc.paused
                }),
                supportRevisions[requestId][proc.supportRevision].pool
            );
    }

    function choose(
        uint256 requestId,
        bytes32 optionKey,
        uint256 executionRequestId,
        uint256 expectedPreviousDecisionId,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 reasonHash
    ) external returns (uint256 id) {
        StoredAtomicRequest storage record = _request(requestId);
        if (optionKey == bytes32(0) || record.lastDecisionId != expectedPreviousDecisionId || reasonHash == bytes32(0)) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        (Evaluation memory evaluation, IAVADecisionPolicy policy) = _evaluate(
            requestId, record, IAVADecisionPolicy.Actor(msg.sender, roleKey, authorityId, uint64(block.timestamp))
        );
        IAVADecisionPolicy.Option[] memory admissible = evaluation.admissible;
        if (admissible.length == 0) revert AVACoreTypes.InvalidState(requestId);
        IAVADecisionPolicy.Option memory option = admissible[0];
        IAVARequestPolicy.Witness[] memory witness = evaluation.selectedWitness;
        if (option.kind == IAVADecisionPolicy.Kind.Substantive) {
            if (executionRequestId == 0) revert AVACoreTypes.EmptyValue();
            _requireExecutionRequest(requestId, record, option, executionRequestId, witness);
        } else if (executionRequestId != 0) {
            revert AVACoreTypes.InvalidState(executionRequestId);
        }
        uint16 witnessPoolMask = evaluation.selectedWitnessPoolMask;
        bytes32 selectedWitnessHash = witnessPoolMask == 0 ? EMPTY_WITNESS_HASH : _witnessHash(witness);
        id = _recordDecision(
            record,
            RecordDecisionArgs({
                requestId: requestId,
                option: option,
                actor: msg.sender,
                roleKey: roleKey,
                authorityId: authorityId,
                reasonHash: reasonHash,
                witnessHash: selectedWitnessHash,
                witnessPoolMask: witnessPoolMask,
                executionRequestId: executionRequestId
            })
        );
        if (option.kind == IAVADecisionPolicy.Kind.Substantive) {
            record.allocationDecisionId = uint64(id);
            // Only the approval callback for this decision may reuse its evaluation.
            // Clear the proof on return so a later call in the same transaction starts fresh.
            bytes32 proofSlot = ACTIVE_CHOOSE_PROOF_SLOT;
            bytes32 ctxSlot = ACTIVE_CHOOSE_CONTEXT_SLOT;
            bytes32 proofHash = _chooseProofHash(
                requestId, id, executionRequestId, selectedWitnessHash, msg.sender, roleKey, authorityId
            );
            uint256 activeContext = uint256(uint160(address(policy))) | (requestId << 160);
            assembly ("memory-safe") {
                tstore(proofSlot, proofHash)
                tstore(ctxSlot, activeContext)
            }
            AVARequestAllocation(REQUEST_ALLOCATION)
                .approveFromDecision(executionRequestId, roleKey, authorityId, msg.sender);
            assembly ("memory-safe") {
                tstore(proofSlot, 0)
            }
        }
    }

    function isProcedureCurrent(uint256 decisionId) external view returns (bool) {
        StoredDecisionRecord storage target = _decision(decisionId);
        return target.optionKind != IAVADecisionPolicy.Kind.Substantive
            && requests[target.requestId].lastDecisionId == decisionId && procedureDisposition[decisionId] == 0;
    }

    /// @notice Apply the withdrawal approved by the active Core review of this procedural decision.
    function applyCorrectionReviewWithdrawal(uint256 decisionId, uint256 reviewId) external {
        StoredDecisionRecord storage target = _decision(decisionId);
        StoredAtomicRequest storage record = _request(target.requestId);
        uint256 packageId = record.packageId;
        PackageScope storage scope = packageScopes[packageId];
        CORRECTIONS.requireActiveProcedureWithdrawal(
            reviewId, msg.sender, decisionId, scope.appId, scope.workflowKey, packageId
        );
        _withdrawProcedure(decisionId, target, record, reviewId);
        constitutionalReviewIdByDecision[decisionId] = reviewId;
    }

    /// @notice Only the review module bound to the original package can apply the correction.
    function applyProcedureReview(ProcedureApplication calldata input) external returns (uint256 replacementId) {
        StoredDecisionRecord storage target = _decision(input.decisionId);
        uint256 requestId = target.requestId;
        StoredAtomicRequest storage record = _request(requestId);
        uint256 packageId = record.packageId;
        bool isReplaced = input.outcome == IAVAProcedurePolicy.Outcome.Replaced;
        PackageScope storage scope = packageScopes[packageId];
        bytes32 appId = scope.appId;
        bytes32 workflowKey = scope.workflowKey;
        address reviewModule;
        address decisionPolicy = address(0);
        bool scopeMismatch = false;
        if (isReplaced) {
            bytes32[] memory keys = new bytes32[](2);
            keys[0] = AVACapabilityKeys.PROCEDURE_REVIEW;
            keys[1] = AVACapabilityKeys.DECISION_SET;
            (AVACoreRulePackageRegistry.VerifiedPackageContext memory context, address[] memory modules) =
                RULE_PACKAGE_REGISTRY.getVerifiedModulesCompact(packageId, keys);
            reviewModule = modules[0];
            decisionPolicy = modules[1];
            scopeMismatch = context.appId != appId || context.workflowKey != workflowKey;
        } else {
            reviewModule = RULE_PACKAGE_REGISTRY.getOptionalModule(packageId, AVACapabilityKeys.PROCEDURE_REVIEW);
        }
        if (reviewModule == address(0) || msg.sender != reviewModule) {
            revert AVACoreTypes.NotAuthorised(msg.sender, ACTION_RESOLVE_PROCEDURE_CHALLENGE);
        }
        if (scopeMismatch) revert AVACoreTypes.InvalidState(packageId);
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            input.resolver, appId, input.roleKey, ACTION_RESOLVE_PROCEDURE_CHALLENGE, input.authorityId
        );
        if (
            record.lastDecisionId != input.expectedCurrentDecisionId || input.resolutionId == 0
                || input.reasonHash == bytes32(0)
                || (input.outcome != IAVAProcedurePolicy.Outcome.Withdrawn && !isReplaced)
        ) {
            revert AVACoreTypes.InvalidState(input.decisionId);
        }
        _withdrawProcedure(input.decisionId, target, record, input.resolutionId);
        if (!isReplaced) {
            if (input.replacementKey != bytes32(0)) revert AVACoreTypes.InvalidState(input.decisionId);
            return 0;
        }
        if (decisionPolicy == address(0)) revert AVACoreTypes.InvalidState(packageId);
        IAVADecisionPolicy.Request memory req = _requestInput(record);
        IAVADecisionPolicy.Option memory replacement = AVADecisionWitnessValidation.selectProcedureReplacement(
            AUTHORITY_MATRIX,
            IAVADecisionPolicy(decisionPolicy),
            req,
            _process(requestId, record),
            IAVADecisionPolicy.Actor(input.resolver, input.roleKey, input.authorityId, uint64(block.timestamp)),
            MAX_OPTIONS,
            input.replacementKey,
            input.decisionId
        );
        replacementId = _recordDecision(
            record,
            RecordDecisionArgs({
                requestId: requestId,
                option: replacement,
                actor: input.resolver,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                reasonHash: input.reasonHash,
                witnessHash: EMPTY_WITNESS_HASH,
                witnessPoolMask: 0,
                executionRequestId: 0
            })
        );
        procedureReviewIdByDecision[replacementId] = input.resolutionId;
    }

    function _recordDecision(StoredAtomicRequest storage record, RecordDecisionArgs memory args)
        private
        returns (uint256 id)
    {
        id = nextDecisionId++;
        uint256 requestId = args.requestId;
        uint256 prevDecisionId = record.lastDecisionId;
        uint256 supportRev = record.supportRevision;
        uint256 executionRequestId = args.executionRequestId;
        if (id > type(uint64).max || (requestId | prevDecisionId | supportRev | executionRequestId) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        IAVADecisionPolicy.Option memory option = args.option;
        StoredDecisionRecord storage decision = decisions[id];
        bool roleEqCreator = args.roleKey == record.creatorRoleKey;
        bool authEqCreator = args.authorityId == record.creatorAuthorityId;
        bool isProcedural = option.kind != IAVADecisionPolicy.Kind.Substantive;
        uint8 flags;
        if (roleEqCreator) flags |= FLAG_ROLE_EQ_CREATOR;
        if (authEqCreator) flags |= FLAG_AUTH_EQ_CREATOR;
        if (isProcedural) {
            if (record.paused) flags |= FLAG_BEFORE_PAUSED;
            if (record.closed) flags |= FLAG_BEFORE_CLOSED;
        }
        uint256 slot0 = requestId | (prevDecisionId << 48) | (supportRev << 96) | (executionRequestId << 144)
            | (uint256(option.notBefore) << 192);
        uint256 slot1 = uint256(uint160(args.actor)) | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint8(option.kind)) << 224) | (uint256(args.witnessPoolMask) << 232) | (uint256(flags) << 248);
        assembly ("memory-safe") {
            let s := decision.slot
            sstore(s, slot0)
            sstore(add(s, 1), slot1)
        }
        decision.optionKey = option.key;
        if (isProcedural) decision.optionActionKey = option.actionKey;
        decision.optionParametersHash = option.parametersHash;
        if (option.conditionsHash != bytes32(0)) decision.optionConditionsHash = option.conditionsHash;
        if (!roleEqCreator) decision.roleKey = args.roleKey;
        if (!authEqCreator) decision.authorityId = args.authorityId;
        decision.reasonHash = args.reasonHash;
        if (args.witnessPoolMask != 0) decision.witnessHash = args.witnessHash;
        record.lastDecisionId = uint64(id);
        if (isProcedural) {
            _applyProcedure(record, option.kind);
        }
        emit DecisionChosen(id, requestId, option.key);
    }

    function _withdrawProcedure(
        uint256 decisionId,
        StoredDecisionRecord storage target,
        StoredAtomicRequest storage record,
        uint256 dispositionId
    ) private {
        if (
            target.optionKind == IAVADecisionPolicy.Kind.Substantive || record.lastDecisionId != decisionId
                || procedureDisposition[decisionId] != 0
        ) revert AVACoreTypes.InvalidState(decisionId);
        uint8 flags = target.flags;
        record.paused = (flags & FLAG_BEFORE_PAUSED) != 0;
        record.closed = (flags & FLAG_BEFORE_CLOSED) != 0;
        procedureDisposition[decisionId] = dispositionId;
    }

    function _applyProcedure(StoredAtomicRequest storage record, IAVADecisionPolicy.Kind kind) private {
        if (kind == IAVADecisionPolicy.Kind.Close) record.closed = true;
        else if (kind == IAVADecisionPolicy.Kind.Resume) record.paused = false;
        else record.paused = true;
    }

    function validateExecutionSupport(
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.Witness[] calldata witness
    ) external view override {
        (uint256 requestId, StoredAtomicRequest storage record,) =
            _executionAtomicRequest(context, witness.length, 0, address(0), address(0));
        IAVADecisionPolicy.Request memory req = _requestInput(record);
        (IAVADecisionPolicy policy, address evPolicy,) = _policyModules(req, false);
        AVADecisionWitnessValidation.validateExecutionSupport(
            _registryRefs(evPolicy),
            requestId,
            policy,
            req,
            supportRevisions[requestId][record.supportRevision].pool,
            MAX_OPTIONS,
            context.parametersHash,
            _witnessHashCalldata(witness),
            witness.length
        );
    }

    function validateExecutionDecision(
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.DecisionContext calldata actor
    ) external view override {
        actor;
        IAVARequestPolicy.Witness[] memory witness =
            AVADecisionWitnessValidation.resolveExecutionWitness(REQUEST_SUPPORT, context);
        _validateExecutionDecision(witness.length, _witnessHash(witness));
    }

    /// @notice The allocation policy supplies witnesses already resolved by AVARequestSupport.
    function validateResolvedExecutionDecision(
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.Witness[] calldata witness,
        IAVARequestPolicy.DecisionContext calldata actor
    ) external view override {
        context;
        actor;
        _validateExecutionDecision(witness.length, _witnessHashCalldata(witness));
    }

    /// @notice Only AVARequestSupport may pass its verified witnesses directly.
    function validateSupportResolvedExecutionDecision(
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.Witness[] calldata witness,
        IAVARequestPolicy.DecisionContext calldata actor
    ) external view {
        context;
        actor;
        if (msg.sender != REQUEST_SUPPORT) {
            revert AVACoreTypes.NotAuthorised(msg.sender, AVACoreTypes.ACTION_RECORD_ALLOCATION);
        }
        _validateExecutionDecision(witness.length, _witnessHashCalldata(witness));
    }

    function _validateExecutionDecision(uint256 witnessLen, bytes32 witnessHash) private view {
        IAVARequestPolicy.RequestContext calldata context;
        IAVARequestPolicy.DecisionContext calldata actor;
        IAVARequestPolicy.Witness[] calldata preverifiedWitness;
        bytes4 sig = msg.sig;
        bool isDirect = sig == this.validateSupportResolvedExecutionDecision.selector;
        bool isLegacy = sig == this.validateExecutionDecision.selector;
        // ABI head-offset coupling: RequestContext is a static 13-word (0x1a0 B) struct at 0x04.
        // validateExecutionDecision(RequestContext, DecisionContext) puts actor at 0x1a4;
        // witness-taking entry points put Witness[] offset at 0x1a4 and actor at 0x1c4.
        assembly ("memory-safe") {
            context := 0x04
            actor := 0x1c4
            if isLegacy { actor := 0x1a4 }
            preverifiedWitness.offset := 0
            preverifiedWitness.length := 0
            if isDirect {
                let wPtr := add(0x04, calldataload(0x1a4))
                preverifiedWitness.length := calldataload(wPtr)
                preverifiedWitness.offset := add(wPtr, 0x20)
            }
        }
        // The direct callback has already checked live witnesses. Reuse the choice only
        // if the request, actor and selected witnesses match the call still on the stack.
        if (preverifiedWitness.length != 0) {
            bytes32 activeProof = _activeChooseProof();
            if (activeProof != bytes32(0)) {
                (uint256 activeRequestId, address activePolicy) = _loadActiveChooseContext();
                StoredAtomicRequest storage fastRecord = requests[activeRequestId];
                if (
                    context.requestAllocation == REQUEST_ALLOCATION && !context.exactCommitment
                        && fastRecord.creator != address(0) && _matchesContext(fastRecord, context)
                ) {
                    uint256 fastAllocId = fastRecord.allocationDecisionId;
                    StoredDecisionRecord storage fastSelected = decisions[fastAllocId];
                    if (
                        _matchesSelected(fastRecord, fastSelected, context, actor, witnessHash)
                            && _tryActiveChooseFastPath(
                                activeProof,
                                activeRequestId,
                                fastRecord,
                                fastAllocId,
                                fastSelected,
                                activePolicy,
                                context.requestId,
                                witnessHash,
                                actor
                            )
                    ) return;
                }
            }
        }
        IAVADecisionPolicy preverifiedPolicy;
        address evPolicy;
        address approvalPolicy;
        uint256 requestId;
        StoredAtomicRequest storage record;
        address allocator;
        {
            uint256 preRequestId;
            address preCreator;
            address preAllocator;
            if (msg.sig == this.validateResolvedExecutionDecision.selector) {
                (preverifiedPolicy, evPolicy, approvalPolicy, preRequestId, preCreator, preAllocator) =
                    AVADecisionWitnessValidation.requireResolvedCallback(
                        RULE_PACKAGE_REGISTRY, REQUEST_ALLOCATION, REQUEST_SUPPORT, context
                    );
            }
            (requestId, record, allocator) =
                _executionAtomicRequest(context, witnessLen, preRequestId, preCreator, preAllocator);
        }
        uint256 allocationDecisionId = record.allocationDecisionId;
        StoredDecisionRecord storage selected = decisions[allocationDecisionId];
        if (!_matchesSelected(record, selected, context, actor, witnessHash)) {
            revert AVACoreTypes.InvalidState(context.requestId);
        }
        if (!isDirect && allocator == address(0)) {
            bytes32 activeProof = _activeChooseProof();
            if (activeProof != bytes32(0)) {
                (uint256 activeRequestId, address activePolicy) = _loadActiveChooseContext();
                if (
                    activeRequestId == requestId
                        && _tryActiveChooseFastPath(
                            activeProof,
                            requestId,
                            record,
                            allocationDecisionId,
                            selected,
                            activePolicy,
                            context.requestId,
                            witnessHash,
                            actor
                        )
                ) return;
            }
        }
        IAVADecisionPolicy.Request memory req = _requestInput(record);
        IAVADecisionPolicy policy = preverifiedPolicy;
        bool supportPreverified = preverifiedWitness.length != 0;
        if (address(policy) == address(0)) {
            (policy, evPolicy, approvalPolicy) = _policyModules(req, allocator != address(0) && !supportPreverified);
        }
        IAVADecisionPolicy.Option memory selectedOption = _decisionOption(selected);
        IAVADecisionPolicy.Process memory proc = _process(requestId, record);
        AVADecisionWitnessValidation.ValidateSelectedParams memory params;
        params.refs = _registryRefs(evPolicy);
        params.authorityMatrix = AUTHORITY_MATRIX;
        params.policy = policy;
        params.request = req;
        params.process = proc;
        params.decisionActor = IAVADecisionPolicy.Actor(
            actor.actor, actor.roleKey, actor.authorityId, uint64(block.timestamp)
        );
        params.maxOptions = MAX_OPTIONS;
        params.selectedOption = selectedOption;
        params.expectedWitnessHash = witnessHash;
        params.executionApprovalPolicy = allocator != address(0) ? approvalPolicy : address(0);
        params.supportPreverified = supportPreverified;
        AVADecisionWitnessValidation.validateSelectedDecision(
            params,
            context,
            supportRevisions[requestId][proc.supportRevision].pool,
            preverifiedWitness
        );
        if (allocator != address(0) && block.timestamp < selectedOption.notBefore) {
            revert AVACoreTypes.InvalidState(context.requestId);
        }
    }

    function _matchesContext(StoredAtomicRequest storage record, IAVARequestPolicy.RequestContext calldata context)
        private
        view
        returns (bool)
    {
        uint256 packageId = record.packageId;
        if (context.packageId != packageId) return false;
        PackageScope storage scope = packageScopes[packageId];
        return context.appId == scope.appId && context.workflowKey == scope.workflowKey
            && context.executor == record.executor
            && context.responseClass == record.responseClass && context.burdenHash == record.burdenHash
            && context.validUntil == record.validUntil && block.timestamp < context.validUntil;
    }

    function _matchesSelected(
        StoredAtomicRequest storage record,
        StoredDecisionRecord storage selected,
        IAVARequestPolicy.RequestContext calldata context,
        IAVARequestPolicy.DecisionContext calldata actor,
        bytes32 witnessHash
    ) private view returns (bool) {
        uint8 selectedFlags = selected.flags;
        bytes32 selectedRoleKey =
            (selectedFlags & FLAG_ROLE_EQ_CREATOR) != 0 ? record.creatorRoleKey : selected.roleKey;
        bytes32 selectedAuthorityId =
            (selectedFlags & FLAG_AUTH_EQ_CREATOR) != 0 ? record.creatorAuthorityId : selected.authorityId;
        bytes32 selectedWitnessHash = selected.witnessPoolMask == 0 ? EMPTY_WITNESS_HASH : selected.witnessHash;
        return selected.actor != address(0) && selected.executionRequestId == context.requestId && !record.paused
            && !record.closed && selected.actor == actor.actor && selectedRoleKey == actor.roleKey
            && selectedAuthorityId == actor.authorityId && actor.evaluatedAt == block.timestamp
            && selected.optionParametersHash == context.parametersHash && selectedWitnessHash == witnessHash;
    }

    function _requireFastPathAllowed(
        uint256 requestId,
        StoredAtomicRequest storage record,
        StoredDecisionRecord storage selected,
        address activePolicy,
        IAVARequestPolicy.DecisionContext calldata actor,
        uint256 executionRequestId
    ) private view {
        if (
            !IAVADecisionPolicy(activePolicy).allocationAllowed(
                _requestInput(record),
                _process(requestId, record),
                IAVADecisionPolicy.Actor(actor.actor, actor.roleKey, actor.authorityId, uint64(block.timestamp)),
                _decisionOption(selected)
            )
        ) revert AVACoreTypes.InvalidState(executionRequestId);
    }

    function _chooseProofHash(
        uint256 requestId,
        uint256 decisionId,
        uint256 executionRequestId,
        bytes32 witnessHash,
        address actor,
        bytes32 roleKey,
        bytes32 authorityId
    ) private view returns (bytes32 h) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, requestId)
            mstore(add(ptr, 0x20), decisionId)
            mstore(add(ptr, 0x40), executionRequestId)
            mstore(add(ptr, 0x60), witnessHash)
            mstore(add(ptr, 0x80), actor)
            mstore(add(ptr, 0xa0), roleKey)
            mstore(add(ptr, 0xc0), authorityId)
            mstore(add(ptr, 0xe0), timestamp())
            h := keccak256(ptr, 0x100)
        }
    }

    function _witnessHash(IAVARequestPolicy.Witness[] memory witness) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let len := mload(witness)
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), len)
            let dst := add(ptr, 0x40)
            let src := add(witness, 0x20)
            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                let w := mload(add(src, shl(5, i)))
                mcopy(dst, w, 0xe0)
                mcopy(add(dst, 0xe0), mload(add(w, 0xe0)), 0x60)
                dst := add(dst, 0x140)
            }
            h := keccak256(ptr, sub(dst, ptr))
        }
    }

    function _witnessHashCalldata(IAVARequestPolicy.Witness[] calldata witness) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let len := witness.length
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), len)
            let byteLen := mul(len, 0x140)
            calldatacopy(add(ptr, 0x40), witness.offset, byteLen)
            h := keccak256(ptr, add(0x40, byteLen))
        }
    }

    function _storeSupport(
        uint256 requestId,
        StoredAtomicRequest storage record,
        IAVADecisionPolicy.Request memory req,
        address evPolicy,
        IAVARequestPolicy.WitnessInput[] calldata pool,
        bytes32 roleKey,
        bytes32 authorityId
    ) private {
        uint256 poolLen = pool.length;
        if (poolLen > MAX_POOL) revert AVACoreTypes.EmptyValue();
        uint256 prevRevision = record.supportRevision;
        bytes32 previousHash = prevRevision == 0 ? bytes32(0) : supportRevisions[requestId][prevRevision].revisionHash;
        uint256 revision = prevRevision + 1;
        if (revision > type(uint64).max) revert AVACoreTypes.InvalidState(requestId);
        record.supportRevision = uint64(revision);
        StoredSupportRevision storage stored = supportRevisions[requestId][revision];
        if (poolLen != 0) {
            AVADecisionWitnessValidation.admitAndStorePool(_registryRefs(evPolicy), req, stored.pool, pool);
        }
        bytes32 domain = SUPPORT_REVISION_DOMAIN;
        bytes32 revisionHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let dataBytes := mul(poolLen, 0xa0)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), address())
            mstore(add(ptr, 0x60), requestId)
            mstore(add(ptr, 0x80), revision)
            mstore(add(ptr, 0xa0), previousHash)
            mstore(add(ptr, 0xc0), 0xe0)
            mstore(add(ptr, 0xe0), poolLen)
            calldatacopy(add(ptr, 0x100), pool.offset, dataBytes)
            revisionHash := keccak256(ptr, add(0x100, dataBytes))
        }
        stored.revisionHash = revisionHash;
        if (revision != 1) {
            bool roleEqCreator = roleKey == record.creatorRoleKey;
            bool authEqCreator = authorityId == record.creatorAuthorityId;
            uint8 flags;
            if (roleEqCreator) flags |= FLAG_ROLE_EQ_CREATOR;
            if (authEqCreator) flags |= FLAG_AUTH_EQ_CREATOR;
            uint256 slot1 =
                uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160) | (uint256(flags) << 224);
            assembly ("memory-safe") {
                sstore(add(stored.slot, 1), slot1)
            }
            if (!roleEqCreator) stored.roleKey = roleKey;
            if (!authEqCreator) stored.authorityId = authorityId;
        }
        emit SupportUpdated(requestId, revision, revisionHash);
    }

    function _activePolicy(IAVADecisionPolicy.Request calldata request) private view returns (address evPolicy) {
        bytes32[] memory keys = new bytes32[](2);
        keys[0] = AVACapabilityKeys.DECISION_SET;
        keys[1] = AVACapabilityKeys.EVIDENCE_POLICY;
        (, address[] memory modules) = RULE_PACKAGE_REGISTRY.getActiveVerifiedModulesCompact(
            request.appId, request.workflowKey, request.packageId, keys
        );
        if (modules[0] == address(0)) {
            revert AVACoreTypes.InvalidState(request.packageId);
        }
        evPolicy = modules[1];
    }

    function _policyModules(IAVADecisionPolicy.Request memory request, bool includeApproval)
        private
        view
        returns (IAVADecisionPolicy policy, address evPolicy, address approvalPolicy)
    {
        bytes32[] memory keys = new bytes32[](includeApproval ? 3 : 2);
        keys[0] = AVACapabilityKeys.DECISION_SET;
        keys[1] = AVACapabilityKeys.EVIDENCE_POLICY;
        if (includeApproval) keys[2] = AVAExecutionApproval.CAPABILITY;
        address[] memory modules = _verifiedModules(request, keys);
        policy = IAVADecisionPolicy(modules[0]);
        evPolicy = modules[1];
        if (includeApproval) approvalPolicy = modules[2];
    }

    function _verifiedModules(IAVADecisionPolicy.Request memory request, bytes32[] memory keys)
        private
        view
        returns (address[] memory modules)
    {
        AVACoreRulePackageRegistry.VerifiedPackageContext memory context;
        (context, modules) = RULE_PACKAGE_REGISTRY.getVerifiedModulesCompact(request.packageId, keys);
        if (context.appId != request.appId || context.workflowKey != request.workflowKey || modules[0] == address(0)) {
            revert AVACoreTypes.InvalidState(request.packageId);
        }
    }

    function _registryRefs(address evPolicy) private view returns (AVADecisionWitnessValidation.RegistryRefs memory) {
        return AVADecisionWitnessValidation.RegistryRefs({
            kernel: GOVERNANCE_KERNEL,
            rulePackages: RULE_PACKAGE_REGISTRY,
            identityRegistry: IDENTITY_REGISTRY,
            evidenceRegistry: EVIDENCE_REGISTRY,
            dependencies: DEPENDENCIES,
            requestEvPolicy: evPolicy
        });
    }

    function _process(uint256 requestId, StoredAtomicRequest storage record)
        private
        view
        returns (IAVADecisionPolicy.Process memory)
    {
        uint256 allocId = record.allocationDecisionId;
        return IAVADecisionPolicy.Process(
            requestId,
            record.lastDecisionId,
            allocId,
            allocId == 0 ? 0 : decisions[allocId].executionRequestId,
            record.supportRevision,
            record.paused,
            record.closed
        );
    }

    function _requireExecutionRequest(
        uint256 requestId,
        StoredAtomicRequest storage record,
        IAVADecisionPolicy.Option memory option,
        uint256 executionId,
        IAVARequestPolicy.Witness[] memory selected
    ) private view {
        AVADecisionWitnessValidation.requireExecutionRequest(
            REQUEST_ALLOCATION,
            REQUEST_SUPPORT,
            requestId,
            _requestInput(record),
            record.creator,
            option.parametersHash,
            executionId,
            selected
        );
    }

    function _activeChooseProof() private view returns (bytes32 activeProof) {
        bytes32 proofSlot = ACTIVE_CHOOSE_PROOF_SLOT;
        assembly ("memory-safe") {
            activeProof := tload(proofSlot)
        }
    }

    function _loadActiveChooseContext() private view returns (uint256 activeRequestId, address activePolicy) {
        bytes32 ctxSlot = ACTIVE_CHOOSE_CONTEXT_SLOT;
        uint256 word;
        assembly ("memory-safe") {
            word := tload(ctxSlot)
        }
        activePolicy = address(uint160(word));
        activeRequestId = word >> 160;
    }

    function _tryActiveChooseFastPath(
        bytes32 activeProof,
        uint256 requestId,
        StoredAtomicRequest storage record,
        uint256 allocationDecisionId,
        StoredDecisionRecord storage selected,
        address activePolicy,
        uint256 executionRequestId,
        bytes32 witnessHash,
        IAVARequestPolicy.DecisionContext calldata actor
    ) private view returns (bool) {
        if (
            activeProof
                != _chooseProofHash(
                    requestId,
                    allocationDecisionId,
                    executionRequestId,
                    witnessHash,
                    actor.actor,
                    actor.roleKey,
                    actor.authorityId
                )
        ) return false;
        _requireFastPathAllowed(requestId, record, selected, activePolicy, actor, executionRequestId);
        return true;
    }

    function _executionAtomicRequest(
        IAVARequestPolicy.RequestContext calldata context,
        uint256 witnessLen,
        uint256 preRequestId,
        address preCreator,
        address preAllocator
    ) private view returns (uint256 requestId, StoredAtomicRequest storage record, address allocator) {
        if (context.requestAllocation != REQUEST_ALLOCATION || context.exactCommitment || witnessLen == 0) {
            revert AVACoreTypes.InvalidState(context.requestId);
        }
        address execCreator = preCreator;
        if (execCreator == address(0)) {
            (requestId, execCreator, allocator) =
                AVADecisionWitnessValidation.executionRequestMeta(REQUEST_ALLOCATION, context.requestId);
        } else {
            requestId = preRequestId;
            allocator = preAllocator;
        }
        record = _request(requestId);
        if (execCreator != record.creator || !_matchesContext(record, context)) {
            revert AVACoreTypes.InvalidState(context.requestId);
        }
    }

    function _requestInput(StoredAtomicRequest storage record)
        private
        view
        returns (IAVADecisionPolicy.Request memory)
    {
        uint256 packageId = record.packageId;
        PackageScope storage scope = packageScopes[packageId];
        return IAVADecisionPolicy.Request({
            appId: scope.appId,
            workflowKey: scope.workflowKey,
            packageId: packageId,
            requestHash: record.requestHash,
            executor: record.executor,
            responseClass: record.responseClass,
            burdenHash: record.burdenHash,
            validUntil: record.validUntil
        });
    }

    function _decisionOption(StoredDecisionRecord storage stored)
        private
        view
        returns (IAVADecisionPolicy.Option memory)
    {
        IAVADecisionPolicy.Kind kind = stored.optionKind;
        return IAVADecisionPolicy.Option({
            key: stored.optionKey,
            kind: kind,
            actionKey: kind == IAVADecisionPolicy.Kind.Substantive
                ? AVACoreTypes.ACTION_RECORD_ALLOCATION
                : stored.optionActionKey,
            parametersHash: stored.optionParametersHash,
            notBefore: stored.optionNotBefore,
            conditionsHash: stored.optionConditionsHash
        });
    }

    function _decision(uint256 id) private view returns (StoredDecisionRecord storage record) {
        record = decisions[id];
        if (record.actor == address(0)) revert AVACoreTypes.UnknownReference(id);
    }

    function _request(uint256 id) private view returns (StoredAtomicRequest storage record) {
        record = requests[id];
        if (record.creator == address(0)) revert AVACoreTypes.UnknownReference(id);
    }

    function _requestHashKey(bytes32 appId, bytes32 workflowKey, bytes32 requestHash)
        private
        pure
        returns (bytes32 hash)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, appId)
            mstore(add(ptr, 32), workflowKey)
            mstore(add(ptr, 64), requestHash)
            hash := keccak256(ptr, 96)
        }
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }
}
