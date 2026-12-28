// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {IAVARequestPolicy} from "../../core/interfaces/IAVARequestPolicy.sol";
import {IAVACorrectionReview} from "../../core/interfaces/IAVACorrectionReview.sol";
import {AVARequestSupport, IAVARequestCorrectionTarget} from "./AVARequestSupport.sol";
import {AVAExecutionLifecycle} from "./AVAExecutionLifecycle.sol";
import {AVARequestSupportDeployment} from "./AVARequestSupportDeployment.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";

library AVARequestCorrectionActions {
    bytes32 internal constant FILE = AVACoreTypes.ACTION_FILE_REQUEST_CHALLENGE;
    bytes32 internal constant RESOLVE = AVACoreTypes.ACTION_RESOLVE_REQUEST_CHALLENGE;
    bytes32 internal constant AUTHORISE_REMEDY = AVACoreTypes.ACTION_AUTHORISE_REQUEST_REMEDY;
}

interface IAVACompensationAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
    function transferFrom(address sender, address recipient, uint256 amount) external returns (bool);
}

/// @notice Approve a request against one exact commitment or a set of scoped witnesses.
contract AVARequestAllocation {
    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    AVAAuthorityMatrix public immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry public immutable IDENTITY_REGISTRY;
    AVACoreRulePackageRegistry public immutable RULE_PACKAGE_REGISTRY;
    AVAEvidenceRegistry public immutable EVIDENCE_REGISTRY;
    IAVACorrectionReview private immutable CORRECTIONS;
    bytes32 public constant ACTION_CREATE_REQUEST = keccak256("ava.extension.request.create.v1");
    bytes32 public constant ACTION_FILE_REQUEST_CHALLENGE = AVARequestCorrectionActions.FILE;
    bytes32 public constant ACTION_RESOLVE_REQUEST_CHALLENGE = AVARequestCorrectionActions.RESOLVE;
    bytes32 public constant ACTION_AUTHORISE_REMEDY = AVARequestCorrectionActions.AUTHORISE_REMEDY;
    bytes32 public constant ACTION_AUTHORISE_RECOVERY = AVACoreTypes.ACTION_AUTHORISE_REQUEST_RECOVERY;
    uint256 public constant MAX_SUPPORT_WITNESSES = 16;
    uint256 public constant REQUEST_POLICY_INTERFACE_VERSION = 1;
    uint256 public constant EXECUTION_APPROVAL_INTERFACE_VERSION = 1;

    enum ChallengeTarget {
        Allocation,
        Effect
    }
    enum ResolutionOutcome {
        None,
        Rejected,
        Withdrawn,
        Residual,
        Compensate,
        EvidenceUnavailable,
        AlreadyWithdrawn,
        ReviewedResidual
    }

    struct RemedyTerms {
        address asset;
        address recipient;
        uint256 amount;
    }

    struct ResolutionInput {
        uint256 challengeId;
        uint256 expectedPreviousResolutionId;
        bytes32 roleKey;
        bytes32 authorityId;
        uint256 decisionEvidenceId;
        ResolutionOutcome outcome;
        bytes32 reasonHash;
        RemedyTerms remedy;
        IAVACorrectionReview.FindingInput finding;
    }

    struct RequestChallenge {
        uint256 id;
        uint256 requestId;
        ChallengeTarget target;
        bytes32 challengerSubjectId;
        uint256 evidenceId;
        uint256 decisionEvidenceId;
        ResolutionOutcome outcome;
        bytes32 reasonHash;
        bytes32 filingReasonHash;
        bytes32 resolutionHash;
        uint256 previousResolutionId;
        address filedBy;
        address resolvedBy;
        bytes32 resolverAuthorityId;
        uint64 filedAt;
        uint64 resolvedAt;
        bool consumedAtFiling;
        bool completedAtFiling;
        bytes32 effectHashAtFiling;
        uint256 sourceTransitionIdAtFiling;
        AVACoreTypes.RecognisedStateStatus sourceStatusAtFiling;
        bool consumedAtResolution;
        bool completedAtResolution;
        bytes32 effectHashAtResolution;
        uint256 sourceTransitionIdAtResolution;
        AVACoreTypes.RecognisedStateStatus sourceStatusAtResolution;
    }

    struct CompensationRecord {
        RemedyTerms terms;
        bool funded;
        bool paid;
        address funder;
        uint64 fundedAt;
        uint64 paidAt;
        bytes32 paymentHash;
    }

    struct RequestInput {
        uint256 recognisedStateId;
        address executor;
        bytes32 responseClass;
        bytes32 parametersHash;
        bytes32 burdenHash;
        uint64 validUntil;
    }

    struct RequestRecord {
        uint256 id;
        RequestInput input;
        uint256 recognisedStateTransitionId;
        uint256 supersedesRequestId;
        bytes32 appId;
        bytes32 workflowKey;
        uint256 packageId;
        bytes32 subjectId;
        uint256 evidenceReceiptId;
        address creator;
        bytes32 creatorRoleKey;
        bytes32 creatorAuthorityId;
        address allocator;
        bytes32 allocatorRoleKey;
        bytes32 allocatorAuthorityId;
        address triggeredBy;
        bool cancelled;
        bool consumed;
        bool completed;
        bytes32 effectHash;
        uint64 createdAt;
        uint64 approvedAt;
        uint64 consumedAt;
        uint64 completedAt;
    }

    uint8 private constant FLAG_SCOPED = 1 << 0;
    uint8 private constant FLAG_CANCELLED = 1 << 1;
    uint8 private constant FLAG_CONSUMED = 1 << 2;
    uint8 private constant FLAG_COMPLETED = 1 << 3;
    uint8 private constant FLAG_CREATOR_AUTH_EQ_SUBJ = 1 << 4;
    uint8 private constant FLAG_COMPLETED_AT_CONSUMED = 1 << 5;
    uint8 private constant FLAG_SPLIT_MODE = 1 << 6;

    struct PackageScope {
        bytes32 appId;
        bytes32 workflowKey;
        bytes32 firstResponseClass;
        bytes32 firstBurdenHash;
    }

    struct StoredRequestRecord {
        // getRequest and packed writes in _storeRequest/_approveFor/_consumeExecution depend on this slot/bit layout.
        uint64 recognisedStateId;
        uint64 recognisedStateTransitionId;
        uint64 packageId;
        uint64 evidenceReceiptId;
        address executor;
        uint64 validUntil;
        uint8 flags;
        bool sharedResponse;
        bool sharedBurden;
        address creator;
        uint64 createdAt;
        uint64 supersedesRequestId;
        uint64 decisionRequestId;
        uint64 completedAt;
        uint64 supersededByRequestId;
        uint64 withdrawalResolutionId;
        uint64 lastResolutionId;
        uint64 openChallengeCount;
        bytes32 responseClass;
        bytes32 parametersHash;
        bytes32 burdenHash;
        bytes32 subjectId;
        bytes32 creatorAuthorityId;
        bytes32 allocatorAuthorityId;
        bytes32 effectHash;
        address allocator;
        uint64 approvedAt;
        address triggeredBy;
        uint64 consumedAt;
    }

    struct StoredRequestChallenge {
        // getRequestChallenge and packed writes in fileRequestChallenge/_writeResolution depend on this slot/bit layout.
        uint48 requestId;
        uint48 evidenceId;
        uint48 sourceTransitionIdAtFiling;
        uint48 reviewCaseId;
        bool challengerEqualsSubject;
        address filedBy;
        uint64 filedAt;
        ChallengeTarget target;
        bool consumedAtFiling;
        bool completedAtFiling;
        AVACoreTypes.RecognisedStateStatus sourceStatusAtFiling;
        uint64 decisionEvidenceId;
        uint64 previousResolutionId;
        uint64 sourceTransitionIdAtResolution;
        address resolvedBy;
        uint64 resolvedAt;
        ResolutionOutcome outcome;
        bool consumedAtResolution;
        bool completedAtResolution;
        AVACoreTypes.RecognisedStateStatus sourceStatusAtResolution;
        bytes32 challengerSubjectId;
        bytes32 filingReasonHash;
        bytes32 reasonHash;
        bytes32 resolutionHash;
        bytes32 resolverAuthorityId;
    }

    struct StoredCompensationRecord {
        // getCompensation decodes this layout directly. Keep its offsets in sync with these fields.
        address asset;
        // Slot 1 packs recipient, paid and paidAt in that order.
        address recipient;
        bool paid;
        uint64 paidAt;
        uint256 amount;
        // Slot 3 packs funded before the funder address. Both timestamps start at bit 168.
        bool funded;
        address funder;
        uint64 fundedAt;
        bytes32 paymentHash;
    }

    mapping(uint256 => StoredRequestRecord) private requests;
    mapping(uint256 => PackageScope) private packageScopes;
    // Four neighbouring state IDs share one slot. _storeRequest bounds request IDs to uint64.
    mapping(uint256 => uint64[4]) private latestRequests;
    mapping(uint256 => bytes32) private scopedWitnessHashes;
    AVARequestSupport public immutable SUPPORT;
    AVAExecutionLifecycle public immutable EXECUTION;
    mapping(bytes32 => uint256) public supportedRequestIdByMeaning;
    mapping(bytes32 => uint256) public consumedRequestIdByMeaning;
    uint256 public nextRequestId = 1;
    mapping(uint256 => StoredRequestChallenge) private requestChallenges;
    mapping(bytes32 => bool) private filedIssues;
    uint256 public nextRequestChallengeId = 1;
    mapping(uint256 => StoredCompensationRecord) private compensations;
    uint256 private constant ESCROW_LOCK_SLOT = 1;
    // AVAIdentityRegistry never reassigns a subject ID. Share its role across requests,
    // but check permission at each action that requires current authority.
    mapping(bytes32 authorityId => bytes32 roleKey) private roleByAuthority;

    event RequestCreated(
        uint256 indexed requestId, uint256 indexed recognisedStateId, bytes32 indexed appId, address creator
    );
    event RequestApproved(uint256 indexed requestId, address indexed allocator, bytes32 authorityId);
    event RequestSupportBound(uint256 indexed requestId, bytes32 witnessHash, bool exactCommitment);
    event RequestConsumed(uint256 indexed requestId, address indexed executor, address indexed triggeredBy);
    event RequestCompleted(uint256 indexed requestId, bytes32 effectHash);
    event RequestCancelled(uint256 indexed requestId, address indexed actor);
    event RequestChallengeFiled(
        uint256 indexed challengeId, uint256 indexed requestId, ChallengeTarget target, address challenger
    );
    event RequestChallengeResolved(
        uint256 indexed challengeId, uint256 indexed requestId, ResolutionOutcome outcome, bytes32 resolutionHash
    );
    event CompensationFunded(uint256 indexed challengeId, address indexed funder, address asset, uint256 amount);
    event CompensationPaid(uint256 indexed challengeId, address indexed recipient, bytes32 paymentHash);

    modifier nonReentrantEscrow() {
        uint256 entered;
        assembly ("memory-safe") { entered := tload(ESCROW_LOCK_SLOT) }
        if (entered != 0) revert AVACoreTypes.InvalidState(0);
        assembly ("memory-safe") { tstore(ESCROW_LOCK_SLOT, 1) }
        _;
        assembly ("memory-safe") { tstore(ESCROW_LOCK_SLOT, 0) }
    }

    constructor(AVAGovernanceKernel kernel) {
        if (!AVACoreTypes.hasContractCode(address(kernel))) revert AVACoreTypes.EmptyValue();
        GOVERNANCE_KERNEL = kernel;
        AUTHORITY_MATRIX = kernel.AUTHORITY_MATRIX();
        IDENTITY_REGISTRY = kernel.IDENTITY_REGISTRY();
        RULE_PACKAGE_REGISTRY = kernel.RULE_PACKAGE_REGISTRY();
        EVIDENCE_REGISTRY = kernel.EVIDENCE_REGISTRY();
        CORRECTIONS = kernel.CORRECTIONS();
        EXECUTION = new AVAExecutionLifecycle();
        SUPPORT = AVARequestSupportDeployment.deploy(
            kernel,
            address(EXECUTION),
            AVARequestSupport.HostComponents({
                authority: AUTHORITY_MATRIX,
                identity: IDENTITY_REGISTRY,
                packages: RULE_PACKAGE_REGISTRY,
                evidence: EVIDENCE_REGISTRY,
                router: kernel.POLICY_ROUTER()
            })
        );
    }

    // Preserve the unnamed uint256 in the original mapping getters' ABI.
    function _lookupId() private pure returns (uint256 id) {
        assembly ("memory-safe") { id := calldataload(4) }
    }

    /// @notice Return the latest exact request for a state. Earlier requests remain readable by ID.
    function requestIdByRecognisedState(uint256) external view returns (uint256) {
        uint256 stateId = _lookupId();
        return latestRequests[stateId >> 2][stateId & 3];
    }

    /// @notice Open challenges are visible here. Filing alone does not suspend execution.
    function openChallengeCountByRequest(uint256) external view returns (uint256) {
        return requests[_lookupId()].openChallengeCount;
    }

    function scopedSupportByRequest(uint256) external view returns (bool) {
        return (requests[_lookupId()].flags & FLAG_SCOPED) != 0;
    }

    function decisionRequestIdByExecution(uint256) external view returns (uint256) {
        return requests[_lookupId()].decisionRequestId;
    }

    function supersededByRequest(uint256) external view returns (uint256) {
        return requests[_lookupId()].supersededByRequestId;
    }

    function lastResolutionIdByRequest(uint256) external view returns (uint256) {
        return requests[_lookupId()].lastResolutionId;
    }

    function withdrawalResolutionIdByRequest(uint256) external view returns (uint256) {
        return requests[_lookupId()].withdrawalResolutionId;
    }

    function correctionReviewCaseIdByChallenge(uint256) external view returns (uint256) {
        return requestChallenges[_lookupId()].reviewCaseId;
    }

    function supportWitnessHash(uint256) external view returns (bytes32) {
        return _supportWitnessHash(_lookupId());
    }

    function commitmentFor(
        bytes32 appId,
        address executor,
        bytes32 responseClass,
        bytes32 parametersHash,
        bytes32 burdenHash,
        uint64 validUntil
    ) public view returns (bytes32) {
        return AVAExtensionHelpers.requestCommitment(
            address(this), appId, executor, responseClass, parametersHash, burdenHash, validUntil
        );
    }

    function createRequest(RequestInput calldata input, bytes32 roleKey, bytes32 authorityId)
        external
        returns (uint256 id)
    {
        input;
        id = _createRequest(roleKey, authorityId);
        _requireOriginalSource(id);
    }

    /// @notice Create and approve as one actor. Each action checks its own role.
    function createAndApproveRequest(
        RequestInput calldata input,
        bytes32 creatorRole,
        bytes32 creatorAuthority,
        bytes32 allocatorRole,
        bytes32 allocatorAuthority
    ) external returns (uint256 id) {
        input;
        // _approveFor checks support for the new request before approving it.
        id = _createRequest(creatorRole, creatorAuthority);
        _approveFor(id, allocatorRole, allocatorAuthority, msg.sender);
    }

    /// @notice The authorised creator can select split execution before approval.
    function declareSplitMode(uint256 requestId, bytes32 configurationHash) external {
        StoredRequestRecord storage record = _request(requestId);
        if ((record.flags & FLAG_SPLIT_MODE) != 0 || record.creator != msg.sender || record.allocator != address(0)) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        (, address executor,, bytes32 parametersHash, uint8 flags) = _requireOpen(requestId, record);
        _requireCreatorAuthority(record, flags);
        EXECUTION.declareSplit(requestId, executor, parametersHash, configurationHash);
        record.flags = flags | FLAG_SPLIT_MODE;
    }

    function _createRequest(bytes32 roleKey, bytes32 authorityId)
        private
        returns (uint256 id)
    {
        RequestInput calldata input = _calldataRequestInput();
        AVAGovernanceKernel.RecognisedStateReference memory source = _source(input);
        AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, source.appId, roleKey, ACTION_CREATE_REQUEST, authorityId);
        bytes32 meaning = _meaningKey(source.appId, input.executor, input.responseClass, input.parametersHash);
        if (consumedRequestIdByMeaning[meaning] != 0) {
            revert AVACoreTypes.InvalidState(input.recognisedStateId);
        }
        uint64[4] storage latest = latestRequests[input.recognisedStateId >> 2];
        uint256 index = input.recognisedStateId & 3;
        uint256 previousId = latest[index];
        if (previousId != 0) {
            StoredRequestRecord storage previous = requests[previousId];
            // A consumed request stays final. For the same transition, a replacement requires
            // a recorded withdrawal of the earlier approval.
            if (
                (previous.flags & FLAG_CONSUMED) != 0
                    || (previous.recognisedStateTransitionId == source.lastTransitionId
                        && previous.withdrawalResolutionId == 0)
            ) {
                revert AVACoreTypes.InvalidState(input.recognisedStateId);
            }
        }
        id = _storeRequest(input, source, source.packageId, previousId, roleKey, authorityId);
        latest[index] = uint64(id);
        if (previousId != 0) requests[previousId].supersededByRequestId = uint64(id);
        bytes32 commitment = commitmentFor(
            source.appId, input.executor, input.responseClass, input.parametersHash, input.burdenHash, input.validUntil
        );
        emit RequestSupportBound(
            id,
            _exactWitnessHash(
                id, commitment, input.recognisedStateId, source.lastTransitionId, input.responseClass, input.burdenHash
            ),
            true
        );
        emit RequestCreated(id, input.recognisedStateId, source.appId, msg.sender);
    }

    /// @notice Commit the scope in the governed object's metadata before recognition.
    function recognitionScopeHash(IAVARequestPolicy.RecognitionScope memory scope) public pure returns (bytes32) {
        return AVAExtensionHelpers.recognitionScopeHash(scope);
    }

    /// @notice The policy evaluates the witnesses together. Their count alone cannot establish support.
    function createSupportedRequest(
        RequestInput calldata input,
        IAVARequestPolicy.WitnessInput[] calldata witness,
        bytes32 roleKey,
        bytes32 authorityId
    ) external returns (uint256 id) {
        input;
        id = _createSupportedRequest(witness, roleKey, authorityId);
    }

    struct ScopedRequestAuthorities {
        bytes32 creatorRole;
        bytes32 creatorAuthority;
        bytes32 allocatorRole;
        bytes32 allocatorAuthority;
    }

    /// @notice Create and approve a scoped request with separate role checks for the same caller.
    function createSupportedAndApproveRequest(
        RequestInput calldata input,
        IAVARequestPolicy.WitnessInput[] calldata witness,
        ScopedRequestAuthorities calldata authorities
    ) external returns (uint256 id) {
        input;
        id = _createSupportedRequest(witness, authorities.creatorRole, authorities.creatorAuthority);
        _approveFor(id, authorities.allocatorRole, authorities.allocatorAuthority, msg.sender);
    }

    /// @notice Bind the decision request before checking its supporting witnesses.
    function createDecisionRequest(
        uint256 decisionRequestId,
        RequestInput calldata input,
        IAVARequestPolicy.WitnessInput[] calldata witness,
        bytes32 roleKey,
        bytes32 authorityId
    ) external returns (uint256 id) {
        input;
        if (decisionRequestId == 0) revert AVACoreTypes.EmptyValue();
        id = _createSupportedRequest(witness, roleKey, authorityId);
    }

    /// @notice Ask the receiving package to evaluate support recorded under earlier rules.
    function createDecisionRequestForPackage(
        uint256 decisionRequestId,
        uint256 receivingPackageId,
        RequestInput calldata input,
        IAVARequestPolicy.WitnessInput[] calldata witness,
        bytes32 roleKey,
        bytes32 authorityId
    ) external returns (uint256 id) {
        input;
        if (decisionRequestId == 0 || receivingPackageId == 0) revert AVACoreTypes.EmptyValue();
        id = _createSupportedRequest(witness, roleKey, authorityId);
    }

    function _calldataRequestInput() private pure returns (RequestInput calldata input) {
        bytes4 sig = msg.sig;
        uint256 off = 0x04;
        // ABI head-offset coupling: RequestInput is a static 6-word struct.
        // createRequest/createAndApproveRequest/createSupported* place input at 0x04;
        // createDecisionRequest puts decisionRequestId at 0x04 and input at 0x24;
        // createDecisionRequestForPackage puts decisionRequestId at 0x04, receivingPackageId at 0x24, and input at 0x44.
        if (sig == this.createDecisionRequest.selector) off = 0x24;
        else if (sig == this.createDecisionRequestForPackage.selector) off = 0x44;
        assembly ("memory-safe") {
            input := off
        }
    }

    function _createSupportedRequest(
        IAVARequestPolicy.WitnessInput[] calldata witness,
        bytes32 roleKey,
        bytes32 authorityId
    ) private returns (uint256 id) {
        RequestInput calldata input = _calldataRequestInput();
        uint256 receivingPackageId;
        if (msg.sig == this.createDecisionRequestForPackage.selector) {
            assembly ("memory-safe") {
                receivingPackageId := calldataload(0x24)
            }
        }
        AVAGovernanceKernel.RecognisedStateReference memory source = _source(input);
        uint256 effectivePackageId = source.packageId;
        if (receivingPackageId != 0) {
            if (RULE_PACKAGE_REGISTRY.getActivePackageId(source.appId, source.workflowKey) != receivingPackageId) {
                revert AVACoreTypes.InvalidState(receivingPackageId);
            }
            effectivePackageId = receivingPackageId;
        }
        AUTHORITY_MATRIX.requireAuthorisedSubject(msg.sender, source.appId, roleKey, ACTION_CREATE_REQUEST, authorityId);
        if (witness.length == 0 || witness.length > MAX_SUPPORT_WITNESSES) revert AVACoreTypes.EmptyValue();
        bytes32 meaning = _meaningKey(source.appId, input.executor, input.responseClass, input.parametersHash);
        uint256 consumedId = consumedRequestIdByMeaning[meaning];
        if (consumedId != 0) revert AVACoreTypes.InvalidState(consumedId);
        uint256 previousId = supportedRequestIdByMeaning[meaning];
        if (previousId != 0) {
            StoredRequestRecord storage previous = requests[previousId];
            uint8 prevFlags = previous.flags;
            bool terminal = (prevFlags & FLAG_CANCELLED) != 0 || block.timestamp >= previous.validUntil;
            if (
                !terminal
                    && (_burdenHash(previous) != input.burdenHash || previous.validUntil != input.validUntil
                        || (previous.withdrawalResolutionId == 0 && !SUPPORT.occurrenceChanged(previousId)))
            ) revert AVACoreTypes.InvalidState(previousId);
        }
        id = _storeRequest(input, source, effectivePackageId, previousId, roleKey, authorityId);
        supportedRequestIdByMeaning[meaning] = id;
        if (previousId != 0) requests[previousId].supersededByRequestId = uint64(id);
        _bindScopedSupport(id, effectivePackageId, input, source, witness);
        emit RequestCreated(id, input.recognisedStateId, source.appId, msg.sender);
    }

    function _storeRequest(
        RequestInput calldata input,
        AVAGovernanceKernel.RecognisedStateReference memory source,
        uint256 effectivePackageId,
        uint256 previousId,
        bytes32 roleKey,
        bytes32 authorityId
    ) private returns (uint256 id) {
        bytes4 sig = msg.sig;
        bool scoped = sig != this.createRequest.selector && sig != this.createAndApproveRequest.selector;
        uint256 decisionRequestId;
        if (sig == this.createDecisionRequest.selector || sig == this.createDecisionRequestForPackage.selector) {
            assembly ("memory-safe") {
                decisionRequestId := calldataload(0x04)
            }
            if (decisionRequestId > type(uint64).max) revert AVACoreTypes.InvalidState(decisionRequestId);
        }
        id = nextRequestId++;
        if (
            (id | input.recognisedStateId | source.lastTransitionId | effectivePackageId | source.evidenceReceiptId
                | previousId) > type(uint64).max
        ) revert AVACoreTypes.InvalidState(id);
        PackageScope storage scope = packageScopes[effectivePackageId];
        StoredRequestRecord storage record = requests[id];
        // A package keeps the first pair as immutable defaults. Each request can override either field.
        if (scope.appId == bytes32(0)) {
            scope.appId = source.appId;
            scope.workflowKey = source.workflowKey;
            scope.firstResponseClass = input.responseClass;
            scope.firstBurdenHash = input.burdenHash;
        }
        bool sameCreatorAuth = authorityId == source.subjectId;
        bool sharedResp = scope.firstResponseClass == input.responseClass;
        bool sharedBurd = scope.firstBurdenHash == input.burdenHash;
        uint8 flags = sameCreatorAuth ? FLAG_CREATOR_AUTH_EQ_SUBJ : 0;
        if (scoped) flags |= FLAG_SCOPED;
        uint256 slot0 = input.recognisedStateId | (source.lastTransitionId << 64) | (effectivePackageId << 128)
            | (source.evidenceReceiptId << 192);
        uint256 slot1 = uint256(uint160(input.executor)) | (uint256(input.validUntil) << 160)
            | (uint256(flags) << 224) | (sharedResp ? (uint256(1) << 232) : 0) | (sharedBurd ? (uint256(1) << 240) : 0);
        uint256 slot2 = uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160);
        uint256 slot3 = previousId | (decisionRequestId << 64);
        assembly ("memory-safe") {
            let s := record.slot
            sstore(s, slot0)
            sstore(add(s, 1), slot1)
            sstore(add(s, 2), slot2)
            if slot3 { sstore(add(s, 3), slot3) }
        }
        if (!sharedResp) record.responseClass = input.responseClass;
        record.parametersHash = input.parametersHash;
        if (!sharedBurd) record.burdenHash = input.burdenHash;
        record.subjectId = source.subjectId;
        if (!sameCreatorAuth) record.creatorAuthorityId = authorityId;
        _recordRole(authorityId, roleKey);
    }

    function _responseClass(StoredRequestRecord storage record) private view returns (bytes32) {
        return record.sharedResponse ? packageScopes[record.packageId].firstResponseClass : record.responseClass;
    }

    function _burdenHash(StoredRequestRecord storage record) private view returns (bytes32) {
        return record.sharedBurden ? packageScopes[record.packageId].firstBurdenHash : record.burdenHash;
    }

    function _recordRole(bytes32 authorityId, bytes32 roleKey) private {
        if (roleByAuthority[authorityId] == bytes32(0)) roleByAuthority[authorityId] = roleKey;
    }

    function getSupportWitness(uint256 requestId) external view returns (IAVARequestPolicy.WitnessInput[] memory) {
        _request(requestId);
        return SUPPORT.getWitness(requestId);
    }

    /// @notice Check support without approving or consuming the request.
    function validateCurrentSupport(uint256 requestId) external view returns (bytes32) {
        _request(requestId);
        _requireOriginalSource(requestId);
        return _supportWitnessHash(requestId);
    }

    function approve(uint256 requestId, bytes32 roleKey, bytes32 authorityId) external {
        _approveFor(requestId, roleKey, authorityId, msg.sender);
    }

    /// @notice The decision registry forwards the identity of the actor who chose this response.
    function approveFromDecision(uint256 requestId, bytes32 roleKey, bytes32 authorityId, address actor) external {
        // Zero identifies direct approvals. An eth_call without a sender cannot act as the bridge.
        if (msg.sender == address(0)) revert AVACoreTypes.InvalidState(requestId);
        _approveFor(requestId, roleKey, authorityId, actor);
    }

    function _approveFor(uint256 requestId, bytes32 roleKey, bytes32 authorityId, address actor) private {
        StoredRequestRecord storage record = _request(requestId);
        _requireOpen(requestId, record);
        if (record.allocator != address(0)) revert AVACoreTypes.InvalidState(requestId);
        address bridgeCaller = msg.sig == this.approveFromDecision.selector ? msg.sender : address(0);
        SUPPORT.validateDecisionFromBridge(
            requestId,
            IAVARequestPolicy.DecisionContext(roleKey, authorityId, actor, uint64(block.timestamp)),
            bridgeCaller
        );
        _recordRole(authorityId, roleKey);
        record.allocatorAuthorityId = authorityId;
        uint256 slot12 = uint256(uint160(actor)) | (uint256(uint64(block.timestamp)) << 160);
        assembly ("memory-safe") {
            sstore(add(record.slot, 12), slot12)
        }
        emit RequestApproved(requestId, actor, authorityId);
    }

    function validateExecution(uint256 requestId, bytes32 responseClass, bytes32 parametersHash, address executor)
        public
        view
        returns (bool)
    {
        StoredRequestRecord storage record = _request(requestId);
        _validateExecutionRecord(requestId, record, responseClass, parametersHash, executor);
        return true;
    }

    function _validateExecutionRecord(
        uint256 requestId,
        StoredRequestRecord storage record,
        bytes32 responseClass,
        bytes32 parametersHash,
        address executor
    ) private view returns (bytes32 meaning, uint8 flags) {
        address target;
        bytes32 expectedClass;
        bytes32 expectedHash;
        (meaning, target, expectedClass, expectedHash, flags) = _requireOpen(requestId, record);
        if (
            record.allocator == address(0) || target != executor || expectedClass != responseClass
                || expectedHash != parametersHash
        ) revert AVACoreTypes.InvalidState(requestId);
        _validateSupportExecution(requestId, record);
    }

    function consume(uint256 requestId, bytes32 responseClass, bytes32 parametersHash, address triggeredBy) external {
        _consumeExecution(requestId, responseClass, parametersHash, triggeredBy);
    }

    function consumeSplit(uint256 requestId, bytes32 responseClass, bytes32 parametersHash, address triggeredBy)
        external
        returns (uint256 attemptId)
    {
        _consumeExecution(requestId, responseClass, parametersHash, triggeredBy);
        return EXECUTION.begin(requestId, triggeredBy);
    }

    function _consumeExecution(
        uint256 requestId,
        bytes32 responseClass,
        bytes32 parametersHash,
        address triggeredBy
    ) private {
        StoredRequestRecord storage record = _request(requestId);
        if ((msg.sig == this.consumeSplit.selector) != ((record.flags & FLAG_SPLIT_MODE) != 0)) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        (bytes32 meaning, uint8 flags) =
            _validateExecutionRecord(requestId, record, responseClass, parametersHash, msg.sender);
        consumedRequestIdByMeaning[meaning] = requestId;
        record.flags = flags | FLAG_CONSUMED;
        uint256 slot13 = uint256(uint160(triggeredBy)) | (uint256(uint64(block.timestamp)) << 160);
        assembly ("memory-safe") {
            sstore(add(record.slot, 13), slot13)
        }
        emit RequestConsumed(requestId, msg.sender, triggeredBy);
    }

    function complete(uint256 requestId, bytes32 effectHash) external {
        StoredRequestRecord storage record = _request(requestId);
        uint8 flags = record.flags;
        if (
            msg.sender != record.executor || (flags & FLAG_CONSUMED) == 0 || (flags & FLAG_COMPLETED) != 0
                || effectHash == bytes32(0) || (flags & FLAG_SPLIT_MODE) != 0
        ) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        _complete(requestId, record, flags, effectHash);
    }

    /// @notice The adapter's on-chain changes and the completion record commit or revert together.
    function completeAttempt(uint256 requestId, uint256 attemptId, bytes calldata parameters) external {
        StoredRequestRecord storage record = _request(requestId);
        if (msg.sender != record.executor) revert AVACoreTypes.InvalidState(requestId);
        uint8 flags = _requireConsumedSplitExecution(requestId, record);
        bytes32 effectHash = EXECUTION.complete(requestId, attemptId, parameters);
        _complete(requestId, record, flags, effectHash);
    }

    function reportAttempt(
        uint256 requestId,
        uint256 attemptId,
        AVAExecutionLifecycle.ReportKind kind,
        bytes32 receiptHash
    ) external returns (uint256) {
        StoredRequestRecord storage record = _request(requestId);
        if ((record.flags & FLAG_SPLIT_MODE) == 0) revert AVACoreTypes.InvalidState(requestId);
        return EXECUTION.report(requestId, attemptId, kind, receiptHash, msg.sender);
    }

    function authoriseRecovery(AVAExecutionLifecycle.RecoveryInput calldata input) external returns (uint256) {
        StoredRequestRecord storage record = _request(input.requestId);
        if ((record.flags & FLAG_SPLIT_MODE) == 0 || block.timestamp >= record.validUntil) {
            revert AVACoreTypes.InvalidState(input.requestId);
        }
        (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(record.recognisedStateId);
        bytes32 action = ACTION_AUTHORISE_RECOVERY;
        bytes32 ctxHash = _correctionContextHash(
            input.requestId,
            record,
            (stateWord >> 80) & 0xffffffffff,
            AVACoreTypes.RecognisedStateStatus(uint8(stateWord >> 248))
        );
        bytes32 decisionHash;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, action)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), address())
            calldatacopy(add(ptr, 0x60), input, 0xc0)
            mstore(add(ptr, 0x120), ctxHash)
            decisionHash := keccak256(ptr, 0x140)
        }
        return EXECUTION.authorise(input, msg.sender, record.allocator, decisionHash);
    }

    function consumeRecovery(uint256 requestId, uint256 recoveryId, address triggeredBy) external returns (uint256) {
        StoredRequestRecord storage record = _request(requestId);
        if (msg.sender != record.executor) revert AVACoreTypes.InvalidState(requestId);
        _requireConsumedSplitExecution(requestId, record);
        return EXECUTION.recover(requestId, recoveryId, triggeredBy);
    }

    function _requireConsumedSplitExecution(uint256 requestId, StoredRequestRecord storage record)
        private
        view
        returns (uint8 flags)
    {
        flags = _requireActiveState(requestId, record, true);
        if ((flags & FLAG_SPLIT_MODE) == 0) revert AVACoreTypes.InvalidState(requestId);
        _validateSupportExecution(requestId, record);
    }

    function _complete(uint256 requestId, StoredRequestRecord storage record, uint8 flags, bytes32 effectHash) private {
        uint64 nowTs = uint64(block.timestamp);
        if (nowTs == record.consumedAt) {
            record.flags = flags | FLAG_COMPLETED | FLAG_COMPLETED_AT_CONSUMED;
        } else {
            record.flags = flags | FLAG_COMPLETED;
            record.completedAt = nowTs;
        }
        record.effectHash = effectHash;
        emit RequestCompleted(requestId, effectHash);
    }

    function cancel(uint256 requestId) external {
        StoredRequestRecord storage record = _request(requestId);
        uint8 flags = record.flags;
        if (
            msg.sender != record.creator || record.allocator != address(0)
                || (flags & (FLAG_CANCELLED | FLAG_CONSUMED | FLAG_COMPLETED)) != 0
        ) revert AVACoreTypes.InvalidState(requestId);
        _requireCreatorAuthority(record, flags);
        record.flags = flags | FLAG_CANCELLED;
        emit RequestCancelled(requestId, msg.sender);
    }

    function _requireCreatorAuthority(StoredRequestRecord storage record, uint8 flags) private view {
        bytes32 creatorAuth =
            (flags & FLAG_CREATOR_AUTH_EQ_SUBJ) != 0 ? record.subjectId : record.creatorAuthorityId;
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender,
            packageScopes[record.packageId].appId,
            roleByAuthority[creatorAuth],
            ACTION_CREATE_REQUEST,
            creatorAuth
        );
    }

    function getRequest(uint256 requestId) external view returns (RequestRecord memory) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, requestId)
            mstore(0x20, requests.slot)
            let reqSlot := keccak256(0x00, 0x40)
            let slot1 := sload(add(reqSlot, 1))
            let executor := and(slot1, 0xffffffffffffffffffffffffffffffffffffffff)
            if iszero(executor) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, requestId)
                revert(0x00, 0x24)
            }
            let slot0 := sload(reqSlot)
            let packageId := and(shr(128, slot0), 0xffffffffffffffff)
            mstore(0x00, packageId)
            mstore(0x20, packageScopes.slot)
            let scopeSlot := keccak256(0x00, 0x40)
            let flags := and(shr(224, slot1), 0xff)
            let slot2 := sload(add(reqSlot, 2))
            let slot3 := sload(add(reqSlot, 3))
            let subjectId := sload(add(reqSlot, 8))
            // Request slots 9-13 hold both authority IDs, effect, approval and consumption.
            let creatorAuth := subjectId
            if iszero(and(flags, 0x10)) { creatorAuth := sload(add(reqSlot, 9)) }
            mstore(0x00, creatorAuth)
            mstore(0x20, roleByAuthority.slot)
            let creatorRole := sload(keccak256(0x00, 0x40))
            let approval := sload(add(reqSlot, 12))
            let allocator := and(approval, 0xffffffffffffffffffffffffffffffffffffffff)
            let allocatorRole := 0
            let allocatorAuth := 0
            if allocator {
                allocatorAuth := sload(add(reqSlot, 10))
                switch eq(allocatorAuth, creatorAuth)
                case 1 { allocatorRole := creatorRole }
                default {
                    // 0x20 still holds roleByAuthority.slot.
                    mstore(0x00, allocatorAuth)
                    allocatorRole := sload(keccak256(0x00, 0x40))
                }
            }
            let consumed := iszero(iszero(and(flags, 0x04)))
            let triggeredBy := 0
            let consumedAt := 0
            if consumed {
                let consumption := sload(add(reqSlot, 13))
                triggeredBy := and(consumption, 0xffffffffffffffffffffffffffffffffffffffff)
                consumedAt := and(shr(160, consumption), 0xffffffffffffffff)
            }
            let completed := iszero(iszero(and(flags, 0x08)))
            let effectHash := 0
            let completedAt := 0
            if completed {
                effectHash := sload(add(reqSlot, 11))
                switch iszero(and(flags, 0x20))
                case 0 { completedAt := consumedAt }
                default { completedAt := and(shr(128, slot3), 0xffffffffffffffff) }
            }
            let out := mload(0x40)
            mstore(out, requestId)
            mstore(add(out, 0x20), and(slot0, 0xffffffffffffffff))
            mstore(add(out, 0x40), executor)
            // Slot 1 bytes 29 and 30 select package defaults independently.
            let responseSlot := add(reqSlot, 5)
            let burdenSlot := add(reqSlot, 7)
            if and(shr(232, slot1), 0xff) { responseSlot := add(scopeSlot, 2) }
            if and(shr(240, slot1), 0xff) { burdenSlot := add(scopeSlot, 3) }
            mstore(add(out, 0x60), sload(responseSlot))
            mstore(add(out, 0x80), sload(add(reqSlot, 6)))
            mstore(add(out, 0xa0), sload(burdenSlot))
            mstore(add(out, 0xc0), and(shr(160, slot1), 0xffffffffffffffff))
            mstore(add(out, 0xe0), and(shr(64, slot0), 0xffffffffffffffff))
            mstore(add(out, 0x100), and(slot3, 0xffffffffffffffff))
            mstore(add(out, 0x120), sload(scopeSlot))
            mstore(add(out, 0x140), sload(add(scopeSlot, 1)))
            mstore(add(out, 0x160), packageId)
            mstore(add(out, 0x180), subjectId)
            mstore(add(out, 0x1a0), shr(192, slot0))
            mstore(add(out, 0x1c0), and(slot2, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x1e0), creatorRole)
            mstore(add(out, 0x200), creatorAuth)
            mstore(add(out, 0x220), allocator)
            mstore(add(out, 0x240), allocatorRole)
            mstore(add(out, 0x260), allocatorAuth)
            mstore(add(out, 0x280), triggeredBy)
            mstore(add(out, 0x2a0), iszero(iszero(and(flags, 0x02))))
            mstore(add(out, 0x2c0), consumed)
            mstore(add(out, 0x2e0), completed)
            mstore(add(out, 0x300), effectHash)
            mstore(add(out, 0x320), and(shr(160, slot2), 0xffffffffffffffff))
            mstore(add(out, 0x340), and(shr(160, approval), 0xffffffffffffffff))
            mstore(add(out, 0x360), consumedAt)
            mstore(add(out, 0x380), completedAt)
            return(out, 0x3a0)
        }
    }

    /// @notice A challenge records an objection. It does not suspend approval.
    function fileRequestChallenge(
        uint256 requestId,
        ChallengeTarget target,
        uint256 evidenceId,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 reasonHash
    ) external returns (uint256 id) {
        StoredRequestRecord storage record = _request(requestId);
        uint8 flags = record.flags;
        if (
            record.allocator == address(0) || (flags & FLAG_CANCELLED) != 0 || reasonHash == bytes32(0)
                || (target == ChallengeTarget.Effect && (flags & FLAG_COMPLETED) == 0)
        ) {
            revert AVACoreTypes.InvalidState(requestId);
        }
        id = nextRequestChallengeId;
        uint256 sourceTransitionId;
        AVACoreTypes.RecognisedStateStatus sourceStatus;
        {
            AVARequestSupport support = SUPPORT;
            bytes4 filingSel = AVARequestSupport.validateFiling.selector;
            bytes32 witnessHash = _supportWitnessHash(requestId);
            uint256 pinnedTransitionId = record.recognisedStateTransitionId;
            uint256 rawStatus;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, filingSel)
                mstore(add(ptr, 0x04), requestId)
                mstore(add(ptr, 0x24), id)
                mstore(add(ptr, 0x44), and(target, 0xff))
                mstore(add(ptr, 0x64), evidenceId)
                mstore(add(ptr, 0x84), roleKey)
                mstore(add(ptr, 0xa4), authorityId)
                mstore(add(ptr, 0xc4), reasonHash)
                mstore(add(ptr, 0xe4), witnessHash)
                mstore(add(ptr, 0x104), pinnedTransitionId)
                mstore(add(ptr, 0x124), caller())
                if iszero(staticcall(gas(), support, ptr, 0x144, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
                if lt(returndatasize(), 0x40) { revert(0, 0) }
                returndatacopy(0x00, 0, 0x40)
                sourceTransitionId := mload(0x00)
                rawStatus := mload(0x20)
                if iszero(lt(rawStatus, 10)) { revert(0, 0) }
            }
            sourceStatus = AVACoreTypes.RecognisedStateStatus(rawStatus);
        }
        bytes32 issue;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, requestId)
            mstore(add(ptr, 0x20), and(target, 0xff))
            mstore(add(ptr, 0x40), authorityId)
            mstore(add(ptr, 0x60), evidenceId)
            mstore(add(ptr, 0x80), reasonHash)
            issue := keccak256(ptr, 0xa0)
        }
        if (filedIssues[issue]) revert AVACoreTypes.InvalidState(requestId);
        nextRequestChallengeId = id + 1;
        filedIssues[issue] = true;
        uint256 packageId = record.packageId;
        PackageScope storage scope = packageScopes[packageId];
        uint256 reviewCaseId;
        {
            IAVACorrectionReview corrections = CORRECTIONS;
            bytes4 regSel = IAVACorrectionReview.registerCase.selector;
            uint256 kindWord = uint8(
                target == ChallengeTarget.Allocation
                    ? IAVACorrectionReview.TargetKind.Allocation
                    : IAVACorrectionReview.TargetKind.Effect
            );
            bytes32 appId = scope.appId;
            bytes32 workflowKey = scope.workflowKey;
            uint256 sourceStateId = record.recognisedStateId;
            uint256 origVersion = record.lastResolutionId;
            address origActor = record.allocator;
            address affected = record.executor;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, regSel)
                mstore(add(ptr, 0x04), kindWord)
                mstore(add(ptr, 0x24), appId)
                mstore(add(ptr, 0x44), workflowKey)
                mstore(add(ptr, 0x64), packageId)
                mstore(add(ptr, 0x84), packageId)
                mstore(add(ptr, 0xa4), sourceStateId)
                mstore(add(ptr, 0xc4), id)
                mstore(add(ptr, 0xe4), requestId)
                mstore(add(ptr, 0x104), origVersion)
                mstore(add(ptr, 0x124), evidenceId)
                mstore(add(ptr, 0x144), authorityId)
                mstore(add(ptr, 0x164), origActor)
                mstore(add(ptr, 0x184), caller())
                mstore(add(ptr, 0x1a4), affected)
                if iszero(call(gas(), corrections, 0, ptr, 0x1c4, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
                if lt(returndatasize(), 0x20) { revert(0, 0) }
                returndatacopy(0x00, 0, 0x20)
                reviewCaseId := mload(0x00)
            }
        }
        if ((requestId | evidenceId | sourceTransitionId | reviewCaseId | id) > type(uint48).max) {
            revert AVACoreTypes.InvalidState(id);
        }
        bool sameChallenger = authorityId == record.subjectId;
        StoredRequestChallenge storage challenge = requestChallenges[id];
        uint256 chSlot0 = requestId | (evidenceId << 48) | (sourceTransitionId << 96) | (reviewCaseId << 144)
            | (sameChallenger ? (uint256(1) << 192) : 0);
        uint256 chSlot1 = uint256(uint160(msg.sender)) | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint8(target)) << 224) | ((flags & FLAG_CONSUMED) != 0 ? (uint256(1) << 232) : 0)
            | ((flags & FLAG_COMPLETED) != 0 ? (uint256(1) << 240) : 0) | (uint256(uint8(sourceStatus)) << 248);
        assembly ("memory-safe") {
            let s := challenge.slot
            sstore(s, chSlot0)
            sstore(add(s, 1), chSlot1)
        }
        if (!sameChallenger) challenge.challengerSubjectId = authorityId;
        challenge.filingReasonHash = reasonHash;
        ++record.openChallengeCount;
        emit RequestChallengeFiled(id, requestId, target, msg.sender);
    }

    function correctionTargetVersion(uint256 challengeId) external view returns (uint256) {
        StoredRequestChallenge storage challenge = _challenge(challengeId);
        if (challenge.outcome != ResolutionOutcome.None) revert AVACoreTypes.InvalidState(challengeId);
        return requests[challenge.requestId].lastResolutionId;
    }

    function _correctionReviewTarget(StoredRequestChallenge storage challenge, StoredRequestRecord storage record)
        private
        view
        returns (IAVARequestCorrectionTarget.Target memory target)
    {
        uint256 requestId = challenge.requestId;
        uint8 flags = record.flags;
        return IAVARequestCorrectionTarget.Target(
            requestId,
            record.packageId,
            record.lastResolutionId,
            record.withdrawalResolutionId,
            challenge.evidenceId,
            bytes32(0),
            record.allocator,
            challenge.filedBy,
            uint8(challenge.target),
            uint8(challenge.outcome),
            (flags & FLAG_CONSUMED) != 0,
            (flags & FLAG_COMPLETED) != 0,
            record.effectHash
        );
    }

    struct ResolutionWrite {
        uint256 challengeId;
        uint256 requestId;
        uint256 expectedPreviousResolutionId;
        bytes32 authorityId;
        uint256 decisionEvidenceId;
        ResolutionOutcome outcome;
        bytes32 reasonHash;
        bytes32 decisionHash;
        address actor;
    }

    /// @notice Apply the disposition from the active Core review.
    function applyCorrectionReview(uint256 reviewId) external {
        if (msg.sender != address(CORRECTIONS)) revert AVACoreTypes.InvalidState(reviewId);
        IAVACorrectionReview.ReviewTerms memory review = CORRECTIONS.activeReviewTerms(reviewId);
        uint256 challengeId = review.originCaseId;
        StoredRequestChallenge storage challenge = _challenge(challengeId);
        uint256 requestId = challenge.requestId;
        StoredRequestRecord storage record = requests[requestId];
        ResolutionOutcome outcome =
            ResolutionOutcome(SUPPORT.validateCoreReviewTerms(review, _correctionReviewTarget(challenge, record)));
        if (outcome == ResolutionOutcome.Compensate) {
            _storeCompensation(challengeId, review.asset, review.recipient, review.amount);
        }
        (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(record.recognisedStateId);
        _writeResolution(
            challenge,
            record,
            (stateWord >> 80) & 0xffffffffff,
            AVACoreTypes.RecognisedStateStatus(uint8(stateWord >> 248)),
            ResolutionWrite({
                challengeId: challengeId,
                requestId: requestId,
                expectedPreviousResolutionId: review.expectedTargetVersion,
                authorityId: review.authorityId,
                decisionEvidenceId: review.evidenceId,
                outcome: outcome,
                reasonHash: review.reasonHash,
                decisionHash: review.reviewHash,
                actor: review.actor
            })
        );
    }

    function resolveRequestChallenge(ResolutionInput calldata input) external {
        uint256 challengeId = input.challengeId;
        StoredRequestChallenge storage challenge = _challenge(challengeId);
        uint256 requestId = challenge.requestId;
        StoredRequestRecord storage record = requests[requestId];
        (uint256 stateWord,,) = GOVERNANCE_KERNEL.fetchSourceStateTuple(record.recognisedStateId);
        uint256 sourceObjectId = stateWord & 0xffffffffff;
        uint256 sourceLastTransitionId = (stateWord >> 80) & 0xffffffffff;
        AVACoreTypes.RecognisedStateStatus sourceStatus = AVACoreTypes.RecognisedStateStatus(uint8(stateWord >> 248));
        bytes32 contextHash = _correctionContextHash(requestId, record, sourceLastTransitionId, sourceStatus);
        bytes32 decisionHash = _resolutionDecisionHash(requestId, input, contextHash);
        SUPPORT.validateResolutionTerms(
            AVARequestSupport.ResolutionTerms({
                challengeId: challengeId,
                expectedHead: input.expectedPreviousResolutionId,
                evidenceId: input.decisionEvidenceId,
                outcome: uint8(input.outcome),
                reasonHash: input.reasonHash,
                asset: input.remedy.asset,
                recipient: input.remedy.recipient,
                amount: input.remedy.amount,
                actor: msg.sender,
                roleKey: input.roleKey,
                authorityId: input.authorityId,
                decisionHash: decisionHash,
                contextHash: contextHash,
                sourceObjectId: sourceObjectId,
                sourceSubjectId: record.subjectId,
                sourceStatus: sourceStatus
            }),
            _correctionReviewTarget(challenge, record)
        );
        {
            IAVACorrectionReview corrections = CORRECTIONS;
            bytes4 findSel = IAVACorrectionReview.recordFinding.selector;
            uint256 reviewCaseId = challenge.reviewCaseId;
            uint256 expectedPrev = input.expectedPreviousResolutionId;
            uint256 decisionEvId = input.decisionEvidenceId;
            bytes32 roleKey = input.roleKey;
            bytes32 authorityId = input.authorityId;
            uint256 substantive = (
                input.outcome == ResolutionOutcome.Rejected || input.outcome == ResolutionOutcome.Withdrawn
                    || input.outcome == ResolutionOutcome.Residual || input.outcome == ResolutionOutcome.Compensate
            )
                ? 1
                : 0;
            IAVACorrectionReview.FindingInput calldata finding = input.finding;
            assembly ("memory-safe") {
                let ptr := mload(0x40)
                mstore(ptr, findSel)
                mstore(add(ptr, 0x04), reviewCaseId)
                mstore(add(ptr, 0x24), expectedPrev)
                mstore(add(ptr, 0x44), decisionEvId)
                mstore(add(ptr, 0x64), roleKey)
                mstore(add(ptr, 0x84), authorityId)
                mstore(add(ptr, 0xa4), caller())
                mstore(add(ptr, 0xc4), substantive)
                calldatacopy(add(ptr, 0xe4), finding, 0xa0)
                if iszero(call(gas(), corrections, 0, ptr, 0x184, 0, 0)) {
                    returndatacopy(ptr, 0, returndatasize())
                    revert(ptr, returndatasize())
                }
                if lt(returndatasize(), 0x20) { revert(0, 0) }
            }
        }
        if (input.outcome == ResolutionOutcome.Compensate) {
            _storeCompensation(challengeId, input.remedy.asset, input.remedy.recipient, input.remedy.amount);
        }
        _writeResolution(
            challenge,
            record,
            sourceLastTransitionId,
            sourceStatus,
            ResolutionWrite({
                challengeId: challengeId,
                requestId: requestId,
                expectedPreviousResolutionId: input.expectedPreviousResolutionId,
                authorityId: input.authorityId,
                decisionEvidenceId: input.decisionEvidenceId,
                outcome: input.outcome,
                reasonHash: input.reasonHash,
                decisionHash: decisionHash,
                actor: msg.sender
            })
        );
    }

    function _storeCompensation(uint256 challengeId, address asset, address recipient, uint256 amount) private {
        StoredCompensationRecord storage comp = compensations[challengeId];
        uint256 assetWord = uint256(uint160(asset));
        uint256 recipientWord = uint256(uint160(recipient));
        assembly ("memory-safe") {
            let s := comp.slot
            sstore(s, assetWord)
            sstore(add(s, 1), recipientWord)
            sstore(add(s, 2), amount)
        }
    }

    function _resolutionDecisionHash(uint256 requestId, ResolutionInput calldata input, bytes32 contextHash)
        private
        view
        returns (bytes32 h)
    {
        bytes32 resolveAction = AVARequestCorrectionActions.RESOLVE;
        uint256 outcome = uint8(input.outcome);
        address asset = input.remedy.asset;
        address recipient = input.remedy.recipient;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, resolveAction)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), address())
            mstore(add(ptr, 0x60), requestId)
            calldatacopy(add(ptr, 0x80), input, 0x1e0)
            mstore(add(ptr, 0x120), outcome)
            mstore(add(ptr, 0x160), and(asset, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x180), and(recipient, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(ptr, 0x260), contextHash)
            h := keccak256(ptr, 0x280)
        }
    }

    function _writeResolution(
        StoredRequestChallenge storage challenge,
        StoredRequestRecord storage record,
        uint256 sourceLastTransitionId,
        AVACoreTypes.RecognisedStateStatus sourceStatus,
        ResolutionWrite memory write
    ) private {
        if (
            (write.decisionEvidenceId | write.expectedPreviousResolutionId | sourceLastTransitionId
                | write.challengeId) > type(uint64).max
        ) revert AVACoreTypes.InvalidState(write.challengeId);
        // Both review paths require an unresolved target and a nonempty outcome.
        --record.openChallengeCount;
        uint8 flags = record.flags;
        uint256 chSlot2 = write.decisionEvidenceId | (write.expectedPreviousResolutionId << 64)
            | (sourceLastTransitionId << 128);
        uint256 chSlot3 = uint256(uint160(write.actor)) | (uint256(uint64(block.timestamp)) << 160)
            | (uint256(uint8(write.outcome)) << 224) | ((flags & FLAG_CONSUMED) != 0 ? (uint256(1) << 232) : 0)
            | ((flags & FLAG_COMPLETED) != 0 ? (uint256(1) << 240) : 0) | (uint256(uint8(sourceStatus)) << 248);
        assembly ("memory-safe") {
            let s := challenge.slot
            sstore(add(s, 2), chSlot2)
            sstore(add(s, 3), chSlot3)
        }
        challenge.reasonHash = write.reasonHash;
        challenge.resolutionHash = write.decisionHash;
        challenge.resolverAuthorityId = write.authorityId;
        record.lastResolutionId = uint64(write.challengeId);
        if (write.outcome == ResolutionOutcome.Withdrawn) {
            record.withdrawalResolutionId = uint64(write.challengeId);
        }
        emit RequestChallengeResolved(write.challengeId, write.requestId, write.outcome, write.decisionHash);
    }

    function _correctionContextHash(
        uint256 requestId,
        StoredRequestRecord storage record,
        uint256 lastTransitionId,
        AVACoreTypes.RecognisedStateStatus sourceStatus
    ) private view returns (bytes32 h) {
        bytes32 witnessHash = _supportWitnessHash(requestId);
        uint256 pinnedTransitionId = record.recognisedStateTransitionId;
        uint256 status = uint256(sourceStatus);
        uint8 flags = record.flags;
        uint256 consumed = (flags & FLAG_CONSUMED) != 0 ? 1 : 0;
        uint256 completed = (flags & FLAG_COMPLETED) != 0 ? 1 : 0;
        bytes32 effectHash = completed != 0 ? record.effectHash : bytes32(0);
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, requestId)
            mstore(add(ptr, 0x20), witnessHash)
            mstore(add(ptr, 0x40), pinnedTransitionId)
            mstore(add(ptr, 0x60), lastTransitionId)
            mstore(add(ptr, 0x80), status)
            mstore(add(ptr, 0xa0), consumed)
            mstore(add(ptr, 0xc0), completed)
            mstore(add(ptr, 0xe0), effectHash)
            h := keccak256(ptr, 0x100)
        }
    }

    function getRequestChallenge(uint256 challengeId) external view returns (RequestChallenge memory) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, challengeId)
            mstore(0x20, requestChallenges.slot)
            let chSlot := keccak256(0x00, 0x40)
            let s0 := sload(chSlot)
            let requestId := and(s0, 0xffffffffffff)
            if iszero(requestId) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, challengeId)
                revert(0x00, 0x24)
            }
            let s1 := sload(add(chSlot, 1))
            let s3 := sload(add(chSlot, 3))
            let outcome := and(shr(224, s3), 0xff)
            let completedAtFiling := and(shr(240, s1), 0xff)
            let completedAtRes := and(shr(240, s3), 0xff)
            let eqSubj := and(shr(192, s0), 0xff)
            let reqSlot := 0
            if or(eqSubj, or(completedAtFiling, completedAtRes)) {
                mstore(0x00, requestId)
                mstore(0x20, requests.slot)
                reqSlot := keccak256(0x00, 0x40)
            }
            let challengerSubjectId
            switch eqSubj
            case 0 { challengerSubjectId := sload(add(chSlot, 4)) }
            default { challengerSubjectId := sload(add(reqSlot, 8)) }
            let reqEffect := 0
            if or(completedAtFiling, completedAtRes) {
                reqEffect := sload(add(reqSlot, 11))
            }
            let filingReason := sload(add(chSlot, 5))
            let s2 := 0
            let reasonHash := filingReason
            let resHash := 0
            let resAuth := 0
            if outcome {
                s2 := sload(add(chSlot, 2))
                reasonHash := sload(add(chSlot, 6))
                resHash := sload(add(chSlot, 7))
                resAuth := sload(add(chSlot, 8))
            }
            let out := mload(0x40)
            mstore(out, challengeId)
            mstore(add(out, 0x20), requestId)
            mstore(add(out, 0x40), and(shr(224, s1), 0xff))
            mstore(add(out, 0x60), challengerSubjectId)
            mstore(add(out, 0x80), and(shr(48, s0), 0xffffffffffff))
            mstore(add(out, 0xa0), and(s2, 0xffffffffffffffff))
            mstore(add(out, 0xc0), outcome)
            mstore(add(out, 0xe0), reasonHash)
            mstore(add(out, 0x100), filingReason)
            mstore(add(out, 0x120), resHash)
            mstore(add(out, 0x140), and(shr(64, s2), 0xffffffffffffffff))
            mstore(add(out, 0x160), and(s1, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x180), and(s3, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x1a0), resAuth)
            mstore(add(out, 0x1c0), and(shr(160, s1), 0xffffffffffffffff))
            mstore(add(out, 0x1e0), and(shr(160, s3), 0xffffffffffffffff))
            mstore(add(out, 0x200), and(shr(232, s1), 0xff))
            mstore(add(out, 0x220), completedAtFiling)
            mstore(add(out, 0x240), mul(reqEffect, iszero(iszero(completedAtFiling))))
            mstore(add(out, 0x260), and(shr(96, s0), 0xffffffffffff))
            mstore(add(out, 0x280), and(shr(248, s1), 0xff))
            mstore(add(out, 0x2a0), and(shr(232, s3), 0xff))
            mstore(add(out, 0x2c0), completedAtRes)
            mstore(add(out, 0x2e0), mul(reqEffect, iszero(iszero(completedAtRes))))
            mstore(add(out, 0x300), and(shr(128, s2), 0xffffffffffffffff))
            mstore(add(out, 0x320), and(shr(248, s3), 0xff))
            return(out, 0x340)
        }
    }

    function getCompensation(uint256 challengeId) external view returns (CompensationRecord memory) {
        bytes4 unknownRefSelector = AVACoreTypes.UnknownReference.selector;
        assembly ("memory-safe") {
            mstore(0x00, challengeId)
            mstore(0x20, requestChallenges.slot)
            if iszero(and(sload(keccak256(0x00, 0x40)), 0xffffffffffff)) {
                mstore(0x00, unknownRefSelector)
                mstore(0x04, challengeId)
                revert(0x00, 0x24)
            }
            mstore(0x00, challengeId)
            mstore(0x20, compensations.slot)
            let cSlot := keccak256(0x00, 0x40)
            let c1 := sload(add(cSlot, 1))
            let c3 := sload(add(cSlot, 3))
            let out := mload(0x40)
            mstore(out, and(sload(cSlot), 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x20), and(c1, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0x40), sload(add(cSlot, 2)))
            mstore(add(out, 0x60), and(c3, 0xff))
            mstore(add(out, 0x80), and(shr(160, c1), 0xff))
            mstore(add(out, 0xa0), and(shr(8, c3), 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(add(out, 0xc0), and(shr(168, c3), 0xffffffffffffffff))
            mstore(add(out, 0xe0), and(shr(168, c1), 0xffffffffffffffff))
            mstore(add(out, 0x100), sload(add(cSlot, 4)))
            return(out, 0x120)
        }
    }

    /// @notice Fund the award with a new transfer from the caller.
    /// @dev Supports standard, non-rebasing ERC20 assets with exact transfers and optional boolean returns.
    function fundCompensation(uint256 challengeId) external nonReentrantEscrow {
        StoredRequestChallenge storage challenge = _challenge(challengeId);
        AVARequestCompensation.fund(
            challengeId, challenge.outcome == ResolutionOutcome.Compensate, compensations[challengeId]
        );
    }

    /// @notice The recipient may claim funded compensation after a change in source authority or evidence.
    function claimCompensation(uint256 challengeId) external nonReentrantEscrow {
        StoredRequestChallenge storage challenge = _challenge(challengeId);
        uint256 reqId = challenge.requestId;
        AVARequestCompensation.claim(challengeId, reqId, requests[reqId].effectHash, compensations[challengeId]);
    }

    function _challenge(uint256 id) private view returns (StoredRequestChallenge storage challenge) {
        challenge = requestChallenges[id];
        if (challenge.requestId == 0) revert AVACoreTypes.UnknownReference(id);
    }

    function _request(uint256 requestId) private view returns (StoredRequestRecord storage record) {
        record = requests[requestId];
        if (record.executor == address(0)) revert AVACoreTypes.UnknownReference(requestId);
    }

    // Execution compares the values already read to check consumption.
    function _requireOpen(uint256 requestId, StoredRequestRecord storage record)
        private
        view
        returns (bytes32 meaning, address executor, bytes32 responseClass, bytes32 parametersHash, uint8 flags)
    {
        flags = _requireActiveState(requestId, record, false);
        executor = record.executor;
        responseClass = _responseClass(record);
        parametersHash = record.parametersHash;
        meaning = _meaningKey(packageScopes[record.packageId].appId, executor, responseClass, parametersHash);
        if (consumedRequestIdByMeaning[meaning] != 0) revert AVACoreTypes.InvalidState(requestId);
    }

    function _requireActiveState(uint256 requestId, StoredRequestRecord storage record, bool expectConsumed)
        private
        view
        returns (uint8 flags)
    {
        flags = record.flags;
        if (
            ((flags & FLAG_CONSUMED) != 0) != expectConsumed || (flags & (FLAG_CANCELLED | FLAG_COMPLETED)) != 0
                || block.timestamp >= record.validUntil || record.withdrawalResolutionId != 0
                || record.supersededByRequestId != 0
        ) {
            revert AVACoreTypes.InvalidState(requestId);
        }
    }

    function _source(RequestInput calldata input)
        private
        view
        returns (AVAGovernanceKernel.RecognisedStateReference memory source)
    {
        if (
            input.responseClass == bytes32(0) || input.parametersHash == bytes32(0)
                || input.burdenHash == bytes32(0) || input.validUntil <= block.timestamp
                || !AVACoreTypes.hasContractCode(input.executor)
        ) revert AVACoreTypes.EmptyValue();
        source = GOVERNANCE_KERNEL.getRecognisedStateReference(input.recognisedStateId);
    }

    function _requireOriginalSource(uint256 requestId) private view {
        SUPPORT.validateSupport(requestId);
    }

    function _meaningKey(bytes32 appId, address executor, bytes32 responseClass, bytes32 parametersHash)
        private
        view
        returns (bytes32)
    {
        // A recurring action needs a distinct occurrence in its parameters. Changing the deadline
        // or burden leaves the replay key unchanged.
        return AVAExtensionHelpers.meaningKey(address(this), appId, executor, responseClass, parametersHash);
    }

    function _exactWitnessHash(
        uint256 requestId,
        bytes32 commitment,
        uint256 recognisedStateId,
        uint256 transitionId,
        bytes32 responseClass,
        bytes32 burdenHash
    ) private view returns (bytes32 h) {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, chainid())
            mstore(add(ptr, 0x20), address())
            mstore(add(ptr, 0x40), requestId)
            mstore(add(ptr, 0x60), commitment)
            mstore(add(ptr, 0x80), 0xa0)
            mstore(add(ptr, 0xa0), 1)
            mstore(add(ptr, 0xc0), recognisedStateId)
            mstore(add(ptr, 0xe0), transitionId)
            mstore(add(ptr, 0x100), commitment)
            mstore(add(ptr, 0x120), responseClass)
            mstore(add(ptr, 0x140), burdenHash)
            h := keccak256(ptr, 0x160)
        }
    }

    function _supportWitnessHash(uint256 id) private view returns (bytes32) {
        StoredRequestRecord storage record = requests[id];
        address executor = record.executor;
        if (executor == address(0)) return bytes32(0);
        if ((record.flags & FLAG_SCOPED) != 0) return scopedWitnessHashes[id];
        bytes32 appId = packageScopes[record.packageId].appId;
        bytes32 responseClass = _responseClass(record);
        bytes32 burdenHash = _burdenHash(record);
        bytes32 commitment = commitmentFor(
            appId, executor, responseClass, record.parametersHash, burdenHash, record.validUntil
        );
        return _exactWitnessHash(
            id, commitment, record.recognisedStateId, record.recognisedStateTransitionId, responseClass, burdenHash
        );
    }

    /// @dev Each entry point checks the binding before returning, either directly or during approval.
    function _bindScopedSupport(
        uint256 requestId,
        uint256 effectivePackageId,
        RequestInput calldata input,
        AVAGovernanceKernel.RecognisedStateReference memory source,
        IAVARequestPolicy.WitnessInput[] calldata witness
    ) private {
        bytes32 commitment = commitmentFor(
            source.appId, input.executor, input.responseClass, input.parametersHash, input.burdenHash, input.validUntil
        );
        IAVARequestPolicy.RequestContext memory context = IAVARequestPolicy.RequestContext({
            requestAllocation: address(this),
            requestId: requestId,
            appId: source.appId,
            workflowKey: source.workflowKey,
            packageId: effectivePackageId,
            primaryRecognisedStateId: input.recognisedStateId,
            executor: input.executor,
            responseClass: input.responseClass,
            parametersHash: input.parametersHash,
            burdenHash: input.burdenHash,
            validUntil: input.validUntil,
            commitment: commitment,
            exactCommitment: false
        });
        bytes32 witnessHash = msg.sig == this.createSupportedAndApproveRequest.selector
            ? SUPPORT.bind(context, 0, witness)
            : SUPPORT.bindAndValidate(context, witness);
        scopedWitnessHashes[requestId] = witnessHash;
        emit RequestSupportBound(requestId, witnessHash, false);
    }

    function _validateSupportExecution(uint256 requestId, StoredRequestRecord storage record) private view {
        bytes32 authorityId = record.allocatorAuthorityId;
        SUPPORT.validateExecution(
            requestId,
            IAVARequestPolicy.DecisionContext(
                roleByAuthority[authorityId], authorityId, record.allocator, uint64(block.timestamp)
            )
        );
    }
}

/// @notice Delegatecall keeps balances, storage and the original caller in the allocation contract.
library AVARequestCompensation {
    bytes32 private constant PAYMENT_DOMAIN = keccak256("ava.request-compensation.payment.v1");

    event CompensationFunded(uint256 indexed challengeId, address indexed funder, address asset, uint256 amount);
    event CompensationPaid(uint256 indexed challengeId, address indexed recipient, bytes32 paymentHash);

    function fund(
        uint256 challengeId,
        bool authorised,
        AVARequestAllocation.StoredCompensationRecord storage compensation
    ) external {
        if (!authorised || compensation.funded) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
        address assetAddr = compensation.asset;
        uint256 amount = compensation.amount;
        IAVACompensationAsset asset = IAVACompensationAsset(assetAddr);
        uint256 beforeBalance = asset.balanceOf(address(this));
        _transferAsset(
            assetAddr, abi.encodeCall(IAVACompensationAsset.transferFrom, (msg.sender, address(this), amount))
        );
        if (asset.balanceOf(address(this)) != beforeBalance + amount) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
        uint256 slot3 = 1 | (uint256(uint160(msg.sender)) << 8) | (uint256(uint64(block.timestamp)) << 168);
        assembly ("memory-safe") {
            sstore(add(compensation.slot, 3), slot3)
        }
        emit CompensationFunded(challengeId, msg.sender, assetAddr, amount);
    }

    function claim(
        uint256 challengeId,
        uint256 requestId,
        bytes32 effectHash,
        AVARequestAllocation.StoredCompensationRecord storage compensation
    ) external {
        address recipient = compensation.recipient;
        if (!compensation.funded || compensation.paid || msg.sender != recipient) {
            revert AVACoreTypes.InvalidState(challengeId);
        }
        AVARequestAllocation.RemedyTerms memory terms = AVARequestAllocation.RemedyTerms({
            asset: compensation.asset,
            recipient: recipient,
            amount: compensation.amount
        });
        IAVACompensationAsset asset = IAVACompensationAsset(terms.asset);
        uint256 recipientBefore = asset.balanceOf(recipient);
        uint256 escrowBefore = asset.balanceOf(address(this));
        uint64 paidAt = uint64(block.timestamp);
        uint256 slot1 = uint256(uint160(recipient)) | (uint256(1) << 160) | (uint256(paidAt) << 168);
        assembly ("memory-safe") {
            sstore(add(compensation.slot, 1), slot1)
        }
        bytes32 paymentHash = keccak256(
            abi.encode(
                PAYMENT_DOMAIN,
                block.chainid,
                address(this),
                challengeId,
                requestId,
                effectHash,
                terms,
                compensation.funder,
                recipient,
                paidAt
            )
        );
        compensation.paymentHash = paymentHash;
        _transferAsset(terms.asset, abi.encodeCall(IAVACompensationAsset.transfer, (recipient, terms.amount)));
        if (
            asset.balanceOf(recipient) != recipientBefore + terms.amount
                || asset.balanceOf(address(this)) != escrowBefore - terms.amount
        ) revert AVACoreTypes.InvalidState(challengeId);
        emit CompensationPaid(challengeId, recipient, paymentHash);
    }

    function _transferAsset(address asset, bytes memory data) private {
        bool ok;
        assembly ("memory-safe") {
            let callOk := call(gas(), asset, 0, add(data, 0x20), mload(data), 0x00, 0x20)
            let rds := returndatasize()
            ok := and(callOk, or(iszero(rds), and(eq(rds, 0x20), eq(mload(0x00), 1))))
        }
        if (!ok) revert AVACoreTypes.InvalidState(0);
    }
}
