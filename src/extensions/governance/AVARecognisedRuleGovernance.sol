// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAAuthorityMatrix} from "../../core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "../../core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../core/AVACoreRulePackageRegistry.sol";
import {AVAEvidenceRegistry} from "../../core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../../core/AVAGovernanceKernel.sol";
import {AVAIdentityRegistry} from "../../core/AVAIdentityRegistry.sol";
import {AVARecognitionDependencies} from "../../core/AVARecognitionDependencies.sol";
import {IAVAAuthorityPolicyModule} from "../../core/interfaces/IAVACoreRuleModules.sol";
import {IAVARuleGovernance} from "../../core/interfaces/IAVARuleGovernance.sol";
import {IAVARuleRevisionPolicy} from "../../core/interfaces/IAVARuleRevisionPolicy.sol";
import {RuleModuleIdentity} from "../../interfaces/IRuleModuleIdentity.sol";
import {AVAExtensionHelpers} from "../shared/AVAExtensionHelpers.sol";

/// @notice A recognised proposal supports a separate decision to revise the rules.
contract AVARecognisedRuleGovernance is IAVARuleGovernance, RuleModuleIdentity {
    bytes32 public constant ACTION_PROPOSE_RULE_REVISION = keccak256("ava.extension.rule-governance.propose.v1");
    bytes32 public constant ACTION_REVISE_RULE = keccak256("ava.extension.rule-governance.revise.v1");
    bytes32 public constant RULE_REVISION_OBJECT = keccak256("ava.rule-revision.proposal.v1");
    bytes32 private constant CORRECTION_DOMAIN = keccak256("ava.rule-revision.corrective-proposal.v1");

    struct ProposalInput {
        uint256 sourceStateId;
        uint256 expectedSourceTransitionId;
        uint256 expectedTargetPackageId;
        uint256 correctionOfAppliedProposal;
    }

    struct ProposalRecord {
        uint256 id;
        bytes32 appId;
        bytes32 targetWorkflowKey;
        uint256 sourceStateId;
        uint256 sourceObjectId;
        uint256 sourceTransitionId;
        uint256 governancePackageId;
        uint256 expectedTargetPackageId;
        bytes32 sourceSubjectId;
        bytes32 revisionCommitment;
        bytes32 proposalCommitment;
        uint64 proposedVersion;
        bytes32 proposedAuthorityId;
        bytes32 proposedRoleKey;
        uint256 correctionOfAppliedProposal;
        address proposer;
        bytes32 proposerRoleKey;
        bytes32 proposerAuthorityId;
        address recognisedBy;
        address sourceDecisionActor;
        uint64 recognisedAt;
        uint64 submittedAt;
        uint256 ratificationId;
        uint256 activationId;
    }

    struct RatificationRecord {
        uint256 id;
        uint256 proposalId;
        uint256 sourceStateId;
        uint256 sourceTransitionId;
        uint256 governancePackageId;
        uint256 previousPackageId;
        bytes32 revisionCommitment;
        address actor;
        bytes32 actorRoleKey;
        bytes32 actorAuthorityId;
        uint64 ratifiedAt;
    }

    struct ActivationRecord {
        uint256 id;
        uint256 proposalId;
        uint256 ratificationId;
        bytes32 appId;
        bytes32 targetWorkflowKey;
        uint256 sourceStateId;
        uint256 sourceTransitionId;
        uint256 governancePackageId;
        uint256 previousPackageId;
        uint256 replacementPackageId;
        bytes32 revisionCommitment;
        uint256 correctionOfAppliedProposal;
        address actor;
        bytes32 actorAuthorityId;
        uint64 activatedAt;
    }

    uint8 private constant FLAG_SOURCE_SUBJECT_EQ_PROPOSER_AUTH = 1 << 0;
    uint8 private constant FLAG_TARGET_EQ_GOV_WORKFLOW = 1 << 1;
    uint8 private constant FLAG_PROPOSED_AUTH_EQ_PROPOSER_AUTH = 1 << 2;
    uint8 private constant FLAG_PROPOSED_ROLE_EQ_PROPOSER_ROLE = 1 << 3;

    struct StoredProposalRecord {
        bytes32 appId;
        // Flags tell the reader which workflow, authority and role values to reuse.
        uint40 sourceStateId;
        uint40 sourceObjectId;
        uint40 sourceTransitionId;
        uint40 governancePackageId;
        uint40 expectedTargetPackageId;
        uint32 proposedVersion;
        uint8 flags;
        address proposer;
        uint48 submittedAt;
        // Execution records the result. Only corrective proposals link to an earlier proposal.
        uint48 correctionOfAppliedProposal;
        uint48 ratificationId;
        uint40 replacementPackageId;
        bytes32 revisionCommitment;
        bytes32 proposerRoleKey;
        bytes32 proposerAuthorityId;
        // Read shared fields through the flags above instead of storing a second copy.
        bytes32 targetWorkflowKey;
        bytes32 sourceSubjectId;
        bytes32 proposedAuthorityId;
        bytes32 proposedRoleKey;
    }

    struct StoredRatificationRecord {
        uint32 proposalId;
        address actor;
        uint64 ratifiedAt;
        bytes32 actorRoleKey;
        bytes32 actorAuthorityId;
    }

    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    address public immutable RULE_PACKAGE_REGISTRY;
    bytes32 public immutable GOVERNANCE_WORKFLOW_KEY;
    AVAAuthorityMatrix private immutable AUTHORITY_MATRIX;
    AVAIdentityRegistry private immutable IDENTITY_REGISTRY;
    AVAEvidenceRegistry private immutable EVIDENCE_REGISTRY;
    AVARecognitionDependencies private immutable DEPENDENCIES;
    bytes32 private immutable MODULE_CONFIG_HASH;
    mapping(uint256 => StoredProposalRecord) private proposals;
    mapping(uint256 => StoredRatificationRecord) private ratifications;
    mapping(uint256 => uint256) public proposalIdBySourceState;
    uint256 public nextProposalId = 1;
    uint256 public nextRatificationId = 1;
    uint256 private constant GOVERNANCE_LOCK_SLOT = 1;
    uint256 private constant EXECUTING_COMMITMENT_SLOT = 2;
    uint256 private constant EXECUTING_PROPOSAL_SLOT = 3;

    event RuleRevisionProposed(
        uint256 indexed proposalId, uint256 indexed sourceStateId, bytes32 indexed appId, bytes32 commitment
    );
    event RuleRevisionRatified(uint256 indexed ratificationId, uint256 indexed proposalId, address indexed actor);
    event RuleRevisionActivated(
        uint256 indexed activationId, uint256 indexed proposalId, uint256 indexed replacementPackageId
    );

    constructor(AVAGovernanceKernel kernel, bytes32 governanceWorkflowKey) {
        if (!AVACoreTypes.hasContractCode(address(kernel)) || governanceWorkflowKey == bytes32(0)) {
            revert AVACoreTypes.EmptyValue();
        }
        address rulePackageRegistry = address(kernel.RULE_PACKAGE_REGISTRY());
        GOVERNANCE_KERNEL = kernel;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry;
        GOVERNANCE_WORKFLOW_KEY = governanceWorkflowKey;
        AUTHORITY_MATRIX = kernel.AUTHORITY_MATRIX();
        IDENTITY_REGISTRY = kernel.IDENTITY_REGISTRY();
        EVIDENCE_REGISTRY = kernel.EVIDENCE_REGISTRY();
        DEPENDENCIES = kernel.DEPENDENCIES();
        MODULE_CONFIG_HASH = keccak256(abi.encode(address(kernel), rulePackageRegistry, governanceWorkflowKey));
    }

    modifier nonReentrant() {
        uint256 locked;
        assembly ("memory-safe") {
            locked := tload(GOVERNANCE_LOCK_SLOT)
        }
        if (locked != 0) revert AVACoreTypes.InvalidState(0);
        assembly ("memory-safe") {
            tstore(GOVERNANCE_LOCK_SLOT, 1)
        }
        _;
        assembly ("memory-safe") {
            tstore(GOVERNANCE_LOCK_SLOT, 0)
        }
    }

    /// @notice Use this hash for both objectCommitment and metadataHash. A correction also binds
    ///         the proposal it corrects. An ordinary proposal uses the revision commitment directly.
    function proposalCommitmentFor(bytes32 revisionHash, uint256 correctionOfAppliedProposal)
        public
        view
        returns (bytes32)
    {
        if (correctionOfAppliedProposal == 0) return revisionHash;
        bytes32 domain = CORRECTION_DOMAIN;
        bytes32 commitment;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, domain)
            mstore(add(ptr, 0x20), chainid())
            mstore(add(ptr, 0x40), address())
            mstore(add(ptr, 0x60), revisionHash)
            mstore(add(ptr, 0x80), correctionOfAppliedProposal)
            commitment := keccak256(ptr, 0xa0)
        }
        return commitment;
    }

    function registerProposal(
        ProposalInput calldata input,
        AVACoreRulePackageRegistry.PackageRegistrationInput calldata proposed,
        AVACoreRulePackageRegistry.ModuleBinding[] calldata bindings,
        bytes32 proposerRoleKey,
        bytes32 proposerAuthorityId
    ) external nonReentrant returns (uint256 id) {
        AVACoreRulePackageRegistry registry = AVACoreRulePackageRegistry(RULE_PACKAGE_REGISTRY);
        AVAGovernanceKernel.RecognisedStateReference memory source =
            GOVERNANCE_KERNEL.getRecognisedStateReference(input.sourceStateId);
        if (
            source.appId != proposed.appId || source.workflowKey != GOVERNANCE_WORKFLOW_KEY
                || proposalIdBySourceState[source.id] != 0
        ) revert AVACoreTypes.InvalidState(source.id);
        (
            AVACoreRulePackageRegistry.VerifiedPackageContext memory govPkg,
            address authorityPolicy,
            address ruleRevision
        ) = _requireSource(source, input.expectedSourceTransitionId, 0);
        (
            uint256 activeGovPackageId,
            uint256 activeTargetPackageId,
            AVACoreRulePackageRegistry.VerifiedPackageContext memory verifiedTarget
        ) = _requireSealedPair(proposed.appId, proposed.workflowKey, govPkg, ruleRevision);
        if (activeGovPackageId != source.packageId) revert AVACoreTypes.InvalidState(source.id);
        _requireRevisionContinuation(proposed.workflowKey, bindings);
        if (input.expectedTargetPackageId != activeTargetPackageId) {
            revert AVACoreTypes.InvalidState(input.expectedTargetPackageId);
        }
        AVACoreRulePackageRegistry.VerifiedPackageContext memory previous = verifiedTarget;
        if (
            previous.appId != proposed.appId || previous.workflowKey != proposed.workflowKey
                || proposed.version != previous.version + 1 || proposed.compatibilityKey != previous.compatibilityKey
        ) revert AVACoreTypes.InvalidState(previous.packageId);
        bytes32 revisionHash = registry.revisionCommitment(proposed, previous.packageId, bindings);
        bytes32 proposalHash = proposalCommitmentFor(revisionHash, input.correctionOfAppliedProposal);
        (AVAGovernanceKernel.GovernedObjectReference memory object, bytes32 objectCommitment, bytes32 metadataHash) =
            GOVERNANCE_KERNEL.getGovernedObjectCommitmentReference(source.governedObjectId);
        if (
            object.objectTypeKey != RULE_REVISION_OBJECT || objectCommitment != proposalHash
                || metadataHash != proposalHash
        ) revert AVACoreTypes.InvalidState(object.id);
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, source.appId, proposerRoleKey, ACTION_PROPOSE_RULE_REVISION, proposerAuthorityId
        );
        bool sameSubject = source.subjectId == proposerAuthorityId;
        if (!sameSubject) _requireProposer(source.subjectId, source.appId, msg.sender);
        if (input.correctionOfAppliedProposal != 0) {
            StoredProposalRecord storage predecessor = _proposal(input.correctionOfAppliedProposal);
            if (
                predecessor.ratificationId == 0 || predecessor.appId != proposed.appId
                    || _targetWorkflowKey(predecessor) != proposed.workflowKey || predecessor.sourceStateId == source.id
            ) revert AVACoreTypes.InvalidState(input.correctionOfAppliedProposal);
        }
        _validateAuthority(
            source,
            authorityPolicy,
            object.objectTypeKey,
            ACTION_PROPOSE_RULE_REVISION,
            proposerRoleKey,
            proposerAuthorityId,
            proposalHash,
            msg.sender
        );
        if (
            (source.id | object.id | source.lastTransitionId | source.packageId | previous.packageId) > type(uint40).max
                || input.correctionOfAppliedProposal > type(uint48).max || proposed.version > type(uint32).max
                || block.timestamp > type(uint48).max || nextProposalId > type(uint32).max
        ) revert AVACoreTypes.InvalidState(source.id);
        uint8 flags;
        if (sameSubject) flags |= FLAG_SOURCE_SUBJECT_EQ_PROPOSER_AUTH;
        if (proposed.workflowKey == GOVERNANCE_WORKFLOW_KEY) flags |= FLAG_TARGET_EQ_GOV_WORKFLOW;
        if (proposed.authorityId == proposerAuthorityId) flags |= FLAG_PROPOSED_AUTH_EQ_PROPOSER_AUTH;
        if (proposed.roleKey == proposerRoleKey) flags |= FLAG_PROPOSED_ROLE_EQ_PROPOSER_ROLE;
        id = nextProposalId++;
        StoredProposalRecord storage proposal = proposals[id];
        proposal.appId = source.appId;
        proposal.sourceStateId = uint40(source.id);
        proposal.sourceObjectId = uint40(object.id);
        proposal.sourceTransitionId = uint40(source.lastTransitionId);
        proposal.governancePackageId = uint40(source.packageId);
        proposal.expectedTargetPackageId = uint40(previous.packageId);
        proposal.proposedVersion = uint32(proposed.version);
        proposal.flags = flags;
        proposal.proposer = msg.sender;
        proposal.submittedAt = uint48(block.timestamp);
        if (input.correctionOfAppliedProposal != 0) {
            proposal.correctionOfAppliedProposal = uint48(input.correctionOfAppliedProposal);
        }
        proposal.revisionCommitment = revisionHash;
        proposal.proposerRoleKey = proposerRoleKey;
        proposal.proposerAuthorityId = proposerAuthorityId;
        if ((flags & FLAG_TARGET_EQ_GOV_WORKFLOW) == 0) proposal.targetWorkflowKey = proposed.workflowKey;
        if ((flags & FLAG_SOURCE_SUBJECT_EQ_PROPOSER_AUTH) == 0) proposal.sourceSubjectId = source.subjectId;
        if ((flags & FLAG_PROPOSED_AUTH_EQ_PROPOSER_AUTH) == 0) proposal.proposedAuthorityId = proposed.authorityId;
        if ((flags & FLAG_PROPOSED_ROLE_EQ_PROPOSER_ROLE) == 0) proposal.proposedRoleKey = proposed.roleKey;
        proposalIdBySourceState[source.id] = id;
        emit RuleRevisionProposed(id, source.id, source.appId, proposalHash);
    }

    /// @notice The governing policy in force before activation ratifies the change. Both receipts commit together.
    function executeProposal(
        uint256 proposalId,
        AVACoreRulePackageRegistry.PackageRegistrationInput calldata proposed,
        AVACoreRulePackageRegistry.ModuleBinding[] calldata bindings,
        bytes32 reviserRoleKey,
        bytes32 reviserAuthorityId
    ) external nonReentrant returns (uint256 replacementPackageId) {
        StoredProposalRecord storage proposal = _proposal(proposalId);
        if (proposal.ratificationId != 0) revert AVACoreTypes.InvalidState(proposalId);
        AVACoreRulePackageRegistry registry = AVACoreRulePackageRegistry(RULE_PACKAGE_REGISTRY);
        bytes32 appId = proposal.appId;
        uint256 govPackageId = proposal.governancePackageId;
        bytes32 targetWorkflowKey = _targetWorkflowKey(proposal);
        (
            AVACoreRulePackageRegistry.VerifiedPackageContext memory governing,
            address authorityPolicy,
            address ruleRevision
        ) = _loadGoverningModules(govPackageId);
        (
            uint256 activeGovPackageId,
            uint256 activeTargetPackageId,
            AVACoreRulePackageRegistry.VerifiedPackageContext memory verifiedTarget
        ) = _requireSealedPair(appId, targetWorkflowKey, governing, ruleRevision);
        uint256 expectedTargetPackageId = proposal.expectedTargetPackageId;
        bytes32 revisionCommitment = proposal.revisionCommitment;
        if (
            proposed.appId != appId || proposed.workflowKey != targetWorkflowKey
                || proposed.version != proposal.proposedVersion
                || proposed.authorityId != _proposedAuthorityId(proposal)
                || proposed.roleKey != _proposedRoleKey(proposal) || activeGovPackageId != govPackageId
                || activeTargetPackageId != expectedTargetPackageId
        ) revert AVACoreTypes.InvalidState(proposalId);
        AVAGovernanceKernel.RecognisedStateReference memory source =
            GOVERNANCE_KERNEL.getRecognisedStateReference(proposal.sourceStateId);
        _requireSource(source, proposal.sourceTransitionId, govPackageId);
        address proposer = proposal.proposer;
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            proposer, appId, proposal.proposerRoleKey, ACTION_PROPOSE_RULE_REVISION, proposal.proposerAuthorityId
        );
        if ((proposal.flags & FLAG_SOURCE_SUBJECT_EQ_PROPOSER_AUTH) == 0) {
            _requireProposer(proposal.sourceSubjectId, appId, proposer);
        }
        AUTHORITY_MATRIX.requireAuthorisedSubject(
            msg.sender, appId, reviserRoleKey, ACTION_REVISE_RULE, reviserAuthorityId
        );
        bytes32 proposalHash = proposalCommitmentFor(revisionCommitment, proposal.correctionOfAppliedProposal);
        _validateAuthority(
            source,
            authorityPolicy,
            RULE_REVISION_OBJECT,
            ACTION_REVISE_RULE,
            reviserRoleKey,
            reviserAuthorityId,
            proposalHash,
            msg.sender
        );
        AVACoreRulePackageRegistry.VerifiedPackageContext memory previous = verifiedTarget;
        IAVARuleRevisionPolicy(ruleRevision)
            .validateRuleRevision(
                _revisionContext(
                    proposalId,
                    proposal,
                    proposalHash,
                    governing.authorityId,
                    previous.authorityId,
                    reviserRoleKey,
                    reviserAuthorityId
                )
            );
        uint256 ratificationId = nextRatificationId++;
        if (ratificationId > type(uint48).max) {
            revert AVACoreTypes.InvalidState(proposalId);
        }
        ratifications[ratificationId] = StoredRatificationRecord({
            proposalId: uint32(proposalId),
            actor: msg.sender,
            ratifiedAt: uint64(block.timestamp),
            actorRoleKey: reviserRoleKey,
            actorAuthorityId: reviserAuthorityId
        });
        assembly ("memory-safe") {
            tstore(EXECUTING_COMMITMENT_SLOT, revisionCommitment)
            tstore(EXECUTING_PROPOSAL_SLOT, proposalId)
        }
        replacementPackageId = registry.supersedeRulePackage(proposed, expectedTargetPackageId, bindings);
        GOVERNANCE_KERNEL.inheritGovernedPackageBindings(expectedTargetPackageId, replacementPackageId);
        assembly ("memory-safe") {
            tstore(EXECUTING_COMMITMENT_SLOT, 0)
            tstore(EXECUTING_PROPOSAL_SLOT, 0)
        }
        if (replacementPackageId > type(uint40).max) revert AVACoreTypes.InvalidState(proposalId);
        proposal.ratificationId = uint48(ratificationId);
        proposal.replacementPackageId = uint40(replacementPackageId);
        emit RuleRevisionRatified(ratificationId, proposalId, msg.sender);
        emit RuleRevisionActivated(ratificationId, proposalId, replacementPackageId);
    }

    /// @notice Keep source correction available on both the governing and target workflows.
    function validateGovernanceEnrollment(bytes32 appId, bytes32 workflowKey, uint256 packageId) external view {
        if (msg.sender != RULE_PACKAGE_REGISTRY) revert AVACoreTypes.InvalidState(packageId);
        AVACoreRulePackageRegistry registry = AVACoreRulePackageRegistry(RULE_PACKAGE_REGISTRY);
        if (registry.getActivePackageId(appId, workflowKey) != packageId) revert AVACoreTypes.InvalidState(packageId);
        _requireGoverningBindings(appId, 0, address(0));
        if (workflowKey != GOVERNANCE_WORKFLOW_KEY) {
            registry.getVerifiedPackageContext(packageId);
            _requireCorrectionBindings(packageId);
            if (registry.governanceController(appId, GOVERNANCE_WORKFLOW_KEY) != address(this)) {
                revert AVACoreTypes.InvalidState(packageId);
            }
        }
    }

    function _requireRevisionContinuation(
        bytes32 workflowKey,
        AVACoreRulePackageRegistry.ModuleBinding[] calldata bindings
    ) private view {
        if (workflowKey != GOVERNANCE_WORKFLOW_KEY) return;
        uint256 len = bindings.length;
        for (uint256 i; i < len;) {
            if (
                bindings[i].capabilityKey == AVACapabilityKeys.RULE_REVISION
                    && address(bindings[i].module) != address(0)
            ) return;
            unchecked {
                ++i;
            }
        }
        revert AVACoreTypes.InvalidState(0);
    }

    function _requireGoverningBindings(bytes32 appId, uint256 verifiedPackageId, address verifiedRuleRevision)
        private
        view
        returns (uint256 packageId)
    {
        AVACoreRulePackageRegistry registry = AVACoreRulePackageRegistry(RULE_PACKAGE_REGISTRY);
        packageId = registry.getActivePackageId(appId, GOVERNANCE_WORKFLOW_KEY);
        if (packageId == verifiedPackageId) {
            if (verifiedRuleRevision == address(0)) revert AVACoreTypes.UnknownReference(packageId);
        } else {
            registry.getModule(packageId, AVACapabilityKeys.RULE_REVISION);
        }
        _requireCorrectionBindings(packageId);
    }

    function _requireCorrectionBindings(uint256 packageId) private view {
        address requester = GOVERNANCE_KERNEL.sourceBoundTransitionRequesterByPackage(packageId);
        if (requester == address(0)) revert AVACoreTypes.InvalidState(packageId);
        address guard = address(GOVERNANCE_KERNEL.transitionGuardByPackage(packageId));
        bytes32 expectedReqIdentity = GOVERNANCE_KERNEL.sourceBoundTransitionRequesterIdentityByPackage(packageId);
        if (guard != requester && !AVAExtensionHelpers.wrapsTransitionGuard(guard, requester, expectedReqIdentity)) {
            revert AVACoreTypes.InvalidState(packageId);
        }
        _requireStableModuleIdentity(requester, expectedReqIdentity);
        bytes32 expectedGuardIdentity = GOVERNANCE_KERNEL.transitionGuardIdentityByPackage(packageId);
        if (guard != requester || expectedGuardIdentity != expectedReqIdentity) {
            _requireStableModuleIdentity(guard, expectedGuardIdentity);
        }
        address hook = address(GOVERNANCE_KERNEL.postTransitionHookByPackage(packageId));
        if (hook != address(0)) {
            _requireStableModuleIdentity(hook, GOVERNANCE_KERNEL.postTransitionHookIdentityByPackage(packageId));
        }
    }

    function _requireStableModuleIdentity(address module, bytes32 expectedIdentityHash) private view {
        if (RuleModuleIdentity(module).moduleIdentityHash() != expectedIdentityHash) {
            revert AVACoreTypes.InvalidState(0);
        }
    }

    function validateRuleRevision(bytes32 commitment) external view {
        uint256 locked;
        bytes32 activeCommitment;
        uint256 activeProposalId;
        assembly ("memory-safe") {
            locked := tload(GOVERNANCE_LOCK_SLOT)
            activeCommitment := tload(EXECUTING_COMMITMENT_SLOT)
            activeProposalId := tload(EXECUTING_PROPOSAL_SLOT)
        }
        if (msg.sender != RULE_PACKAGE_REGISTRY || locked == 0 || activeCommitment == bytes32(0)) {
            revert AVACoreTypes.NotAuthorised(msg.sender, ACTION_REVISE_RULE);
        }
        if (commitment == bytes32(0) || commitment != activeCommitment) {
            revert AVACoreTypes.InvalidState(activeProposalId);
        }
    }

    function nextActivationId() external view returns (uint256) {
        return nextRatificationId;
    }

    function getProposal(uint256 id) external view returns (ProposalRecord memory) {
        StoredProposalRecord storage p = _proposal(id);
        uint256 sourceStateId = p.sourceStateId;
        uint256 sourceTransitionId = p.sourceTransitionId;
        bytes32 revisionHash = p.revisionCommitment;
        uint256 correctionOf = p.correctionOfAppliedProposal;
        uint256 ratificationId = p.ratificationId;
        (address recognisedBy, address sourceDecisionActor, uint64 recognisedAt) =
            _sourceRecognitionMeta(sourceStateId, sourceTransitionId);
        return ProposalRecord({
            id: id,
            appId: p.appId,
            targetWorkflowKey: _targetWorkflowKey(p),
            sourceStateId: sourceStateId,
            sourceObjectId: p.sourceObjectId,
            sourceTransitionId: sourceTransitionId,
            governancePackageId: p.governancePackageId,
            expectedTargetPackageId: p.expectedTargetPackageId,
            sourceSubjectId: _sourceSubjectId(p),
            revisionCommitment: revisionHash,
            proposalCommitment: proposalCommitmentFor(revisionHash, correctionOf),
            proposedVersion: p.proposedVersion,
            proposedAuthorityId: _proposedAuthorityId(p),
            proposedRoleKey: _proposedRoleKey(p),
            correctionOfAppliedProposal: correctionOf,
            proposer: p.proposer,
            proposerRoleKey: p.proposerRoleKey,
            proposerAuthorityId: p.proposerAuthorityId,
            recognisedBy: recognisedBy,
            sourceDecisionActor: sourceDecisionActor,
            recognisedAt: recognisedAt,
            submittedAt: p.submittedAt,
            ratificationId: ratificationId,
            activationId: ratificationId
        });
    }

    function getRatification(uint256 id) external view returns (RatificationRecord memory) {
        StoredRatificationRecord storage r = ratifications[id];
        if (r.proposalId == 0) revert AVACoreTypes.UnknownReference(id);
        StoredProposalRecord storage p = proposals[r.proposalId];
        return RatificationRecord({
            id: id,
            proposalId: r.proposalId,
            sourceStateId: p.sourceStateId,
            sourceTransitionId: p.sourceTransitionId,
            governancePackageId: p.governancePackageId,
            previousPackageId: p.expectedTargetPackageId,
            revisionCommitment: p.revisionCommitment,
            actor: r.actor,
            actorRoleKey: r.actorRoleKey,
            actorAuthorityId: r.actorAuthorityId,
            ratifiedAt: r.ratifiedAt
        });
    }

    function getActivation(uint256 id) external view returns (ActivationRecord memory) {
        StoredRatificationRecord storage r = ratifications[id];
        if (r.proposalId == 0) revert AVACoreTypes.UnknownReference(id);
        StoredProposalRecord storage p = proposals[r.proposalId];
        return ActivationRecord({
            id: id,
            proposalId: r.proposalId,
            ratificationId: id,
            appId: p.appId,
            targetWorkflowKey: _targetWorkflowKey(p),
            sourceStateId: p.sourceStateId,
            sourceTransitionId: p.sourceTransitionId,
            governancePackageId: p.governancePackageId,
            previousPackageId: p.expectedTargetPackageId,
            replacementPackageId: p.replacementPackageId,
            revisionCommitment: p.revisionCommitment,
            correctionOfAppliedProposal: p.correctionOfAppliedProposal,
            actor: r.actor,
            actorAuthorityId: r.actorAuthorityId,
            activatedAt: r.ratifiedAt
        });
    }

    function _loadGoverningModules(uint256 packageId)
        private
        view
        returns (
            AVACoreRulePackageRegistry.VerifiedPackageContext memory context,
            address authorityPolicy,
            address ruleRevision
        )
    {
        bytes32[] memory keys = new bytes32[](2);
        keys[0] = AVACapabilityKeys.AUTHORITY_POLICY;
        keys[1] = AVACapabilityKeys.RULE_REVISION;
        address[] memory modules;
        (context, modules) = AVACoreRulePackageRegistry(RULE_PACKAGE_REGISTRY).getVerifiedModulesCompact(packageId, keys);
        authorityPolicy = modules[0];
        ruleRevision = modules[1];
    }

    function _requireSource(
        AVAGovernanceKernel.RecognisedStateReference memory source,
        uint256 transitionId,
        uint256 verifiedPackageId
    )
        private
        view
        returns (
            AVACoreRulePackageRegistry.VerifiedPackageContext memory pkg,
            address authorityPolicy,
            address ruleRevision
        )
    {
        if (
            transitionId == 0 || source.lastTransitionId != transitionId
                || source.stage != AVACoreTypes.Stage.Verification
                || (source.status != AVACoreTypes.RecognisedStateStatus.Vested
                    && source.status != AVACoreTypes.RecognisedStateStatus.Restored)
        ) revert AVACoreTypes.InvalidState(source.id);
        DEPENDENCIES.requireCurrentForVerifiedObject(source.governedObjectId, source.appId);
        if (source.packageId != verifiedPackageId) {
            (pkg, authorityPolicy, ruleRevision) = _loadGoverningModules(source.packageId);
        }
        // Callers check the source subject through proposer authority or, for a different subject, an explicit account match.
        (bytes32 evAppId, bytes32 evWorkflowKey,,,) =
            EVIDENCE_REGISTRY.requireUsableEvidenceReferenceForPackage(source.evidenceReceiptId, source.packageId);
        if (evAppId != source.appId || evWorkflowKey != source.workflowKey) {
            revert AVACoreTypes.InvalidState(source.evidenceReceiptId);
        }
    }

    function _requireProposer(bytes32 subjectId, bytes32 appId, address proposer) private view {
        AVAIdentityRegistry.SubjectContext memory subject = IDENTITY_REGISTRY.requireActiveSubjectContext(subjectId, appId);
        if (subject.account != proposer) {
            revert AVACoreTypes.SubjectMismatch(subjectId, bytes32(uint256(uint160(proposer))));
        }
    }

    function _requireSealedPair(
        bytes32 appId,
        bytes32 targetWorkflowKey,
        AVACoreRulePackageRegistry.VerifiedPackageContext memory verifiedGovPkg,
        address verifiedRuleRevision
    )
        private
        view
        returns (
            uint256 activeGovPackageId,
            uint256 activeTargetPackageId,
            AVACoreRulePackageRegistry.VerifiedPackageContext memory targetPkg
        )
    {
        activeGovPackageId = _requireGoverningBindings(appId, verifiedGovPkg.packageId, verifiedRuleRevision);
        AVACoreRulePackageRegistry registry = AVACoreRulePackageRegistry(RULE_PACKAGE_REGISTRY);
        bool distinctWorkflow = targetWorkflowKey != GOVERNANCE_WORKFLOW_KEY;
        // A self-revision uses the bindings already checked for the governing workflow.
        if (distinctWorkflow) {
            activeTargetPackageId = registry.getActivePackageId(appId, targetWorkflowKey);
            targetPkg = registry.getVerifiedPackageContext(activeTargetPackageId);
            _requireCorrectionBindings(activeTargetPackageId);
        } else {
            activeTargetPackageId = activeGovPackageId;
            if (activeGovPackageId == verifiedGovPkg.packageId) {
                targetPkg = verifiedGovPkg;
            }
        }
        if (
            registry.governanceController(appId, targetWorkflowKey) != address(this)
                || (distinctWorkflow && registry.governanceController(appId, GOVERNANCE_WORKFLOW_KEY) != address(this))
        ) revert AVACoreTypes.InvalidState(0);
    }

    function _validateAuthority(
        AVAGovernanceKernel.RecognisedStateReference memory source,
        address authorityPolicy,
        bytes32 objectTypeKey,
        bytes32 actionKey,
        bytes32 roleKey,
        bytes32 authorityId,
        bytes32 decisionHash,
        address actor
    ) private view {
        if (authorityPolicy == address(0)) revert AVACoreTypes.UnknownReference(source.packageId);
        IAVAAuthorityPolicyModule(authorityPolicy)
            .validateAuthority(
                IAVAAuthorityPolicyModule.AuthorityContext({
                    appId: source.appId,
                    workflowKey: source.workflowKey,
                    packageId: source.packageId,
                    actionKey: actionKey,
                    roleKey: roleKey,
                    stage: AVACoreTypes.Stage.Verification,
                    objectTypeKey: objectTypeKey,
                    targetId: source.governedObjectId,
                    targetSubjectId: source.subjectId,
                    authorityId: authorityId,
                    decisionHash: decisionHash,
                    actor: actor
                })
            );
    }

    function _sourceRecognitionMeta(uint256 sourceStateId, uint256 sourceTransitionId)
        private
        view
        returns (address recognisedBy, address sourceDecisionActor, uint64 recognisedAt)
    {
        AVACoreTypes.RecognisedStateRecord memory sourceState = GOVERNANCE_KERNEL.getRecognisedState(sourceStateId);
        address kernelAddr = address(GOVERNANCE_KERNEL);
        bytes4 trSel = AVAGovernanceKernel.getRecognisedStateTransition.selector;
        // Read only the fixed head of RecognisedStateTransitionRecord (through createdAt at 0x240)
        // to skip dynamic string reasonURI decoding and allocation.
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, trSel)
            mstore(add(ptr, 0x04), sourceTransitionId)
            let ok := staticcall(gas(), kernelAddr, ptr, 0x24, ptr, 0x260)
            if iszero(ok) {
                let rds := returndatasize()
                returndatacopy(ptr, 0, rds)
                revert(ptr, rds)
            }
            if or(lt(returndatasize(), 0x260), iszero(eq(mload(ptr), 0x20))) { revert(0, 0) }
            let rawActor := mload(add(ptr, 0x220))
            let rawTime := mload(add(ptr, 0x240))
            if or(shr(160, rawActor), shr(64, rawTime)) { revert(0, 0) }
            sourceDecisionActor := rawActor
            recognisedAt := rawTime
        }
        return (sourceState.createdBy, sourceDecisionActor, recognisedAt);
    }

    function _revisionContext(
        uint256 proposalId,
        StoredProposalRecord storage p,
        bytes32 proposalHash,
        bytes32 governanceAuthority,
        bytes32 targetAuthority,
        bytes32 roleKey,
        bytes32 authorityId
    ) private view returns (IAVARuleRevisionPolicy.RuleRevisionContext memory) {
        uint256 sourceStateId = p.sourceStateId;
        uint256 sourceTransitionId = p.sourceTransitionId;
        (address recognisedBy, address sourceDecisionActor, uint64 recognisedAt) =
            _sourceRecognitionMeta(sourceStateId, sourceTransitionId);
        return IAVARuleRevisionPolicy.RuleRevisionContext({
            appId: p.appId,
            governingWorkflowKey: GOVERNANCE_WORKFLOW_KEY,
            targetWorkflowKey: _targetWorkflowKey(p),
            governancePackageId: p.governancePackageId,
            targetPackageId: p.expectedTargetPackageId,
            oldGovernanceAuthorityId: governanceAuthority,
            oldTargetAuthorityId: targetAuthority,
            proposalId: proposalId,
            sourceStateId: sourceStateId,
            sourceObjectId: p.sourceObjectId,
            sourceTransitionId: sourceTransitionId,
            sourceSubjectId: _sourceSubjectId(p),
            revisionCommitment: p.revisionCommitment,
            proposalCommitment: proposalHash,
            proposedVersion: p.proposedVersion,
            proposedAuthorityId: _proposedAuthorityId(p),
            proposedRoleKey: _proposedRoleKey(p),
            correctionOfAppliedProposal: p.correctionOfAppliedProposal,
            proposer: p.proposer,
            proposerAuthorityId: p.proposerAuthorityId,
            recognisedBy: recognisedBy,
            sourceDecisionActor: sourceDecisionActor,
            actor: msg.sender,
            actorRoleKey: roleKey,
            actorAuthorityId: authorityId,
            recognisedAt: recognisedAt,
            submittedAt: p.submittedAt,
            evaluatedAt: uint64(block.timestamp)
        });
    }

    function _targetWorkflowKey(StoredProposalRecord storage p) private view returns (bytes32) {
        return (p.flags & FLAG_TARGET_EQ_GOV_WORKFLOW) != 0 ? GOVERNANCE_WORKFLOW_KEY : p.targetWorkflowKey;
    }

    function _sourceSubjectId(StoredProposalRecord storage p) private view returns (bytes32) {
        return (p.flags & FLAG_SOURCE_SUBJECT_EQ_PROPOSER_AUTH) != 0 ? p.proposerAuthorityId : p.sourceSubjectId;
    }

    function _proposedAuthorityId(StoredProposalRecord storage p) private view returns (bytes32) {
        return (p.flags & FLAG_PROPOSED_AUTH_EQ_PROPOSER_AUTH) != 0 ? p.proposerAuthorityId : p.proposedAuthorityId;
    }

    function _proposedRoleKey(StoredProposalRecord storage p) private view returns (bytes32) {
        return (p.flags & FLAG_PROPOSED_ROLE_EQ_PROPOSER_ROLE) != 0 ? p.proposerRoleKey : p.proposedRoleKey;
    }

    function _proposal(uint256 id) private view returns (StoredProposalRecord storage proposal) {
        proposal = proposals[id];
        if (proposal.appId == bytes32(0)) revert AVACoreTypes.UnknownReference(id);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return MODULE_CONFIG_HASH;
    }
}
