// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {DefaultCoreAllocationPolicyModule} from "../src/core/modules/DefaultAVACoreRuleModules.sol";
import {IAVADecisionPolicy} from "../src/core/interfaces/IAVADecisionPolicy.sol";
import {IAVARequestPolicy} from "../src/core/interfaces/IAVARequestPolicy.sol";
import {IAVARuleGovernance} from "../src/core/interfaces/IAVARuleGovernance.sol";
import {AVADecisionRegistry} from "../src/extensions/decisions/AVADecisionRegistry.sol";
import {AVAFiniteDecisionPolicy} from "../src/extensions/decisions/AVAFiniteDecisionPolicy.sol";
import {AVAResolvedDecisionPolicy} from "../src/extensions/decisions/AVAResolvedDecisionPolicy.sol";
import {AVADelegatedAccount} from "../src/extensions/delegation/AVADelegatedAccount.sol";
import {AVADelegationRegistry} from "../src/extensions/delegation/AVADelegationRegistry.sol";
import {AVAHierarchicalDelegatedAccount} from "../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol";
import {AVAHierarchicalDelegation} from "../src/extensions/delegation/AVAHierarchicalDelegation.sol";
import {IAVADelegationPolicy} from "../src/extensions/delegation/IAVADelegationPolicy.sol";
import {AVARecognisedRuleGovernance} from "../src/extensions/governance/AVARecognisedRuleGovernance.sol";
import {AVALeasePolicy} from "../src/extensions/liveness/AVALeasePolicy.sol";
import {AVAOffchainAnchorExtension} from "../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {IERC1271} from "../src/vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";

interface HierarchicalVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes calldata revertData) external;
}

contract MockScopedCustomTarget {
    uint256 public callCount;
    uint256 public lastValue;

    function submitMetric(uint256 value) external returns (uint256) {
        ++callCount;
        lastValue = value;
        return value;
    }
}

contract MockDummyExecutor {
    function execute() external pure returns (bool) {
        return true;
    }
}

/// @notice Contract root subject whose authorised signer can submit a root grant.
contract MockNonDelegatedRootAccount {
    address public immutable SIGNER;

    constructor(address signer_) {
        SIGNER = signer_;
    }

    function grantRoot(AVAHierarchicalDelegation delegation, AVAHierarchicalDelegation.MandateInput calldata input)
        external
        returns (uint256)
    {
        if (msg.sender != SIGNER) revert AVACoreTypes.NotAuthorised(msg.sender, bytes32(0));
        return delegation.grantRootMandate(input);
    }
}

/// @notice Self-bound account fixture with a missing owner getter.
contract MockSelfBoundNoOwnerWrapper {
    AVAHierarchicalDelegation public immutable HIERARCHICAL_DELEGATION;

    constructor(AVAHierarchicalDelegation delegation_) {
        HIERARCHICAL_DELEGATION = delegation_;
    }

    function grantRoot(AVAHierarchicalDelegation.MandateInput calldata input) external returns (uint256) {
        return HIERARCHICAL_DELEGATION.grantRootMandate(input);
    }
}

/// @notice Self-bound account fixture whose owner getter returns the zero address.
contract MockSelfBoundZeroOwnerWrapper {
    AVAHierarchicalDelegation public immutable HIERARCHICAL_DELEGATION;
    address public constant OWNER = address(0);

    constructor(AVAHierarchicalDelegation delegation_) {
        HIERARCHICAL_DELEGATION = delegation_;
    }

    function grantRoot(AVAHierarchicalDelegation.MandateInput calldata input) external returns (uint256) {
        return HIERARCHICAL_DELEGATION.grantRootMandate(input);
    }
}

contract HierarchicalReentrantTarget {
    AVAHierarchicalDelegatedAccount private immutable account;
    uint256 public targetMandateId;

    constructor(AVAHierarchicalDelegatedAccount account_) {
        account = account_;
    }

    function setMandate(uint256 id) external {
        targetMandateId = id;
    }

    function reenter() external {
        account.executeDelegated(targetMandateId, address(this), abi.encodeCall(this.reenter, ()));
    }
}

contract MaxValueDelegationPolicy is IAVADelegationPolicy, RuleModuleIdentity {
    uint256 public immutable MAX_VALUE;
    bytes32 public salt;

    constructor(uint256 maxValue_, bytes32 salt_) {
        MAX_VALUE = maxValue_;
        salt = salt_;
    }

    function mutateIdentity(bytes32 nextSalt) external {
        salt = nextSalt;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(MAX_VALUE, salt));
    }

    function validateDelegation(DelegationExecutionContext calldata context) external view override {
        if (context.offchain) {
            if (context.payload.length == 0) revert AVACoreTypes.InvalidState(context.mandateId);
            return;
        }
        uint256 val = abi.decode(context.payload[4:], (uint256));
        if (val > MAX_VALUE) revert AVACoreTypes.InvalidState(val);
    }
}

contract EvenValueDelegationPolicy is IAVADelegationPolicy, RuleModuleIdentity {
    uint256 public immutable MIN_VALUE;

    constructor(uint256 minValue_) {
        MIN_VALUE = minValue_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(MIN_VALUE));
    }

    function validateDelegation(DelegationExecutionContext calldata context) external view override {
        if (context.offchain) return;
        uint256 val = abi.decode(context.payload[4:], (uint256));
        if (val < MIN_VALUE || (val % 2) != 0) revert AVACoreTypes.InvalidState(val);
    }
}

contract L1CommitmentPrefixPolicy is IAVADelegationPolicy, RuleModuleIdentity {
    bytes32 public immutable REQUIRED_COMMITMENT;

    constructor(bytes32 requiredCommitment_) {
        REQUIRED_COMMITMENT = requiredCommitment_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(REQUIRED_COMMITMENT));
    }

    function validateDelegation(DelegationExecutionContext calldata context) external view override {
        if (!context.offchain) return;
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt =
            abi.decode(context.payload, (AVAOffchainAnchorExtension.OffchainReceiptData));
        if (receipt.commitment != REQUIRED_COMMITMENT) revert AVACoreTypes.InvalidState(context.mandateId);
    }
}

/// @notice Governance controller fixture for testing delegation after the workflow seals its controller.
contract MockCustomRuleGovernance is IAVARuleGovernance, RuleModuleIdentity {
    address public immutable override RULE_PACKAGE_REGISTRY;
    uint256 public governanceCalls;

    constructor(address rulePackageRegistry_) {
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(RULE_PACKAGE_REGISTRY));
    }

    function validateGovernanceEnrollment(bytes32, bytes32, uint256) external pure override {}

    function validateRuleRevision(bytes32) external pure override {}

    function triggerCustomGovernance(uint256 value) external returns (uint256) {
        ++governanceCalls;
        return value;
    }
}

contract ScopedWitnessHierarchicalRequestPolicy is DefaultCoreAllocationPolicyModule {
    function _validateResponseSupport(RequestContext calldata request, Witness[] calldata witness)
        internal
        pure
        override
    {
        if (
            request.requestAllocation == address(0) || request.exactCommitment || witness.length != 1
                || witness[0].scope.useHash != request.responseClass || witness[0].scope.burdenHash != request.burdenHash
        ) {
            revert InvalidRequestPolicyContext(request.requestId);
        }
    }
}

/// @notice Denylist policy requiring a resolved non-zero workflowKey and blocking a specific workflow.
contract WorkflowDenylistDelegationPolicy is IAVADelegationPolicy, RuleModuleIdentity {
    bytes32 public immutable DENIED_WORKFLOW;

    error DeniedWorkflow(bytes32 workflowKey);

    constructor(bytes32 deniedWorkflow_) {
        DENIED_WORKFLOW = deniedWorkflow_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(DENIED_WORKFLOW));
    }

    function validateDelegation(DelegationExecutionContext calldata context) external view override {
        if (context.workflowKey == bytes32(0) || context.workflowKey == DENIED_WORKFLOW) {
            revert DeniedWorkflow(context.workflowKey);
        }
    }
}

/// @notice Dual anchor/governance mock simulating an enrolled workflow governance controller that is also an L1 verifier.
contract MockDualAnchorGovernanceController is IAVARuleGovernance, RuleModuleIdentity {
    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    address public immutable override RULE_PACKAGE_REGISTRY;

    constructor(AVAGovernanceKernel kernel_, address rulePackageRegistry_) {
        GOVERNANCE_KERNEL = kernel_;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(address(GOVERNANCE_KERNEL), RULE_PACKAGE_REGISTRY));
    }

    function validateGovernanceEnrollment(bytes32, bytes32, uint256) external pure override {}

    function validateRuleRevision(bytes32) external pure override {}

    function receiptDigest(AVAOffchainAnchorExtension.OffchainReceiptData calldata receipt)
        external
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(address(this), receipt.appId, receipt.workflowKey, receipt.commitment, receipt.nonce));
    }
}

/// @notice Dual decision/governance mock simulating an enrolled governance controller for a builtin L2 selector.
contract MockDualDecisionGovernanceController is IAVARuleGovernance, RuleModuleIdentity {
    AVAGovernanceKernel public immutable GOVERNANCE_KERNEL;
    address public immutable override RULE_PACKAGE_REGISTRY;
    bytes32 public reqAppId;
    bytes32 public reqWorkflowKey;
    bytes32 public optKey;
    bytes32 public optActionKey;
    uint256 public chooseCalls;

    constructor(AVAGovernanceKernel kernel_, address rulePackageRegistry_) {
        GOVERNANCE_KERNEL = kernel_;
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(address(GOVERNANCE_KERNEL), RULE_PACKAGE_REGISTRY));
    }

    function setRequest(bytes32 appId_, bytes32 workflowKey_, bytes32 optionKey_, bytes32 actionKey_) external {
        reqAppId = appId_;
        reqWorkflowKey = workflowKey_;
        optKey = optionKey_;
        optActionKey = actionKey_;
    }

    function validateGovernanceEnrollment(bytes32, bytes32, uint256) external pure override {}

    function validateRuleRevision(bytes32) external pure override {}

    function getRequest(uint256 requestId) external view returns (uint256, bytes32, bytes32) {
        return (requestId, reqAppId, reqWorkflowKey);
    }

    function getAdmissibleDecisions(uint256, address, bytes32, bytes32)
        external
        view
        returns (IAVADecisionPolicy.Option[] memory options)
    {
        options = new IAVADecisionPolicy.Option[](1);
        options[0] = IAVADecisionPolicy.Option({
            key: optKey,
            kind: IAVADecisionPolicy.Kind.Pause,
            actionKey: optActionKey,
            parametersHash: bytes32(0),
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
    }

    function choose(uint256, bytes32, uint256, uint256, bytes32, bytes32, bytes32) external returns (uint256) {
        return ++chooseCalls;
    }
}

/// @notice High-gas proxy wrapper burning ~15,000 gas (> 10,000 old stipend, < 50,000 new stipend) before returning probe data.
contract HighGasProxyForbiddenTarget {
    uint256 private constant BURN_ROUNDS = 40;
    bytes32 private immutable REVISE_MARKER = keccak256("ava.extension.rule-governance.revise.v1");

    function ACTION_REVISE_RULE() external view returns (bytes32) {
        bytes32 acc = REVISE_MARKER;
        for (uint256 i; i < BURN_ROUNDS; ++i) {
            acc = keccak256(abi.encodePacked(acc, i));
        }
        require(acc != bytes32(0), "keep burn");
        return REVISE_MARKER;
    }

    function submitMetric(uint256 value) external pure returns (uint256) {
        return value;
    }
}

/// @notice High-gas proxy wrapper mimicking a delegated root granter whose probe exceeds 10,000 gas.
contract HighGasProxyDelegatedGranter {
    uint256 private constant BURN_ROUNDS = 40;
    address private immutable REG;

    constructor(address reg_) {
        REG = reg_;
    }

    function DELEGATION_REGISTRY() external view returns (address) {
        bytes32 acc = bytes32(uint256(uint160(REG)));
        for (uint256 i; i < BURN_ROUNDS; ++i) {
            acc = keccak256(abi.encodePacked(acc, i));
        }
        require(acc != bytes32(0), "keep burn");
        return REG;
    }

    function grantRoot(AVAHierarchicalDelegation delegation, AVAHierarchicalDelegation.MandateInput calldata input)
        external
        returns (uint256)
    {
        return delegation.grantRootMandate(input);
    }
}

contract HierarchicalDelegationTest is RequestAllocationFixture {
    HierarchicalVm private constant hvm = HierarchicalVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.hierarchical.test.app.v1");
    bytes32 private constant OTHER_APP = keccak256("ava.hierarchical.test.app.other.v1");
    bytes32 private constant OTHER_WORKFLOW = keccak256("ava.hierarchical.test.workflow.other.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.hierarchical.test.object.v1");
    bytes32 private constant OTHER_OBJECT_TYPE = keccak256("ava.hierarchical.test.object.other.v1");
    bytes32 private constant EVIDENCE_TYPE_ALLOWED = keccak256("ava.hierarchical.test.ev.allowed.v1");
    bytes32 private constant EVIDENCE_TYPE_OTHER = keccak256("ava.hierarchical.test.ev.other.v1");
    bytes32 private constant RESPONSE_CLASS = keccak256("ava.hierarchical.test.response.v1");
    bytes32 private constant OTHER_RESPONSE_CLASS = keccak256("ava.hierarchical.test.response.other.v1");
    bytes32 private constant PARAMETERS = keccak256("ava.hierarchical.test.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.hierarchical.test.burden.v1");
    bytes32 private constant ACTION_ATTEST = keccak256("ava.hierarchical.test.action.attest.v1");
    bytes32 private constant ACTION_CUSTOM = keccak256("ava.hierarchical.test.action.custom.v1");
    bytes32 private constant ACTION_PROCEDURE = keccak256("ava.hierarchical.test.action.procedure.v1");
    bytes32 private constant OPTION_SUBSTANTIVE = keccak256("ava.hierarchical.test.option.substantive.v1");
    bytes32 private constant OPTION_PROCEDURE = keccak256("ava.hierarchical.test.option.procedure.v1");
    bytes32 private constant ROLE_ANCHOR = keccak256("ava.hierarchical.test.role.anchor.v1");
    bytes32 private constant REASON = keccak256("ava.hierarchical.test.reason.v1");

    uint256 private constant ROOT_OWNER_PK = 0x5101;
    uint256 private constant DELEGATE_ALPHA_PK = 0x5202;
    uint256 private constant DELEGATE_BETA_PK = 0x5303;
    uint256 private constant DELEGATE_GAMMA_PK = 0x5404;
    uint256 private constant DELEGATE_DELTA_PK = 0x5505;
    uint256 private constant DELEGATE_EPSILON_PK = 0x5606;
    uint256 private constant SIBLING_ONE_PK = 0x5707;
    uint256 private constant SIBLING_TWO_PK = 0x5808;
    uint256 private constant SIBLING_THREE_PK = 0x5909;

    address private constant ANCHOR_ACTOR = address(0x6101);
    address private constant RELAYER = address(0x6102);
    address private constant OUTSIDER = address(0x6103);

    AVADelegationRegistry private v1Delegation;
    AVADelegatedAccount private v1PrincipalAccount;
    AVARecognisedRuleGovernance private ruleGovernance;
    AVAHierarchicalDelegation private hierarchical;
    AVAHierarchicalDelegatedAccount private principalAccount;
    AVAOffchainAnchorExtension private anchor;
    AVADecisionRegistry private decisions;
    PermissiveApplicationModule private appModule;
    MockScopedCustomTarget private customTarget;
    MockDummyExecutor private dummyExecutor;

    address private rootOwner;
    address private delegateAlpha;
    address private delegateBeta;
    address private delegateGamma;
    address private delegateDelta;
    address private delegateEpsilon;
    address private siblingOne;
    address private siblingTwo;
    address private siblingThree;

    bytes32 private principalSubjectId;
    bytes32 private v1SubjectId;
    bytes32 private actionCreateRequest;
    address private correctionsAddr;

    function setUp() public {
        appModule = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appModule, OBJECT_TYPE);

        v1Delegation = new AVADelegationRegistry(kernel);
        ruleGovernance = new AVARecognisedRuleGovernance(kernel, keccak256("hierarchical.governance.workflow"));
        hierarchical = new AVAHierarchicalDelegation(kernel, address(v1Delegation), address(ruleGovernance));
        anchor = new AVAOffchainAnchorExtension(kernel);
        decisions = new AVADecisionRegistry(kernel, requestAllocation);
        customTarget = new MockScopedCustomTarget();
        dummyExecutor = new MockDummyExecutor();

        rootOwner = hvm.addr(ROOT_OWNER_PK);
        delegateAlpha = hvm.addr(DELEGATE_ALPHA_PK);
        delegateBeta = hvm.addr(DELEGATE_BETA_PK);
        delegateGamma = hvm.addr(DELEGATE_GAMMA_PK);
        delegateDelta = hvm.addr(DELEGATE_DELTA_PK);
        delegateEpsilon = hvm.addr(DELEGATE_EPSILON_PK);
        siblingOne = hvm.addr(SIBLING_ONE_PK);
        siblingTwo = hvm.addr(SIBLING_TWO_PK);
        siblingThree = hvm.addr(SIBLING_THREE_PK);

        principalAccount = new AVAHierarchicalDelegatedAccount(rootOwner, hierarchical);
        v1PrincipalAccount = new AVADelegatedAccount(rootOwner, v1Delegation);

        principalSubjectId = keccak256("hierarchical.subject.root-principal");
        v1SubjectId = keccak256("hierarchical.subject.v1-principal");
        actionCreateRequest = requestAllocation.ACTION_CREATE_REQUEST();
        correctionsAddr = address(kernel.CORRECTIONS());

        identityRegistry.assignSubject(
            address(principalAccount), APP, ROLE_SOURCE, principalSubjectId, "hierarchical:root-principal"
        );
        identityRegistry.assignSubject(
            address(v1PrincipalAccount), APP, ROLE_SOURCE, v1SubjectId, "hierarchical:v1-principal"
        );
        identityRegistry.assignSubject(ANCHOR_ACTOR, APP, ROLE_ANCHOR, _authority(ROLE_ANCHOR), "hierarchical:anchor");

        authorityMatrix.setPermission(APP, ROLE_ANCHOR, anchor.ACTION_ANCHOR_OFFCHAIN_BATCH(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, ACTION_ATTEST, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, ACTION_CUSTOM, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, ACTION_PROCEDURE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, decisions.ACTION_OPEN_REQUEST(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_RECORD_ALLOCATION, true);

        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 8 hours,
                maxUsesCap: 10,
                maxDepthCap: 4,
                enabled: true
            })
        );
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: actionCreateRequest,
                target: address(requestAllocation),
                selector: AVARequestAllocation.createRequest.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 8 hours,
                maxUsesCap: 5,
                maxDepthCap: 3,
                enabled: true
            })
        );
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_ATTEST,
                target: address(anchor),
                selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
                allowL1: true,
                allowL2: false,
                maxDuration: 8 hours,
                maxUsesCap: 0,
                maxDepthCap: 3,
                enabled: true
            })
        );
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerSignedEvidence.selector,
                allowL1: true,
                allowL2: false,
                maxDuration: 8 hours,
                maxUsesCap: 0,
                maxDepthCap: 3,
                enabled: true
            })
        );
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                target: address(customTarget),
                selector: MockScopedCustomTarget.submitMetric.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 8 hours,
                maxUsesCap: 10,
                maxDepthCap: 3,
                enabled: true
            })
        );
    }

    function _signEoa(uint256 pk, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = hvm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _leaf(bytes32 digest) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), digest));
    }

    function _evidenceInput(bytes32 commitment, bytes32 evType)
        private
        view
        returns (AVAEvidenceRegistry.EvidenceRegistrationInput memory)
    {
        return AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: principalSubjectId,
            commitment: commitment,
            evidenceTypeHash: evType,
            disclosurePolicyId: requestPolicyId,
            authorityId: principalSubjectId,
            uri: "hierarchical:ev"
        });
    }

    function _evidenceMandate(
        address delegate,
        bytes32 workflowKey,
        bytes32 scopeHash,
        bytes32 exactCallHash,
        uint64 validAfter,
        uint64 validUntil,
        uint32 maxUses,
        bool allowSub,
        uint8 maxSubDepth
    ) private view returns (AVAHierarchicalDelegation.MandateInput memory) {
        return AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: workflowKey,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: delegate,
            target: address(evidenceRegistry),
            selector: AVAEvidenceRegistry.registerEvidence.selector,
            scopeHash: scopeHash,
            exactCallHash: exactCallHash,
            policyModule: address(0),
            validAfter: validAfter,
            validUntil: validUntil,
            maxUses: maxUses,
            allowOffchainReceipts: false,
            allowSubDelegation: allowSub,
            maxSubDelegationDepth: maxSubDepth
        });
    }

    function _buildHierarchicalL1Envelope(
        uint256 mandateId,
        uint8 depth,
        uint256 signerPk,
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt
    ) private returns (bytes32 receiptDigest, bytes memory erc1271Sig) {
        receiptDigest = anchor.receiptDigest(receipt);
        bytes32 hDigest = hierarchical.hierarchicalL1Digest(address(principalAccount), mandateId, depth, receiptDigest);
        bytes memory sig = _signEoa(signerPk, hDigest);
        bytes memory payload = abi.encode(
            mandateId,
            address(anchor),
            AVAHierarchicalDelegation.L1PreimageKind.OffchainReceipt,
            abi.encode(receipt),
            sig
        );
        erc1271Sig = abi.encodePacked(hierarchical.DELEGATED_SIG_MAGIC(), payload);
    }


    function testMultiHopL2EvidenceAndRequestExecutionDirectAndRelayed() public {
        uint64 nowTs = uint64(block.timestamp);

        // Alpha holds the root mandate at depth zero. Beta narrows the workflow and Gamma narrows the scope.
        requestVm.prank(rootOwner);
        uint256 mAlpha = principalAccount.grantRootMandate(
            _evidenceMandate(delegateAlpha, bytes32(0), bytes32(0), bytes32(0), nowTs, nowTs + 6 hours, 4, true, 3)
        );

        requestVm.prank(delegateAlpha);
        uint256 mBeta = hierarchical.grantSubMandate(
            mAlpha,
            _evidenceMandate(delegateBeta, REQUEST_WORKFLOW, bytes32(0), bytes32(0), nowTs, nowTs + 4 hours, 3, true, 2)
        );

        requestVm.prank(delegateBeta);
        uint256 mGamma = hierarchical.grantSubMandate(
            mBeta,
            _evidenceMandate(
                delegateGamma, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );

        uint256[] memory chain = hierarchical.getMandateChain(mGamma);
        require(chain.length == 3 && chain[0] == mGamma && chain[1] == mBeta && chain[2] == mAlpha, "chain lineage");

        // Gamma's L2 execution increments the counters on the leaf and both ancestors.
        bytes memory call1 = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.hop.1"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(delegateGamma);
        uint256 evId1 = abi.decode(principalAccount.executeDelegated(mGamma, address(evidenceRegistry), call1), (uint256));
        require(evidenceRegistry.getEvidence(evId1).registeredBy == address(principalAccount), "attributed to root");
        require(hierarchical.getMandate(mGamma).usedCount == 1, "gamma usedCount");
        require(hierarchical.getMandate(mBeta).usedCount == 1, "beta usedCount");
        require(hierarchical.getMandate(mAlpha).usedCount == 1, "alpha usedCount");

        // The evidence type must satisfy Gamma's scope.
        bytes memory badCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.hop.bad"), EVIDENCE_TYPE_OTHER))
        );
        requestVm.prank(delegateGamma);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGamma));
        principalAccount.executeDelegated(mGamma, address(evidenceRegistry), badCall);

        bytes32 cancelledNonce = keccak256("hierarchical.nonce.cancelled");
        requestVm.prank(delegateGamma);
        hierarchical.cancelDelegatedExecutionNonce(cancelledNonce);

        bytes memory call2 = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.hop.2"), EVIDENCE_TYPE_ALLOWED))
        );
        uint64 deadline = nowTs + 1 hours;
        bytes32 cancelledDigest = hierarchical.hierarchicalExecutionDigest(
            address(principalAccount), mGamma, 2, address(evidenceRegistry), keccak256(call2), deadline, cancelledNonce
        );
        bytes memory cancelledSig = _signEoa(DELEGATE_GAMMA_PK, cancelledDigest);
        requestVm.prank(RELAYER);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGamma));
        principalAccount.executeDelegatedWithSignature(
            mGamma, address(evidenceRegistry), call2, deadline, cancelledNonce, cancelledSig
        );

        // Gamma signs the hierarchical EIP-712 execution for the relayer to submit.
        bytes32 nonce = keccak256("hierarchical.nonce.1");
        bytes32 execDigest = hierarchical.hierarchicalExecutionDigest(
            address(principalAccount), mGamma, 2, address(evidenceRegistry), keccak256(call2), deadline, nonce
        );
        bytes memory sig = _signEoa(DELEGATE_GAMMA_PK, execDigest);

        requestVm.prank(RELAYER);
        uint256 evId2 = abi.decode(
            principalAccount.executeDelegatedWithSignature(
                mGamma, address(evidenceRegistry), call2, deadline, nonce, sig
            ),
            (uint256)
        );
        require(evId2 == evId1 + 1, "relayed evidence registered");
        require(hierarchical.getMandate(mGamma).usedCount == 2, "gamma quota exhausted");
        require(hierarchical.getMandate(mBeta).usedCount == 2, "beta usedCount == 2");
        require(hierarchical.getMandate(mAlpha).usedCount == 2, "alpha usedCount == 2");

        requestVm.prank(RELAYER);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGamma));
        principalAccount.executeDelegatedWithSignature(mGamma, address(evidenceRegistry), call2, deadline, nonce, sig);

        // A separate three-mandate chain delegates allocation request creation.
        uint64 reqExpiry = nowTs + 7 days;
        bytes32 commitment = requestAllocation.commitmentFor(
            APP, address(dummyExecutor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry
        );
        uint256 stateId = _createStateForCommitment(commitment);

        AVAHierarchicalDelegation.MandateInput memory reqMandate = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: actionCreateRequest,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(requestAllocation),
            selector: AVARequestAllocation.createRequest.selector,
            scopeHash: RESPONSE_CLASS,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 4 hours,
            maxUses: 2,
            allowOffchainReceipts: false,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        requestVm.prank(rootOwner);
        uint256 rAlpha = principalAccount.grantRootMandate(reqMandate);

        reqMandate.delegate = delegateBeta;
        reqMandate.validUntil = nowTs + 3 hours;
        reqMandate.maxSubDelegationDepth = 1;
        requestVm.prank(delegateAlpha);
        uint256 rBeta = hierarchical.grantSubMandate(rAlpha, reqMandate);

        reqMandate.delegate = delegateGamma;
        reqMandate.validUntil = nowTs + 2 hours;
        reqMandate.maxUses = 1;
        reqMandate.allowSubDelegation = false;
        reqMandate.maxSubDelegationDepth = 0;
        requestVm.prank(delegateBeta);
        uint256 rGamma = hierarchical.grantSubMandate(rBeta, reqMandate);

        bytes memory createReqCall = abi.encodeCall(
            AVARequestAllocation.createRequest,
            (
                AVARequestAllocation.RequestInput(
                    stateId, address(dummyExecutor), RESPONSE_CLASS, PARAMETERS, BURDEN, reqExpiry
                ),
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(delegateGamma);
        uint256 requestId = abi.decode(
            principalAccount.executeDelegated(rGamma, address(requestAllocation), createReqCall), (uint256)
        );
        require(requestAllocation.getRequest(requestId).creator == address(principalAccount), "request creator root");
        require(hierarchical.getMandate(rAlpha).usedCount == 1, "rAlpha quota decremented");
    }

    function testMaxDelegationDepthFourSucceedsAndDepthFiveReverts() public {
        uint64 nowTs = uint64(block.timestamp);
        requestVm.prank(rootOwner);
        uint256 m0 = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 5 hours, 3, true, 4
            )
        );
        requestVm.prank(delegateAlpha);
        uint256 m1 = hierarchical.grantSubMandate(
            m0,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 4 hours, 3, true, 3
            )
        );
        requestVm.prank(delegateBeta);
        uint256 m2 = hierarchical.grantSubMandate(
            m1,
            _evidenceMandate(
                delegateGamma, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 2, true, 2
            )
        );
        requestVm.prank(delegateGamma);
        uint256 m3 = hierarchical.grantSubMandate(
            m2,
            _evidenceMandate(
                delegateDelta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, true, 1
            )
        );
        requestVm.prank(delegateDelta);
        uint256 m4 = hierarchical.grantSubMandate(
            m3,
            _evidenceMandate(
                delegateEpsilon, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 1 hours, 1, false, 0
            )
        );
        require(hierarchical.getMandate(m4).depth == 4, "depth 4");

        bytes memory callData = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.depth4"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(delegateEpsilon);
        principalAccount.executeDelegated(m4, address(evidenceRegistry), callData);
        require(hierarchical.getMandate(m0).usedCount == 1 && hierarchical.getMandate(m4).usedCount == 1, "all 5 incremented");

        // A mandate at depth four has no remaining depth for a child.
        requestVm.prank(delegateEpsilon);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, m4));
        hierarchical.grantSubMandate(
            m4,
            _evidenceMandate(
                siblingOne, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 30 minutes, 1, false, 0
            )
        );
    }

    function testMultiHopL1OffchainReceiptAndSignedEvidenceVerification() public {
        uint64 nowTs = uint64(block.timestamp);
        bytes32 requiredCommit = keccak256("hierarchical.l1.commit.1");
        L1CommitmentPrefixPolicy l1Policy = new L1CommitmentPrefixPolicy(requiredCommit);

        AVAHierarchicalDelegation.MandateInput memory l1In = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: bytes32(0),
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(anchor),
            selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(l1Policy),
            validAfter: nowTs,
            validUntil: nowTs + 4 hours,
            maxUses: 0,
            allowOffchainReceipts: true,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        requestVm.prank(rootOwner);
        uint256 l1Alpha = principalAccount.grantRootMandate(l1In);

        l1In.delegate = delegateBeta;
        l1In.workflowKey = REQUEST_WORKFLOW;
        l1In.scopeHash = EVIDENCE_TYPE_ALLOWED;
        l1In.policyModule = address(0);
        l1In.validUntil = nowTs + 3 hours;
        l1In.maxSubDelegationDepth = 1;
        requestVm.prank(delegateAlpha);
        uint256 l1Beta = hierarchical.grantSubMandate(l1Alpha, l1In);

        l1In.delegate = delegateGamma;
        l1In.validUntil = nowTs + 2 hours;
        l1In.allowSubDelegation = false;
        l1In.maxSubDelegationDepth = 0;
        requestVm.prank(delegateBeta);
        uint256 l1Gamma = hierarchical.grantSubMandate(l1Beta, l1In);

        // The ancestor's L1 policy applies to Gamma's receipt even when Gamma has no policy of its own.
        AVAOffchainAnchorExtension.OffchainReceiptData memory badReceipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("hierarchical.l1.commit.WRONG"),
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            parentReceiptHash: bytes32(0),
            issuedAt: nowTs,
            expiresAt: nowTs + 1 hours,
            nonce: keccak256("hierarchical.l1.nonce.bad"),
            uri: "hierarchical:l1-bad"
        });
        (bytes32 badDigest, bytes memory badSig) = _buildHierarchicalL1Envelope(l1Gamma, 2, DELEGATE_GAMMA_PK, badReceipt);
        require(
            principalAccount.isValidSignature(badDigest, badSig) != IERC1271.isValidSignature.selector,
            "ancestor L1 policy must reject wrong commitment"
        );

        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = badReceipt;
        receipt.commitment = requiredCommit;
        receipt.nonce = keccak256("hierarchical.l1.nonce.good");
        receipt.uri = "hierarchical:l1-good";

        (bytes32 digest, bytes memory erc1271Sig) = _buildHierarchicalL1Envelope(l1Gamma, 2, DELEGATE_GAMMA_PK, receipt);
        require(
            principalAccount.isValidSignature(digest, erc1271Sig) == IERC1271.isValidSignature.selector,
            "multi-hop L1 ERC-1271 signature must validate"
        );

        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: _leaf(digest),
                leafCount: 1,
                windowStart: nowTs,
                windowEnd: nowTs + 60,
                batchURI: "hierarchical:batch-1"
            })
        );
        requestVm.prank(RELAYER);
        uint256 matId = anchor.materializeAnchoredReceipt(batchId, receipt, new bytes32[](0), erc1271Sig);
        require(anchor.getMaterializedReceipt(matId).signer == address(principalAccount), "materialized under root");

        // An L1 child can sign evidence registration within the inherited mandate terms.
        AVAHierarchicalDelegation.MandateInput memory seIn = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(evidenceRegistry),
            selector: AVAEvidenceRegistry.registerSignedEvidence.selector,
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 4 hours,
            maxUses: 0,
            allowOffchainReceipts: true,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        requestVm.prank(rootOwner);
        uint256 seAlpha = principalAccount.grantRootMandate(seIn);

        seIn.delegate = delegateBeta;
        seIn.validUntil = nowTs + 2 hours;
        seIn.allowSubDelegation = false;
        seIn.maxSubDelegationDepth = 0;
        requestVm.prank(delegateAlpha);
        uint256 seBeta = hierarchical.grantSubMandate(seAlpha, seIn);

        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn =
            _evidenceInput(keccak256("hierarchical.signed.ev.1"), EVIDENCE_TYPE_ALLOWED);
        uint64 evDeadline = nowTs + 1 hours;
        bytes32 evNonce = keccak256("hierarchical.signed.ev.nonce.1");
        bytes32 evDigest = evidenceRegistry.signedEvidenceDigest(evIn, address(principalAccount), evDeadline, evNonce);
        bytes32 hEvDigest = hierarchical.hierarchicalL1Digest(address(principalAccount), seBeta, 1, evDigest);
        bytes memory evPayload = abi.encode(
            seBeta,
            address(evidenceRegistry),
            AVAHierarchicalDelegation.L1PreimageKind.SignedEvidenceRegistration,
            abi.encode(evIn, address(principalAccount), evDeadline, evNonce),
            _signEoa(DELEGATE_BETA_PK, hEvDigest)
        );
        bytes memory evSig = abi.encodePacked(hierarchical.DELEGATED_SIG_MAGIC(), evPayload);

        requestVm.prank(RELAYER);
        uint256 signedEvId =
            evidenceRegistry.registerSignedEvidence(evIn, address(principalAccount), evDeadline, evNonce, evSig);
        require(evidenceRegistry.getEvidence(signedEvId).registeredBy == address(principalAccount), "signed ev root");
    }

    function testSiblingSubMandatesShareQuotaLawfullyAndBlockFanOutAmplification() public {
        uint64 nowTs = uint64(block.timestamp);
        requestVm.prank(rootOwner);
        uint256 mRoot = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 4 hours, 3, true, 2
            )
        );

        // All three children have a local cap of three and share Alpha's root quota.
        requestVm.prank(delegateAlpha);
        uint256 mSibOne = hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                siblingOne, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 3, false, 0
            )
        );
        requestVm.prank(delegateAlpha);
        uint256 mSibTwo = hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                siblingTwo, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 3, false, 0
            )
        );
        requestVm.prank(delegateAlpha);
        uint256 mSibThree = hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                siblingThree, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 3, false, 0
            )
        );

        for (uint256 i; i < 2; ++i) {
            bytes memory c = abi.encodeCall(
                AVAEvidenceRegistry.registerEvidence,
                (_evidenceInput(keccak256(abi.encode("sib1", i)), EVIDENCE_TYPE_ALLOWED))
            );
            requestVm.prank(siblingOne);
            principalAccount.executeDelegated(mSibOne, address(evidenceRegistry), c);
        }

        // A new child's requested quota must fit within the parent's current remainder.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );

        // SiblingTwo consumes the 3rd and final slot of mRoot.
        bytes memory c3 = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("sib2.0"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(siblingTwo);
        principalAccount.executeDelegated(mSibTwo, address(evidenceRegistry), c3);

        require(hierarchical.getMandate(mRoot).usedCount == 3, "root quota fully consumed");
        require(!hierarchical.isMandateActive(mSibOne), "sibOne dead when parent exhausted");
        require(!hierarchical.isMandateActive(mSibTwo), "sibTwo dead when parent exhausted");
        require(!hierarchical.isMandateActive(mSibThree), "sibThree dead when parent exhausted");

        // The exhausted root blocks every sibling even though each has unused local quota.
        bytes memory cOverflow = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("overflow"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(siblingOne);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mSibOne));
        principalAccount.executeDelegated(mSibOne, address(evidenceRegistry), cOverflow);

        requestVm.prank(siblingTwo);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mSibTwo));
        principalAccount.executeDelegated(mSibTwo, address(evidenceRegistry), cOverflow);

        requestVm.prank(siblingThree);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mSibThree));
        principalAccount.executeDelegated(mSibThree, address(evidenceRegistry), cOverflow);
    }

    function testComposableAncestorAndChildPoliciesCannotBeBypassedOrTampered() public {
        uint64 nowTs = uint64(block.timestamp);
        MaxValueDelegationPolicy rootPolicy = new MaxValueDelegationPolicy(100, keccak256("root.salt"));
        MaxValueDelegationPolicy midPolicy = new MaxValueDelegationPolicy(60, keccak256("mid.salt"));
        EvenValueDelegationPolicy leafPolicy = new EvenValueDelegationPolicy(20);

        AVAHierarchicalDelegation.MandateInput memory customIn = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(customTarget),
            selector: MockScopedCustomTarget.submitMetric.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(rootPolicy),
            validAfter: nowTs,
            validUntil: nowTs + 4 hours,
            maxUses: 5,
            allowOffchainReceipts: false,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        requestVm.prank(rootOwner);
        uint256 mAlpha = principalAccount.grantRootMandate(customIn);

        customIn.delegate = delegateBeta;
        customIn.policyModule = address(midPolicy);
        customIn.validUntil = nowTs + 3 hours;
        customIn.maxSubDelegationDepth = 1;
        requestVm.prank(delegateAlpha);
        uint256 mBeta = hierarchical.grantSubMandate(mAlpha, customIn);

        customIn.delegate = delegateGamma;
        customIn.policyModule = address(leafPolicy);
        customIn.validUntil = nowTs + 2 hours;
        customIn.allowSubDelegation = false;
        customIn.maxSubDelegationDepth = 0;
        requestVm.prank(delegateBeta);
        uint256 mGamma = hierarchical.grantSubMandate(mBeta, customIn);

        // Delta adds no policy. Both ancestor policies still govern its calls.
        customIn.delegate = delegateDelta;
        customIn.policyModule = address(0);
        requestVm.prank(delegateBeta);
        uint256 mDeltaNoOwnPolicy = hierarchical.grantSubMandate(mBeta, customIn);

        // The value 42 satisfies both caps and the leaf's rule requiring an even number of at least 20.
        requestVm.prank(delegateGamma);
        principalAccount.executeDelegated(
            mGamma, address(customTarget), abi.encodeCall(MockScopedCustomTarget.submitMetric, (42))
        );
        require(customTarget.lastValue() == 42, "42 accepted");

        // The value 41 falls within both caps but fails the leaf's parity requirement.
        requestVm.prank(delegateGamma);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 41));
        principalAccount.executeDelegated(
            mGamma, address(customTarget), abi.encodeCall(MockScopedCustomTarget.submitMetric, (41))
        );

        // The intermediate policy rejects 80 on both branches, including Delta's policy-free leaf.
        requestVm.prank(delegateGamma);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 80));
        principalAccount.executeDelegated(
            mGamma, address(customTarget), abi.encodeCall(MockScopedCustomTarget.submitMetric, (80))
        );
        requestVm.prank(delegateDelta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 80));
        principalAccount.executeDelegated(
            mDeltaNoOwnPolicy, address(customTarget), abi.encodeCall(MockScopedCustomTarget.submitMetric, (80))
        );

        // The root policy rejects 120.
        requestVm.prank(delegateDelta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 120));
        principalAccount.executeDelegated(
            mDeltaNoOwnPolicy, address(customTarget), abi.encodeCall(MockScopedCustomTarget.submitMetric, (120))
        );

        // A changed identity for the root policy makes the descendant mandate inactive even for an accepted input.
        rootPolicy.mutateIdentity(keccak256("tampered.salt"));
        require(!hierarchical.isMandateActive(mGamma), "tampered ancestor policy must fail closed");
        requestVm.prank(delegateGamma);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGamma));
        principalAccount.executeDelegated(
            mGamma, address(customTarget), abi.encodeCall(MockScopedCustomTarget.submitMetric, (42))
        );
    }


    function testMonotonicNarrowingViolationsAllRevert() public {
        uint64 nowTs = uint64(block.timestamp);
        bytes32 pinnedCallHash = keccak256("pinned.call");

        requestVm.prank(rootOwner);
        uint256 mRoot = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 3 hours, 3, true, 2
            )
        );

        // A child cannot extend the parent's expiry.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 4 hours, 2, false, 0
            )
        );

        // A child cannot start before the parent.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta,
                REQUEST_WORKFLOW,
                EVIDENCE_TYPE_ALLOWED,
                pinnedCallHash,
                nowTs - 1,
                nowTs + 2 hours,
                2,
                false,
                0
            )
        );

        // A child's use cap cannot exceed the parent's.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 4, false, 0
            )
        );

        // A child must keep a nonzero parent workflow key.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, bytes32(0), EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 2, false, 0
            )
        );
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, OTHER_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 2, false, 0
            )
        );

        // A child must keep a nonzero parent scope hash.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, bytes32(0), pinnedCallHash, nowTs, nowTs + 2 hours, 2, false, 0
            )
        );
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_OTHER, pinnedCallHash, nowTs, nowTs + 2 hours, 2, false, 0
            )
        );

        // A child cannot clear an inherited exact calldata hash.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );

        // A child must keep the parent's application.
        AVAHierarchicalDelegation.MandateInput memory mismatch = _evidenceMandate(
            delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 2, false, 0
        );
        mismatch.appId = OTHER_APP;
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(mRoot, mismatch);

        // A child cannot enable off-chain receipts under an L2 mandate.
        AVAHierarchicalDelegation.MandateInput memory flipL1 = _evidenceMandate(
            delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 0, false, 0
        );
        flipL1.allowOffchainReceipts = true;
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(mRoot, flipL1);

        // The child's remaining sub-delegation depth must be strictly lower than the parent's.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mRoot));
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 2, true, 2
            )
        );

        // A child grant requires the parent's sub-delegation permission.
        requestVm.prank(delegateAlpha);
        uint256 mLeaf = hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 2, false, 0
            )
        );
        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mLeaf));
        hierarchical.grantSubMandate(
            mLeaf,
            _evidenceMandate(
                delegateGamma, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 1 hours, 1, false, 0
            )
        );

        // A child grant must come from the parent mandate's delegate.
        requestVm.prank(OUTSIDER);
        hvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, OUTSIDER, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        hierarchical.grantSubMandate(
            mRoot,
            _evidenceMandate(
                delegateGamma, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, pinnedCallHash, nowTs, nowTs + 2 hours, 1, false, 0
            )
        );
    }

    function testDepthCapConfigurationAndDynamicDepthReductionEnforced() public {
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                maxDepthCap: 5,
                enabled: true
            })
        );

        // An action depth cap of one permits the root and its direct children.
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                maxDepthCap: 1,
                enabled: true
            })
        );

        uint64 nowTs = uint64(block.timestamp);
        // The root's requested remaining depth must fit the configured action cap.
        requestVm.prank(rootOwner);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 3, true, 2
            )
        );

        requestVm.prank(rootOwner);
        uint256 m0 = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 3, true, 1
            )
        );
        requestVm.prank(delegateAlpha);
        uint256 m1 = hierarchical.grantSubMandate(
            m0,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );
        require(hierarchical.isMandateActive(m1), "depth 1 active");

        // Lowering the action cap to zero makes the existing child inactive.
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                maxDepthCap: 0,
                enabled: true
            })
        );
        require(!hierarchical.isMandateActive(m1), "depth 1 must die when maxDepthCap lowered to 0");
        require(hierarchical.isMandateActive(m0), "depth 0 remains active");
    }

    function testCycleAndSelfDelegationAttacksAllRevert() public {
        uint64 nowTs = uint64(block.timestamp);

        // The principal cannot be its own root delegate.
        requestVm.prank(rootOwner);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantRootMandate(
            _evidenceMandate(
                address(principalAccount),
                REQUEST_WORKFLOW,
                EVIDENCE_TYPE_ALLOWED,
                bytes32(0),
                nowTs,
                nowTs + 4 hours,
                3,
                true,
                2
            )
        );

        requestVm.prank(rootOwner);
        uint256 mAlpha = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 4 hours, 3, true, 3
            )
        );

        // The parent's delegate cannot also hold its child mandate.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mAlpha));
        hierarchical.grantSubMandate(
            mAlpha,
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 2, true, 2
            )
        );

        // A child cannot delegate back to the principal account.
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mAlpha));
        hierarchical.grantSubMandate(
            mAlpha,
            _evidenceMandate(
                address(principalAccount),
                REQUEST_WORKFLOW,
                EVIDENCE_TYPE_ALLOWED,
                bytes32(0),
                nowTs,
                nowTs + 3 hours,
                2,
                true,
                2
            )
        );

        // A grandchild cannot delegate back to an intermediate delegate.
        requestVm.prank(delegateAlpha);
        uint256 mBeta = hierarchical.grantSubMandate(
            mAlpha,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 2, true, 2
            )
        );
        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mBeta));
        hierarchical.grantSubMandate(
            mBeta,
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 1, false, 0
            )
        );

        // The cycle check includes every ancestor, including those several levels above the new child.
        requestVm.prank(delegateBeta);
        uint256 mGamma = hierarchical.grantSubMandate(
            mBeta,
            _evidenceMandate(
                delegateGamma, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, true, 1
            )
        );
        requestVm.prank(delegateGamma);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGamma));
        hierarchical.grantSubMandate(
            mGamma,
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 1 hours, 1, false, 0
            )
        );
    }

    function testForbiddenTargetsAndAccountableRootSubjectEnforced() public {
        // Interface probes reject both protected targets before registry wiring is configured.
        AVAHierarchicalDelegation unwired = new AVAHierarchicalDelegation(kernel, address(0), address(0));

        address[10] memory forbiddenTargets = [
            address(hierarchical),
            address(v1Delegation),
            address(authorityMatrix),
            address(identityRegistry),
            address(applicationRegistry),
            address(packageRegistry),
            correctionsAddr,
            address(ruleGovernance),
            address(disclosureRegistry),
            address(principalAccount)
        ];
        for (uint256 i; i < forbiddenTargets.length; ++i) {
            AVAHierarchicalDelegation.HierarchicalActionInput memory cfg = AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                target: forbiddenTargets[i],
                selector: bytes4(0xdeadbeef),
                allowL1: false,
                allowL2: true,
                maxDuration: 1 hours,
                maxUsesCap: 1,
                maxDepthCap: 1,
                enabled: true
            });
            hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
            hierarchical.configureHierarchicalAction(cfg);

            hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
            unwired.configureHierarchicalAction(cfg);
        }

        // Action configuration is local to the delegation registry.
        v1Delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT,
                target: address(kernel),
                selector: kernel.registerGovernedObject.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 2 hours,
                maxUsesCap: 2,
                enabled: true
            })
        );
        uint64 nowTs = uint64(block.timestamp);
        requestVm.prank(rootOwner);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT,
                principalSubjectId: principalSubjectId,
                delegate: delegateAlpha,
                target: address(kernel),
                selector: kernel.registerGovernedObject.selector,
                scopeHash: bytes32(0),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 1 hours,
                maxUses: 1,
                allowOffchainReceipts: false,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );

        // A delegated call through the principal account cannot grant a root mandate.
        requestVm.prank(rootOwner);
        uint256 mValid = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );
        bytes memory selfGrantCall = abi.encodeCall(
            AVAHierarchicalDelegation.grantRootMandate,
            (
                _evidenceMandate(
                    delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 1 hours, 1, false, 0
                )
            )
        );
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mValid));
        principalAccount.executeDelegated(mValid, address(hierarchical), selfGrantCall);

        // Only the principal's authorised root-grant path can grant under its subject.
        requestVm.prank(delegateAlpha);
        requestVm.expectRevert();
        hierarchical.grantRootMandate(
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 1 hours, 1, false, 0
            )
        );

        AVAHierarchicalDelegation.MandateInput memory unreg = _evidenceMandate(
            delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 1 hours, 1, false, 0
        );
        unreg.principalSubjectId = keccak256("nonexistent.subject");
        requestVm.prank(rootOwner);
        hvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.SubjectMismatch.selector, principalSubjectId, unreg.principalSubjectId)
        );
        principalAccount.grantRootMandate(unreg);

        identityRegistry.deactivateSubject(principalSubjectId);
        requestVm.prank(rootOwner);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, address(principalAccount), AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );
        principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 1 hours, 1, false, 0
            )
        );
    }

    function testInstantSubtreeRevocationEpochCoreRevocationFreezeAndExpiry() public {
        uint64 nowTs = uint64(block.timestamp);

        // Alpha holds the root. Beta and Gamma form one branch.
        requestVm.prank(rootOwner);
        uint256 mAlpha = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 4 hours, 5, true, 3
            )
        );
        requestVm.prank(delegateAlpha);
        uint256 mBeta = hierarchical.grantSubMandate(
            mAlpha,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 4, true, 2
            )
        );
        requestVm.prank(delegateBeta);
        uint256 mGamma = hierarchical.grantSubMandate(
            mBeta,
            _evidenceMandate(
                delegateGamma, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 3, false, 0
            )
        );
        // SiblingOne shares Alpha's root but sits outside Beta's branch.
        requestVm.prank(delegateAlpha);
        uint256 mSibOne = hierarchical.grantSubMandate(
            mAlpha,
            _evidenceMandate(
                siblingOne, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 3, false, 0
            )
        );
        // The second tree has a separate root under the same principal.
        requestVm.prank(rootOwner);
        uint256 mTreeTwo = principalAccount.grantRootMandate(
            _evidenceMandate(
                siblingTwo, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 4 hours, 5, true, 1
            )
        );
        requestVm.prank(siblingTwo);
        uint256 mTreeTwoChild = hierarchical.grantSubMandate(
            mTreeTwo,
            _evidenceMandate(
                siblingThree, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );

        // A downstream delegate cannot revoke an ancestor mandate.
        requestVm.prank(delegateGamma);
        hvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, delegateGamma, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        hierarchical.revokeMandate(mBeta, REASON);

        // Revoking Beta disables Beta and Gamma while Alpha and SiblingOne remain active.
        requestVm.prank(delegateAlpha);
        hierarchical.revokeMandate(mBeta, REASON);
        require(!hierarchical.isMandateActive(mBeta), "beta revoked");
        require(!hierarchical.isMandateActive(mGamma), "gamma subtree revoked");
        require(hierarchical.isMandateActive(mAlpha), "alpha still live");
        require(hierarchical.isMandateActive(mSibOne), "sibling branch still live");

        bytes memory evCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.after.revoke"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(delegateGamma);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGamma));
        principalAccount.executeDelegated(mGamma, address(evidenceRegistry), evCall);

        // Freezing Alpha disables its remaining branch while the second tree stays active.
        hierarchical.freezeMandate(mAlpha, REASON);
        require(!hierarchical.isMandateActive(mAlpha), "alpha frozen");
        require(!hierarchical.isMandateActive(mSibOne), "sibling under frozen alpha dead");
        require(hierarchical.isMandateActive(mTreeTwoChild), "tree 2 unaffected");

        // Renouncing the second root disables it and its child.
        requestVm.prank(siblingTwo);
        hierarchical.renounceMandate(mTreeTwo, REASON);
        require(!hierarchical.isMandateActive(mTreeTwo), "renounced root");
        require(!hierarchical.isMandateActive(mTreeTwoChild), "renounced child subtree");

        // The principal epoch increase invalidates outstanding grants across its trees.
        requestVm.prank(rootOwner);
        uint256 mTreeThree = principalAccount.grantRootMandate(
            _evidenceMandate(
                siblingTwo, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 4 hours, 5, true, 1
            )
        );
        requestVm.prank(siblingTwo);
        uint256 mTreeThreeChild = hierarchical.grantSubMandate(
            mTreeThree,
            _evidenceMandate(
                siblingThree, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );
        require(hierarchical.isMandateActive(mTreeThreeChild), "tree 3 live");

        requestVm.prank(rootOwner);
        uint64 nextEpoch = principalAccount.bumpPrincipalEpoch();
        require(nextEpoch == 1, "epoch == 1");
        require(!hierarchical.isMandateActive(mTreeThree), "tree 3 root killed by epoch");
        require(!hierarchical.isMandateActive(mTreeThreeChild), "tree 3 child killed by epoch");

        // Current Core permission and the mandate's expiry are separate conditions for use.
        requestVm.prank(rootOwner);
        uint256 mFresh = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, true, 1
            )
        );
        requestVm.prank(delegateAlpha);
        uint256 mFreshChild = hierarchical.grantSubMandate(
            mFresh,
            _evidenceMandate(
                delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 1 hours, 2, false, 0
            )
        );
        require(hierarchical.isMandateActive(mFreshChild), "fresh child live");

        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, false);
        require(!hierarchical.isMandateActive(mFreshChild), "core permission revocation kills subtree");
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        require(hierarchical.isMandateActive(mFreshChild), "restored");

        // The mandate is already expired when the timestamp equals validUntil.
        requestVm.warp(nowTs + 1 hours);
        require(!hierarchical.isMandateActive(mFreshChild), "expired at validUntil");
        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mFreshChild));
        principalAccount.executeDelegated(mFreshChild, address(evidenceRegistry), evCall);
    }

    function testEip712DomainIsolationBetweenV1AndV2AndReentrancyProtection() public {
        uint64 nowTs = uint64(block.timestamp);

        v1Delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_ATTEST,
                target: address(anchor),
                selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
                allowL1: true,
                allowL2: false,
                maxDuration: 4 hours,
                maxUsesCap: 0,
                enabled: true
            })
        );
        v1Delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                enabled: true
            })
        );

        (, string memory v1Name,,,,,) = v1Delegation.eip712Domain();
        (, string memory v2Name,,,,,) = hierarchical.eip712Domain();
        require(keccak256(bytes(v1Name)) != keccak256(bytes(v2Name)), "distinct EIP-712 names");
        require(v1Delegation.domainSeparator() != hierarchical.domainSeparator(), "distinct domain separators");
        require(v1Delegation.DELEGATED_SIG_MAGIC() != hierarchical.DELEGATED_SIG_MAGIC(), "distinct L1 magic");

        requestVm.prank(rootOwner);
        uint256 v1L2Id = v1PrincipalAccount.grantMandate(
            AVADelegationRegistry.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: v1SubjectId,
                delegate: delegateAlpha,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                scopeHash: EVIDENCE_TYPE_ALLOWED,
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 2,
                allowOffchainReceipts: false
            })
        );
        requestVm.prank(rootOwner);
        uint256 v2L2Id = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
            )
        );

        // The hierarchical L2 route rejects a signature made with the original delegation digest.
        bytes memory evCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.cross.replay"), EVIDENCE_TYPE_ALLOWED))
        );
        uint64 deadline = nowTs + 1 hours;
        bytes32 nonce = keccak256("cross.replay.nonce");
        bytes32 v1Digest = v1Delegation.delegatedExecutionDigest(
            address(principalAccount), v2L2Id, address(evidenceRegistry), keccak256(evCall), deadline, nonce
        );
        bytes memory v1Sig = _signEoa(DELEGATE_ALPHA_PK, v1Digest);

        requestVm.prank(RELAYER);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, delegateAlpha, AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );
        principalAccount.executeDelegatedWithSignature(
            v2L2Id, address(evidenceRegistry), evCall, deadline, nonce, v1Sig
        );

        // The original L2 route rejects a signature made with the hierarchical execution digest.
        bytes32 v2Digest = hierarchical.hierarchicalExecutionDigest(
            address(v1PrincipalAccount), v1L2Id, 0, address(evidenceRegistry), keccak256(evCall), deadline, nonce
        );
        bytes memory v2Sig = _signEoa(DELEGATE_ALPHA_PK, v2Digest);
        AVAEvidenceRegistry.EvidenceRegistrationInput memory v1Ev =
            _evidenceInput(keccak256("ev.cross.replay.v1"), EVIDENCE_TYPE_ALLOWED);
        v1Ev.subjectId = v1SubjectId;
        v1Ev.authorityId = v1SubjectId;
        bytes memory v1EvCall = abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (v1Ev));
        requestVm.prank(RELAYER);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, delegateAlpha, AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );
        v1PrincipalAccount.executeDelegatedWithSignature(
            v1L2Id, address(evidenceRegistry), v1EvCall, deadline, nonce, v2Sig
        );

        // The hierarchical ERC-1271 account rejects the original delegation's L1 envelope.
        requestVm.prank(rootOwner);
        uint256 v2L1Id = principalAccount.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_ATTEST,
                principalSubjectId: principalSubjectId,
                delegate: delegateAlpha,
                target: address(anchor),
                selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
                scopeHash: EVIDENCE_TYPE_ALLOWED,
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 0,
                allowOffchainReceipts: true,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("l1.cross.replay"),
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            parentReceiptHash: bytes32(0),
            issuedAt: nowTs,
            expiresAt: nowTs + 1 hours,
            nonce: keccak256("l1.cross.nonce"),
            uri: "hierarchical:cross"
        });
        bytes32 rDigest = anchor.receiptDigest(receipt);
        bytes32 v1L1Digest = v1Delegation.delegatedL1Digest(address(principalAccount), v2L1Id, rDigest);
        bytes memory v1L1Envelope = abi.encodePacked(
            hierarchical.DELEGATED_SIG_MAGIC(),
            abi.encode(
                v2L1Id,
                address(anchor),
                AVAHierarchicalDelegation.L1PreimageKind.OffchainReceipt,
                abi.encode(receipt),
                _signEoa(DELEGATE_ALPHA_PK, v1L1Digest)
            )
        );
        require(
            principalAccount.isValidSignature(rDigest, v1L1Envelope) != IERC1271.isValidSignature.selector,
            "v1 L1 signature must fail on v2"
        );

        // The account rejects nested delegated execution.
        HierarchicalReentrantTarget reentrant = new HierarchicalReentrantTarget(principalAccount);
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                target: address(reentrant),
                selector: HierarchicalReentrantTarget.reenter.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 2 hours,
                maxUsesCap: 2,
                maxDepthCap: 1,
                enabled: true
            })
        );
        bytes memory reenterCall = abi.encodeCall(HierarchicalReentrantTarget.reenter, ());
        requestVm.prank(rootOwner);
        uint256 mReenter = principalAccount.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                principalSubjectId: principalSubjectId,
                delegate: address(reentrant),
                target: address(reentrant),
                selector: HierarchicalReentrantTarget.reenter.selector,
                scopeHash: bytes32(0),
                exactCallHash: keccak256(reenterCall),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 1 hours,
                maxUses: 2,
                allowOffchainReceipts: false,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );
        reentrant.setMandate(mReenter);
        requestVm.prank(address(reentrant));
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.executeDelegated(mReenter, address(reentrant), reenterCall);
    }

    function testSealedCustomGovernanceControllerRejectedAtGrantAndPostGrant() public {
        uint64 nowTs = uint64(block.timestamp);
        MockCustomRuleGovernance customGov = new MockCustomRuleGovernance(address(packageRegistry));

        // A custom L2 target requires an explicit workflow key.
        AVAHierarchicalDelegation.MandateInput memory wildcardCustom = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: bytes32(0),
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(customTarget),
            selector: MockScopedCustomTarget.submitMetric.selector,
            scopeHash: bytes32(0),
            exactCallHash: keccak256(abi.encodeCall(MockScopedCustomTarget.submitMetric, (7))),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 2 hours,
            maxUses: 2,
            allowOffchainReceipts: false,
            allowSubDelegation: false,
            maxSubDelegationDepth: 0
        });
        requestVm.prank(rootOwner);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantRootMandate(wildcardCustom);

        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                target: address(customGov),
                selector: MockCustomRuleGovernance.triggerCustomGovernance.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                maxDepthCap: 2,
                enabled: true
            })
        );

        bytes memory govCall = abi.encodeCall(MockCustomRuleGovernance.triggerCustomGovernance, (99));
        AVAHierarchicalDelegation.MandateInput memory govMandate = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(customGov),
            selector: MockCustomRuleGovernance.triggerCustomGovernance.selector,
            scopeHash: bytes32(0),
            exactCallHash: keccak256(govCall),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 3 hours,
            maxUses: 4,
            allowOffchainReceipts: false,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });

        govMandate.workflowKey = bytes32(0);
        requestVm.prank(rootOwner);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantRootMandate(govMandate);

        govMandate.workflowKey = REQUEST_WORKFLOW;
        requestVm.prank(rootOwner);
        uint256 mGovRoot = principalAccount.grantRootMandate(govMandate);

        govMandate.delegate = delegateBeta;
        govMandate.validUntil = nowTs + 2 hours;
        govMandate.maxUses = 2;
        govMandate.maxSubDelegationDepth = 1;
        requestVm.prank(delegateAlpha);
        uint256 mGovChild = hierarchical.grantSubMandate(mGovRoot, govMandate);

        require(hierarchical.isMandateActive(mGovRoot) && hierarchical.isMandateActive(mGovChild), "pre-seal active");
        requestVm.prank(delegateBeta);
        principalAccount.executeDelegated(mGovChild, address(customGov), govCall);
        require(customGov.governanceCalls() == 1, "pre-seal execution succeeded");

        // Sealing the workflow's governance controller invalidates both existing mandates.
        packageRegistry.sealGovernance(APP, REQUEST_WORKFLOW, requestPackageId, customGov);

        require(!hierarchical.isMandateActive(mGovRoot), "sealed controller must invalidate root");
        require(!hierarchical.isMandateActive(mGovChild), "sealed controller must invalidate child");

        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGovChild));
        principalAccount.executeDelegated(mGovChild, address(customGov), govCall);

        // Once sealed, the governance controller is also excluded from new root and child grants.
        govMandate.delegate = delegateGamma;
        govMandate.allowSubDelegation = false;
        govMandate.maxSubDelegationDepth = 0;
        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mGovChild));
        hierarchical.grantSubMandate(mGovChild, govMandate);

        requestVm.prank(rootOwner);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantRootMandate(govMandate);
    }

    function testBuiltinGovernedObjectDecisionChooseAndSupportedRequestDecoders() public {
        uint64 nowTs = uint64(block.timestamp);
        uint64 expiry = nowTs + 2 days;

        // A multi-hop object registration stays scoped to the approved object type.
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT,
                target: address(kernel),
                selector: AVAGovernanceKernel.registerGovernedObject.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 4,
                maxDepthCap: 2,
                enabled: true
            })
        );

        bytes memory evRegCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("obj.ev.1"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(rootOwner);
        uint256 evReceiptId = abi.decode(principalAccount.execute(address(evidenceRegistry), evRegCall), (uint256));

        AVAHierarchicalDelegation.MandateInput memory objIn = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: bytes32(0),
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(kernel),
            selector: AVAGovernanceKernel.registerGovernedObject.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 3 hours,
            maxUses: 3,
            allowOffchainReceipts: false,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        requestVm.prank(rootOwner);
        uint256 mObjAlpha = principalAccount.grantRootMandate(objIn);

        objIn.delegate = delegateBeta;
        objIn.workflowKey = REQUEST_WORKFLOW;
        objIn.scopeHash = OBJECT_TYPE;
        objIn.validUntil = nowTs + 2 hours;
        objIn.maxUses = 2;
        objIn.allowSubDelegation = false;
        objIn.maxSubDelegationDepth = 0;
        requestVm.prank(delegateAlpha);
        uint256 mObjBeta = hierarchical.grantSubMandate(mObjAlpha, objIn);

        bytes memory badObjCall = abi.encodeCall(
            AVAGovernanceKernel.registerGovernedObject,
            (
                AVAGovernanceKernel.GovernedObjectInput({
                    appId: APP,
                    workflowKey: REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    roleKey: ROLE_SOURCE,
                    objectTypeKey: OTHER_OBJECT_TYPE,
                    objectCommitment: keccak256("obj.commit.bad"),
                    parentObjectId: 0,
                    subjectId: principalSubjectId,
                    evidenceReceiptId: evReceiptId,
                    disclosurePolicyId: requestPolicyId,
                    metadataHash: keccak256("obj.meta.bad"),
                    authorityId: principalSubjectId,
                    uri: "hierarchical:obj-bad"
                })
            )
        );
        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mObjBeta));
        principalAccount.executeDelegated(mObjBeta, address(kernel), badObjCall);

        bytes memory okObjCall = abi.encodeCall(
            AVAGovernanceKernel.registerGovernedObject,
            (
                AVAGovernanceKernel.GovernedObjectInput({
                    appId: APP,
                    workflowKey: REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    roleKey: ROLE_SOURCE,
                    objectTypeKey: OBJECT_TYPE,
                    objectCommitment: keccak256("obj.commit.ok"),
                    parentObjectId: 0,
                    subjectId: principalSubjectId,
                    evidenceReceiptId: evReceiptId,
                    disclosurePolicyId: requestPolicyId,
                    metadataHash: keccak256("obj.meta.ok"),
                    authorityId: principalSubjectId,
                    uri: "hierarchical:obj-ok"
                })
            )
        );
        requestVm.prank(delegateBeta);
        uint256 objId = abi.decode(principalAccount.executeDelegated(mObjBeta, address(kernel), okObjCall), (uint256));
        require(kernel.getGovernedObject(objId).registeredBy == address(principalAccount), "governed object root");
        require(hierarchical.getMandate(mObjAlpha).usedCount == 1 && hierarchical.getMandate(mObjBeta).usedCount == 1, "obj quota");

        // A decision selector can serve multiple options with different action keys.
        IAVADecisionPolicy.Option[] memory options = new IAVADecisionPolicy.Option[](2);
        IAVADecisionPolicy.Option memory substantiveOpt = IAVADecisionPolicy.Option({
            key: OPTION_SUBSTANTIVE,
            kind: IAVADecisionPolicy.Kind.Substantive,
            actionKey: AVACoreTypes.ACTION_RECORD_ALLOCATION,
            parametersHash: PARAMETERS,
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
        IAVADecisionPolicy.Option memory procedureOpt = IAVADecisionPolicy.Option({
            key: OPTION_PROCEDURE,
            kind: IAVADecisionPolicy.Kind.SeekEvidence,
            actionKey: ACTION_PROCEDURE,
            parametersHash: keccak256("hierarchical.proc.params"),
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
        if (OPTION_PROCEDURE < OPTION_SUBSTANTIVE) {
            options[0] = procedureOpt;
            options[1] = substantiveOpt;
        } else {
            options[0] = substantiveOpt;
            options[1] = procedureOpt;
        }
        AVAFiniteDecisionPolicy decPolicy = new AVAFiniteDecisionPolicy(APP, REQUEST_WORKFLOW, options);
        AVAResolvedDecisionPolicy bridge = new AVAResolvedDecisionPolicy(decisions);

        AVACoreRulePackageRegistry.ModuleBinding[] memory base = _coreBindings(appModule);
        AVACoreRulePackageRegistry.ModuleBinding[] memory decBindings = new AVACoreRulePackageRegistry.ModuleBinding[](20);
        for (uint256 i; i < base.length; ++i) {
            decBindings[i] = base[i];
        }
        decBindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(bridge));
        decBindings[19] = _coreBinding(AVACapabilityKeys.DECISION_SET, address(decPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "hierarchical:decision-pkg"
            ),
            requestPackageId,
            decBindings
        );

        bytes32 reqHash = keccak256("hierarchical.decision.req.1");
        IAVARequestPolicy.RecognitionScope memory decScope = IAVARequestPolicy.RecognitionScope({
            claimHash: reqHash,
            useHash: RESPONSE_CLASS,
            burdenHash: BURDEN
        });
        uint256 decStateId = _createStateForCommitment(requestAllocation.recognitionScopeHash(decScope));
        uint256 decTransitionId = kernel.getRecognisedState(decStateId).lastTransitionId;
        IAVARequestPolicy.WitnessInput[] memory decPool = new IAVARequestPolicy.WitnessInput[](1);
        decPool[0] =
            IAVARequestPolicy.WitnessInput({recognisedStateId: decStateId, transitionId: decTransitionId, scope: decScope});

        bytes memory openCall = abi.encodeCall(
            AVADecisionRegistry.openRequest,
            (
                IAVADecisionPolicy.Request({
                    appId: APP,
                    workflowKey: REQUEST_WORKFLOW,
                    packageId: requestPackageId,
                    requestHash: reqHash,
                    executor: address(dummyExecutor),
                    responseClass: RESPONSE_CLASS,
                    burdenHash: BURDEN,
                    validUntil: expiry
                }),
                decPool,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(rootOwner);
        uint256 decRequestId = abi.decode(principalAccount.execute(address(decisions), openCall), (uint256));

        bytes memory createDecExecCall = abi.encodeCall(
            AVARequestAllocation.createDecisionRequest,
            (
                decRequestId,
                AVARequestAllocation.RequestInput(
                    decStateId, address(dummyExecutor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
                ),
                decPool,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(rootOwner);
        uint256 execRequestId =
            abi.decode(principalAccount.execute(address(requestAllocation), createDecExecCall), (uint256));

        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_PROCEDURE,
                target: address(decisions),
                selector: AVADecisionRegistry.choose.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 4,
                maxDepthCap: 2,
                enabled: true
            })
        );

        AVAHierarchicalDelegation.MandateInput memory decIn = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_PROCEDURE,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(decisions),
            selector: AVADecisionRegistry.choose.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 3 hours,
            maxUses: 3,
            allowOffchainReceipts: false,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        requestVm.prank(rootOwner);
        uint256 mDecAlpha = principalAccount.grantRootMandate(decIn);

        decIn.delegate = delegateBeta;
        decIn.scopeHash = hierarchical.decisionRequestScopeHash(decRequestId);
        decIn.validUntil = nowTs + 2 hours;
        decIn.maxUses = 2;
        decIn.allowSubDelegation = false;
        decIn.maxSubDelegationDepth = 0;
        requestVm.prank(delegateAlpha);
        uint256 mDecBeta = hierarchical.grantSubMandate(mDecAlpha, decIn);

        bytes memory wrongDecReqCall = abi.encodeCall(
            AVADecisionRegistry.choose,
            (decRequestId + 99, OPTION_PROCEDURE, 0, 0, ROLE_SOURCE, principalSubjectId, keccak256("wrong.req"))
        );
        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mDecBeta));
        principalAccount.executeDelegated(mDecBeta, address(decisions), wrongDecReqCall);

        // The substantive option requires allocation authority despite sharing the procedural selector.
        bytes memory escalateOptCall = abi.encodeCall(
            AVADecisionRegistry.choose,
            (decRequestId, OPTION_SUBSTANTIVE, execRequestId, 0, ROLE_SOURCE, principalSubjectId, keccak256("escalate"))
        );
        requestVm.prank(delegateBeta);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, delegateBeta, AVACoreTypes.ACTION_RECORD_ALLOCATION
            )
        );
        principalAccount.executeDelegated(mDecBeta, address(decisions), escalateOptCall);

        // The allowed procedural choice records a decision and leaves the allocation unchanged.
        bytes memory okProcCall = abi.encodeCall(
            AVADecisionRegistry.choose,
            (decRequestId, OPTION_PROCEDURE, 0, 0, ROLE_SOURCE, principalSubjectId, keccak256("seek.more.evidence"))
        );
        requestVm.prank(delegateBeta);
        uint256 decisionId =
            abi.decode(principalAccount.executeDelegated(mDecBeta, address(decisions), okProcCall), (uint256));
        require(decisions.getDecision(decisionId).option.key == OPTION_PROCEDURE, "procedural decision recorded");
        require(requestAllocation.getRequest(execRequestId).allocator == address(0), "substantive allocation untouched");
        require(hierarchical.getMandate(mDecAlpha).usedCount == 1 && hierarchical.getMandate(mDecBeta).usedCount == 1, "dec quota");

        // The child mandate scopes a request that carries a registered witness.
        ScopedWitnessHierarchicalRequestPolicy scopedReqPolicy = new ScopedWitnessHierarchicalRequestPolicy();
        AVACoreRulePackageRegistry.ModuleBinding[] memory supBindings = _coreBindings(appModule);
        supBindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(scopedReqPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                3,
                keccak256("request.compatibility"),
                "hierarchical:supported-req-pkg"
            ),
            requestPackageId,
            supBindings
        );

        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: actionCreateRequest,
                target: address(requestAllocation),
                selector: AVARequestAllocation.createSupportedRequest.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 4,
                maxDepthCap: 2,
                enabled: true
            })
        );

        AVAHierarchicalDelegation.MandateInput memory supIn = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: actionCreateRequest,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(requestAllocation),
            selector: AVARequestAllocation.createSupportedRequest.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 3 hours,
            maxUses: 3,
            allowOffchainReceipts: false,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        requestVm.prank(rootOwner);
        uint256 mSupAlpha = principalAccount.grantRootMandate(supIn);

        supIn.delegate = delegateBeta;
        supIn.scopeHash = RESPONSE_CLASS;
        supIn.validUntil = nowTs + 2 hours;
        supIn.maxUses = 2;
        supIn.allowSubDelegation = false;
        supIn.maxSubDelegationDepth = 0;
        requestVm.prank(delegateAlpha);
        uint256 mSupBeta = hierarchical.grantSubMandate(mSupAlpha, supIn);

        IAVARequestPolicy.RecognitionScope memory supScope = IAVARequestPolicy.RecognitionScope({
            claimHash: keccak256("hierarchical.sup.claim"),
            useHash: RESPONSE_CLASS,
            burdenHash: BURDEN
        });
        uint256 supStateId = _createStateForCommitment(requestAllocation.recognitionScopeHash(supScope));
        uint256 supTransitionId = kernel.getRecognisedState(supStateId).lastTransitionId;
        IAVARequestPolicy.WitnessInput[] memory supWitness = new IAVARequestPolicy.WitnessInput[](1);
        supWitness[0] = IAVARequestPolicy.WitnessInput({
            recognisedStateId: supStateId,
            transitionId: supTransitionId,
            scope: supScope
        });

        bytes memory badSupCall = abi.encodeCall(
            AVARequestAllocation.createSupportedRequest,
            (
                AVARequestAllocation.RequestInput(
                    supStateId, address(dummyExecutor), OTHER_RESPONSE_CLASS, keccak256("sup.p"), BURDEN, expiry
                ),
                supWitness,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(delegateBeta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mSupBeta));
        principalAccount.executeDelegated(mSupBeta, address(requestAllocation), badSupCall);

        bytes memory okSupCall = abi.encodeCall(
            AVARequestAllocation.createSupportedRequest,
            (
                AVARequestAllocation.RequestInput(
                    supStateId, address(dummyExecutor), RESPONSE_CLASS, keccak256("sup.p"), BURDEN, expiry
                ),
                supWitness,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(delegateBeta);
        uint256 supReqId =
            abi.decode(principalAccount.executeDelegated(mSupBeta, address(requestAllocation), okSupCall), (uint256));
        require(requestAllocation.getRequest(supReqId).creator == address(principalAccount), "supported req creator root");
        require(hierarchical.getMandate(mSupAlpha).usedCount == 1 && hierarchical.getMandate(mSupBeta).usedCount == 1, "sup quota");
    }

    function testV1AndForeignV2DelegatedAccountsCannotGrantRootMandateWhileMultisigCan() public {
        uint64 nowTs = uint64(block.timestamp);

        // The original registry rejects hierarchical delegation targets at configuration time.
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        v1Delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                target: address(hierarchical),
                selector: AVAHierarchicalDelegation.grantRootMandate.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 5,
                enabled: true
            })
        );

        AVAHierarchicalDelegation.MandateInput memory v2FromV1Input = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: v1SubjectId,
            delegate: delegateBeta,
            target: address(evidenceRegistry),
            selector: AVAEvidenceRegistry.registerEvidence.selector,
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 2 hours,
            maxUses: 2,
            allowOffchainReceipts: false,
            allowSubDelegation: true,
            maxSubDelegationDepth: 2
        });
        bytes memory grantRootCall = abi.encodeCall(AVAHierarchicalDelegation.grantRootMandate, (v2FromV1Input));

        // The root-grant restriction still applies independently when that account's owner forwards the call.
        requestVm.prank(rootOwner);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, address(v1PrincipalAccount)
            )
        );
        v1PrincipalAccount.execute(address(hierarchical), grantRootCall);

        // A hierarchical account bound to another registry cannot grant a root mandate here.
        AVAHierarchicalDelegation otherHierarchical =
            new AVAHierarchicalDelegation(kernel, address(v1Delegation), address(ruleGovernance));
        AVAHierarchicalDelegatedAccount foreignV2Account =
            new AVAHierarchicalDelegatedAccount(rootOwner, otherHierarchical);
        bytes32 foreignSubjectId = keccak256("hierarchical.subject.foreign-v2");
        identityRegistry.assignSubject(
            address(foreignV2Account), APP, ROLE_SOURCE, foreignSubjectId, "hierarchical:foreign-v2"
        );
        v2FromV1Input.principalSubjectId = foreignSubjectId;
        bytes memory foreignGrantCall = abi.encodeCall(AVAHierarchicalDelegation.grantRootMandate, (v2FromV1Input));
        requestVm.prank(rootOwner);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, address(foreignV2Account)
            )
        );
        foreignV2Account.execute(address(hierarchical), foreignGrantCall);

        // A hierarchical account owned by an original delegated account cannot grant as a root.
        AVAHierarchicalDelegatedAccount nestedV2Account =
            new AVAHierarchicalDelegatedAccount(address(v1PrincipalAccount), hierarchical);
        bytes32 nestedSubjectId = keccak256("hierarchical.subject.nested-v2");
        identityRegistry.assignSubject(
            address(nestedV2Account), APP, ROLE_SOURCE, nestedSubjectId, "hierarchical:nested-v2"
        );
        v2FromV1Input.principalSubjectId = nestedSubjectId;
        bytes memory nestedGrantCall = abi.encodeCall(AVAHierarchicalDelegatedAccount.grantRootMandate, (v2FromV1Input));
        requestVm.prank(rootOwner);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, address(nestedV2Account)
            )
        );
        v1PrincipalAccount.execute(address(nestedV2Account), nestedGrantCall);

        // Self-bound wrappers must expose an owner and return a nonzero address.
        MockSelfBoundNoOwnerWrapper noOwnerWrapper = new MockSelfBoundNoOwnerWrapper(hierarchical);
        bytes32 noOwnerSubj = keccak256("hierarchical.subject.no-owner-wrapper");
        identityRegistry.assignSubject(address(noOwnerWrapper), APP, ROLE_SOURCE, noOwnerSubj, "hierarchical:no-owner");
        v2FromV1Input.principalSubjectId = noOwnerSubj;
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, address(noOwnerWrapper)
            )
        );
        noOwnerWrapper.grantRoot(v2FromV1Input);

        MockSelfBoundZeroOwnerWrapper zeroOwnerWrapper = new MockSelfBoundZeroOwnerWrapper(hierarchical);
        bytes32 zeroOwnerSubj = keccak256("hierarchical.subject.zero-owner-wrapper");
        identityRegistry.assignSubject(
            address(zeroOwnerWrapper), APP, ROLE_SOURCE, zeroOwnerSubj, "hierarchical:zero-owner"
        );
        v2FromV1Input.principalSubjectId = zeroOwnerSubj;
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, address(zeroOwnerWrapper)
            )
        );
        zeroOwnerWrapper.grantRoot(v2FromV1Input);

        // An ordinary contract account can grant a root mandate.
        MockNonDelegatedRootAccount multisigRoot = new MockNonDelegatedRootAccount(rootOwner);
        bytes32 multisigSubjectId = keccak256("hierarchical.subject.multisig-root");
        identityRegistry.assignSubject(
            address(multisigRoot), APP, ROLE_SOURCE, multisigSubjectId, "hierarchical:multisig-root"
        );
        v2FromV1Input.principalSubjectId = multisigSubjectId;
        requestVm.prank(rootOwner);
        uint256 multisigMandateId = multisigRoot.grantRoot(hierarchical, v2FromV1Input);
        require(multisigMandateId != 0, "multisig root mandate id");
        require(
            hierarchical.getMandate(multisigMandateId).rootPrincipalAccount == address(multisigRoot),
            "multisig rootPrincipalAccount"
        );
        require(hierarchical.isMandateActive(multisigMandateId), "multisig mandate must be active");
    }

    function testEip7702ContractSlotsNativeEcdsaAndRootGranterPolicy() public {
        uint64 nowTs = uint64(block.timestamp);
        address eip7702Slot = hvm.addr(uint256(keccak256("hierarchical.7702.slot")));
        requestVm.etch(eip7702Slot, abi.encodePacked(bytes3(0xef0100), address(customTarget)));
        require(eip7702Slot.code.length == 23 && !AVACoreTypes.hasContractCode(eip7702Slot), "7702 slot fixture");

        // Slots requiring contract code reject EIP-7702 delegation designators.
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAHierarchicalDelegation(AVAGovernanceKernel(eip7702Slot), address(0), address(0));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAHierarchicalDelegation(kernel, eip7702Slot, address(0));

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAHierarchicalDelegation(kernel, address(0), eip7702Slot);

        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        new AVAHierarchicalDelegatedAccount(rootOwner, AVAHierarchicalDelegation(eip7702Slot));

        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                target: eip7702Slot,
                selector: MockScopedCustomTarget.submitMetric.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 4 hours,
                maxUsesCap: 3,
                maxDepthCap: 2,
                enabled: true
            })
        );

        AVAHierarchicalDelegation.MandateInput memory badPolicyMandate = _evidenceMandate(
            delegateAlpha, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
        );
        badPolicyMandate.policyModule = eip7702Slot;
        requestVm.prank(rootOwner);
        requestVm.expectRevert(AVACoreTypes.EmptyValue.selector);
        principalAccount.grantRootMandate(badPolicyMandate);

        // EIP-7702 accounts can verify signatures from their native ECDSA keys.
        uint256 eoa7702DelegatePk = 0x770201;
        address eoa7702Delegate = hvm.addr(eoa7702DelegatePk);
        requestVm.etch(eoa7702Delegate, abi.encodePacked(bytes3(0xef0100), address(customTarget)));
        require(
            eoa7702Delegate.code.length == 23 && !AVACoreTypes.hasContractCode(eoa7702Delegate),
            "7702 delegate fixture"
        );

        requestVm.prank(rootOwner);
        uint256 l2MandateId = principalAccount.grantRootMandate(
            _evidenceMandate(
                eoa7702Delegate,
                REQUEST_WORKFLOW,
                EVIDENCE_TYPE_ALLOWED,
                bytes32(0),
                nowTs,
                nowTs + 2 hours,
                2,
                false,
                0
            )
        );
        bytes memory evCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence,
            (_evidenceInput(keccak256("hierarchical.7702.l2.ev"), EVIDENCE_TYPE_ALLOWED))
        );
        bytes32 nonce = keccak256("hierarchical.7702.nonce");
        bytes32 execDigest = hierarchical.hierarchicalExecutionDigest(
            address(principalAccount), l2MandateId, 0, address(evidenceRegistry), keccak256(evCall), nowTs + 1 hours, nonce
        );
        bytes memory execSig = _signEoa(eoa7702DelegatePk, execDigest);
        requestVm.prank(RELAYER);
        uint256 evId = abi.decode(
            principalAccount.executeDelegatedWithSignature(
                l2MandateId, address(evidenceRegistry), evCall, nowTs + 1 hours, nonce, execSig
            ),
            (uint256)
        );
        require(evId != 0, "7702 delegate relayed L2 execution must succeed");

        requestVm.prank(rootOwner);
        uint256 l1MandateId = principalAccount.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_ATTEST,
                principalSubjectId: principalSubjectId,
                delegate: eoa7702Delegate,
                target: address(anchor),
                selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
                scopeHash: keccak256("hierarchical.7702.l1.scope"),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 0,
                allowOffchainReceipts: true,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("hierarchical.7702.l1.commit"),
            scopeHash: keccak256("hierarchical.7702.l1.scope"),
            parentReceiptHash: bytes32(0),
            issuedAt: nowTs,
            expiresAt: nowTs + 1 hours,
            nonce: keccak256("hierarchical.7702.l1.nonce"),
            uri: "hierarchical:7702-l1"
        });
        (bytes32 rDigest, bytes memory l1Sig) = _buildHierarchicalL1Envelope(l1MandateId, 0, eoa7702DelegatePk, receipt);
        require(
            principalAccount.isValidSignature(rDigest, l1Sig) == IERC1271.isValidSignature.selector,
            "7702 delegate L1 ERC-1271 signature must verify"
        );

        // The owner's native key remains valid for direct ERC-1271 verification.
        requestVm.etch(rootOwner, abi.encodePacked(bytes3(0xef0100), address(customTarget)));
        bytes32 directHash = keccak256("hierarchical.7702.owner.direct");
        require(
            principalAccount.isValidSignature(directHash, _signEoa(ROOT_OWNER_PK, directHash))
                == IERC1271.isValidSignature.selector,
            "7702 owner direct ECDSA must verify"
        );
        requestVm.etch(rootOwner, "");

        // Root eligibility depends on the delegated implementation of the EIP-7702 account.
        address normal7702Root = hvm.addr(uint256(keccak256("hierarchical.7702.normal-root")));
        bytes32 normal7702Subj = keccak256("hierarchical.subject.normal-7702");
        requestVm.etch(normal7702Root, abi.encodePacked(bytes3(0xef0100), address(customTarget)));
        identityRegistry.assignSubject(normal7702Root, APP, ROLE_SOURCE, normal7702Subj, "hierarchical:normal-7702");

        AVAHierarchicalDelegation.MandateInput memory normalRootInput = _evidenceMandate(
            delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, true, 2
        );
        normalRootInput.principalSubjectId = normal7702Subj;
        requestVm.prank(normal7702Root);
        uint256 normalRootMandateId = hierarchical.grantRootMandate(normalRootInput);
        require(normalRootMandateId != 0 && hierarchical.isMandateActive(normalRootMandateId), "normal 7702 EOA root");

        // An EIP-7702 account delegated to the original delegation account cannot grant a root mandate.
        address v1Delegated7702Root = hvm.addr(uint256(keccak256("hierarchical.7702.v1-delegated-root")));
        bytes32 v1Delegated7702Subj = keccak256("hierarchical.subject.v1-7702");
        requestVm.etch(v1Delegated7702Root, abi.encodePacked(bytes3(0xef0100), address(v1PrincipalAccount)));
        identityRegistry.assignSubject(
            v1Delegated7702Root, APP, ROLE_SOURCE, v1Delegated7702Subj, "hierarchical:v1-7702"
        );
        AVAHierarchicalDelegation.MandateInput memory v1RootInput = _evidenceMandate(
            delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
        );
        v1RootInput.principalSubjectId = v1Delegated7702Subj;
        // On an EVM without EIP-7702 delegation resolution, run the same interface checks
        // with the delegated implementation's runtime code at the account address.
        (bool resolved7702,) =
            v1Delegated7702Root.staticcall(abi.encodeWithSignature("DELEGATION_REGISTRY()"));
        if (!resolved7702) {
            requestVm.etch(v1Delegated7702Root, address(v1PrincipalAccount).code);
        }
        requestVm.prank(v1Delegated7702Root);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, v1Delegated7702Root
            )
        );
        hierarchical.grantRootMandate(v1RootInput);

        // An EIP-7702 account delegated to a foreign hierarchical account cannot grant a root mandate.
        AVAHierarchicalDelegation otherHierarchical =
            new AVAHierarchicalDelegation(kernel, address(v1Delegation), address(ruleGovernance));
        AVAHierarchicalDelegatedAccount foreignV2Account =
            new AVAHierarchicalDelegatedAccount(rootOwner, otherHierarchical);
        address v2Delegated7702Root = hvm.addr(uint256(keccak256("hierarchical.7702.v2-delegated-root")));
        bytes32 v2Delegated7702Subj = keccak256("hierarchical.subject.v2-7702");
        requestVm.etch(v2Delegated7702Root, abi.encodePacked(bytes3(0xef0100), address(foreignV2Account)));
        identityRegistry.assignSubject(
            v2Delegated7702Root, APP, ROLE_SOURCE, v2Delegated7702Subj, "hierarchical:v2-7702"
        );
        AVAHierarchicalDelegation.MandateInput memory v2RootInput = _evidenceMandate(
            delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
        );
        v2RootInput.principalSubjectId = v2Delegated7702Subj;
        (bool resolvedV2,) =
            v2Delegated7702Root.staticcall(abi.encodeWithSignature("HIERARCHICAL_DELEGATION()"));
        if (!resolvedV2) {
            requestVm.etch(v2Delegated7702Root, address(foreignV2Account).code);
        }
        requestVm.prank(v2Delegated7702Root);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, v2Delegated7702Root
            )
        );
        hierarchical.grantRootMandate(v2RootInput);
    }

    function testEip712DomainAndDomainSeparatorTrackChainFork() public {
        bytes32 domainTypeHash =
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
        uint256 origChainId = block.chainid;
        bytes32 origSep = hierarchical.domainSeparator();

        (
            bytes1 f0,
            string memory n0,
            string memory v0,
            uint256 cid0,
            address vc0,
            bytes32 salt0,
            uint256[] memory ext0
        ) = hierarchical.eip712Domain();
        require(f0 == hex"0f" && cid0 == origChainId && vc0 == address(hierarchical), "orig eip712Domain");
        require(salt0 == bytes32(0) && ext0.length == 0, "orig salt/ext");
        bytes32 expectedOrigSep =
            keccak256(abi.encode(domainTypeHash, keccak256(bytes(n0)), keccak256(bytes(v0)), cid0, vc0));
        require(origSep == expectedOrigSep, "orig domainSeparator mismatch");

        uint64 nowTs = uint64(block.timestamp);
        requestVm.prank(rootOwner);
        uint256 mId = principalAccount.grantRootMandate(
            _evidenceMandate(
                delegateAlpha,
                REQUEST_WORKFLOW,
                EVIDENCE_TYPE_ALLOWED,
                bytes32(0),
                nowTs,
                nowTs + 2 hours,
                2,
                false,
                0
            )
        );
        bytes memory evCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence,
            (_evidenceInput(keccak256("hierarchical.fork.ev"), EVIDENCE_TYPE_ALLOWED))
        );
        bytes32 nonce = keccak256("hierarchical.fork.nonce");
        bytes32 digestOldChain = hierarchical.hierarchicalExecutionDigest(
            address(principalAccount), mId, 0, address(evidenceRegistry), keccak256(evCall), nowTs + 1 hours, nonce
        );
        bytes memory sigOldChain = _signEoa(DELEGATE_ALPHA_PK, digestOldChain);

        uint256 forkedChainId = origChainId + 1001;
        requestVm.chainId(forkedChainId);

        (
            bytes1 f1,
            string memory n1,
            string memory v1,
            uint256 cid1,
            address vc1,
            bytes32 salt1,
            uint256[] memory ext1
        ) = hierarchical.eip712Domain();
        require(f1 == hex"0f" && cid1 == forkedChainId && vc1 == address(hierarchical), "forked eip712Domain");
        require(salt1 == bytes32(0) && ext1.length == 0, "forked salt/ext");

        bytes32 newSep = hierarchical.domainSeparator();
        bytes32 expectedNewSep =
            keccak256(abi.encode(domainTypeHash, keccak256(bytes(n1)), keccak256(bytes(v1)), cid1, vc1));
        require(newSep == expectedNewSep && newSep != origSep, "forked domainSeparator parity mismatch");

        // After the chain ID changes, relay verification requires a signature for the new EIP-712 domain.
        requestVm.prank(RELAYER);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, delegateAlpha, AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );
        principalAccount.executeDelegatedWithSignature(
            mId, address(evidenceRegistry), evCall, nowTs + 1 hours, nonce, sigOldChain
        );

        bytes32 digestNewChain = hierarchical.hierarchicalExecutionDigest(
            address(principalAccount), mId, 0, address(evidenceRegistry), keccak256(evCall), nowTs + 1 hours, nonce
        );
        require(digestNewChain != digestOldChain, "forked execution digest must differ");
        bytes memory sigNewChain = _signEoa(DELEGATE_ALPHA_PK, digestNewChain);
        requestVm.prank(RELAYER);
        uint256 evId = abi.decode(
            principalAccount.executeDelegatedWithSignature(
                mId, address(evidenceRegistry), evCall, nowTs + 1 hours, nonce, sigNewChain
            ),
            (uint256)
        );
        require(evId != 0, "forked-chain signature must execute cleanly");
    }

    function testMandateInheritanceAndFirstTimeChildNarrowingGetterParity() public {
        uint64 nowTs = uint64(block.timestamp);
        requestVm.prank(rootOwner);
        uint64 expectedEpoch = principalAccount.bumpPrincipalEpoch();
        require(expectedEpoch == 1, "expected non-zero principal epoch");

        {
            bytes memory call1 = abi.encodeCall(
                AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.parity.1"), EVIDENCE_TYPE_ALLOWED))
            );
            bytes32 callHash1 = keccak256(call1);

            requestVm.prank(rootOwner);
            uint256 mRoot = principalAccount.grantRootMandate(
                _evidenceMandate(
                    delegateAlpha, REQUEST_WORKFLOW, bytes32(0), bytes32(0), nowTs, nowTs + 4 hours, 4, true, 3
                )
            );
            // The child keeps the root workflow and supplies the first scope hash.
            requestVm.prank(delegateAlpha);
            uint256 mChild = hierarchical.grantSubMandate(
                mRoot,
                _evidenceMandate(
                    delegateBeta, REQUEST_WORKFLOW, EVIDENCE_TYPE_ALLOWED, bytes32(0), nowTs, nowTs + 3 hours, 3, true, 2
                )
            );
            // The grandchild keeps both constraints and supplies the first exact calldata hash.
            requestVm.prank(delegateBeta);
            uint256 mGrandchild = hierarchical.grantSubMandate(
                mChild,
                _evidenceMandate(
                    delegateGamma,
                    REQUEST_WORKFLOW,
                    EVIDENCE_TYPE_ALLOWED,
                    callHash1,
                    nowTs,
                    nowTs + 2 hours,
                    2,
                    true,
                    1
                )
            );
            // The next grant retains all three inherited constraints.
            requestVm.prank(delegateGamma);
            uint256 mGreatGrandchild = hierarchical.grantSubMandate(
                mGrandchild,
                _evidenceMandate(
                    delegateDelta,
                    REQUEST_WORKFLOW,
                    EVIDENCE_TYPE_ALLOWED,
                    callHash1,
                    nowTs,
                    nowTs + 1 hours,
                    1,
                    false,
                    0
                )
            );

            _assertMandateParity(
                MandateParityExpectation({
                    mandateId: mRoot,
                    parentMandateId: 0,
                    rootMandateId: mRoot,
                    granter: address(principalAccount),
                    delegate: delegateAlpha,
                    principalEpoch: expectedEpoch,
                    validAfter: nowTs,
                    validUntil: nowTs + 4 hours,
                    maxUses: 4,
                    depth: 0,
                    maxSubDelegationDepth: 3,
                    allowSubDelegation: true,
                    workflowKey: REQUEST_WORKFLOW,
                    scopeHash: bytes32(0),
                    exactCallHash: bytes32(0)
                })
            );
            _assertMandateParity(
                MandateParityExpectation({
                    mandateId: mChild,
                    parentMandateId: mRoot,
                    rootMandateId: mRoot,
                    granter: delegateAlpha,
                    delegate: delegateBeta,
                    principalEpoch: expectedEpoch,
                    validAfter: nowTs,
                    validUntil: nowTs + 3 hours,
                    maxUses: 3,
                    depth: 1,
                    maxSubDelegationDepth: 2,
                    allowSubDelegation: true,
                    workflowKey: REQUEST_WORKFLOW,
                    scopeHash: EVIDENCE_TYPE_ALLOWED,
                    exactCallHash: bytes32(0)
                })
            );
            _assertMandateParity(
                MandateParityExpectation({
                    mandateId: mGrandchild,
                    parentMandateId: mChild,
                    rootMandateId: mRoot,
                    granter: delegateBeta,
                    delegate: delegateGamma,
                    principalEpoch: expectedEpoch,
                    validAfter: nowTs,
                    validUntil: nowTs + 2 hours,
                    maxUses: 2,
                    depth: 2,
                    maxSubDelegationDepth: 1,
                    allowSubDelegation: true,
                    workflowKey: REQUEST_WORKFLOW,
                    scopeHash: EVIDENCE_TYPE_ALLOWED,
                    exactCallHash: callHash1
                })
            );
            _assertMandateParity(
                MandateParityExpectation({
                    mandateId: mGreatGrandchild,
                    parentMandateId: mGrandchild,
                    rootMandateId: mRoot,
                    granter: delegateGamma,
                    delegate: delegateDelta,
                    principalEpoch: expectedEpoch,
                    validAfter: nowTs,
                    validUntil: nowTs + 1 hours,
                    maxUses: 1,
                    depth: 3,
                    maxSubDelegationDepth: 0,
                    allowSubDelegation: false,
                    workflowKey: REQUEST_WORKFLOW,
                    scopeHash: EVIDENCE_TYPE_ALLOWED,
                    exactCallHash: callHash1
                })
            );

            requestVm.prank(delegateDelta);
            uint256 evId1 = abi.decode(
                principalAccount.executeDelegated(mGreatGrandchild, address(evidenceRegistry), call1), (uint256)
            );
            require(evId1 != 0, "chain 1 execution failed");
        }

        {
            bytes memory call2 = abi.encodeCall(
                AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("ev.parity.2"), EVIDENCE_TYPE_ALLOWED))
            );
            bytes32 callHash2 = keccak256(call2);

            // In the second tree, the root sets scope and calldata while leaving the workflow open.
            requestVm.prank(rootOwner);
            uint256 mRoot2 = principalAccount.grantRootMandate(
                _evidenceMandate(
                    delegateAlpha, bytes32(0), EVIDENCE_TYPE_ALLOWED, callHash2, nowTs, nowTs + 4 hours, 3, true, 2
                )
            );
            // The child supplies the first workflow key and keeps both root hashes.
            requestVm.prank(delegateAlpha);
            uint256 mChild2 = hierarchical.grantSubMandate(
                mRoot2,
                _evidenceMandate(
                    delegateBeta,
                    REQUEST_WORKFLOW,
                    EVIDENCE_TYPE_ALLOWED,
                    callHash2,
                    nowTs,
                    nowTs + 3 hours,
                    2,
                    true,
                    1
                )
            );
            // The grandchild keeps the child's workflow key and the root's two hashes.
            requestVm.prank(delegateBeta);
            uint256 mGrandchild2 = hierarchical.grantSubMandate(
                mChild2,
                _evidenceMandate(
                    delegateGamma,
                    REQUEST_WORKFLOW,
                    EVIDENCE_TYPE_ALLOWED,
                    callHash2,
                    nowTs,
                    nowTs + 2 hours,
                    1,
                    false,
                    0
                )
            );

            _assertMandateParity(
                MandateParityExpectation({
                    mandateId: mRoot2,
                    parentMandateId: 0,
                    rootMandateId: mRoot2,
                    granter: address(principalAccount),
                    delegate: delegateAlpha,
                    principalEpoch: expectedEpoch,
                    validAfter: nowTs,
                    validUntil: nowTs + 4 hours,
                    maxUses: 3,
                    depth: 0,
                    maxSubDelegationDepth: 2,
                    allowSubDelegation: true,
                    workflowKey: bytes32(0),
                    scopeHash: EVIDENCE_TYPE_ALLOWED,
                    exactCallHash: callHash2
                })
            );
            _assertMandateParity(
                MandateParityExpectation({
                    mandateId: mChild2,
                    parentMandateId: mRoot2,
                    rootMandateId: mRoot2,
                    granter: delegateAlpha,
                    delegate: delegateBeta,
                    principalEpoch: expectedEpoch,
                    validAfter: nowTs,
                    validUntil: nowTs + 3 hours,
                    maxUses: 2,
                    depth: 1,
                    maxSubDelegationDepth: 1,
                    allowSubDelegation: true,
                    workflowKey: REQUEST_WORKFLOW,
                    scopeHash: EVIDENCE_TYPE_ALLOWED,
                    exactCallHash: callHash2
                })
            );
            _assertMandateParity(
                MandateParityExpectation({
                    mandateId: mGrandchild2,
                    parentMandateId: mChild2,
                    rootMandateId: mRoot2,
                    granter: delegateBeta,
                    delegate: delegateGamma,
                    principalEpoch: expectedEpoch,
                    validAfter: nowTs,
                    validUntil: nowTs + 2 hours,
                    maxUses: 1,
                    depth: 2,
                    maxSubDelegationDepth: 0,
                    allowSubDelegation: false,
                    workflowKey: REQUEST_WORKFLOW,
                    scopeHash: EVIDENCE_TYPE_ALLOWED,
                    exactCallHash: callHash2
                })
            );

            requestVm.prank(delegateGamma);
            uint256 evId2 = abi.decode(
                principalAccount.executeDelegated(mGrandchild2, address(evidenceRegistry), call2), (uint256)
            );
            require(evId2 != 0, "chain 2 execution failed");
        }
    }

    struct MandateParityExpectation {
        uint256 mandateId;
        uint256 parentMandateId;
        uint256 rootMandateId;
        address granter;
        address delegate;
        uint64 principalEpoch;
        uint64 validAfter;
        uint64 validUntil;
        uint32 maxUses;
        uint8 depth;
        uint8 maxSubDelegationDepth;
        bool allowSubDelegation;
        bytes32 workflowKey;
        bytes32 scopeHash;
        bytes32 exactCallHash;
    }

    function _assertMandateParity(MandateParityExpectation memory exp) private view {
        AVAHierarchicalDelegation.Mandate memory m = hierarchical.getMandate(exp.mandateId);
        require(m.id == exp.mandateId, "mandate id mismatch");
        require(m.parentMandateId == exp.parentMandateId, "parentMandateId mismatch");
        require(m.rootMandateId == exp.rootMandateId, "rootMandateId mismatch");
        require(m.appId == APP, "appId mismatch");
        require(m.workflowKey == exp.workflowKey, "workflowKey mismatch");
        require(m.roleKey == ROLE_SOURCE, "roleKey mismatch");
        require(m.actionKey == AVACoreTypes.ACTION_REGISTER_EVIDENCE, "actionKey mismatch");
        require(m.principalSubjectId == principalSubjectId, "principalSubjectId mismatch");
        require(m.scopeHash == exp.scopeHash, "scopeHash mismatch");
        require(m.exactCallHash == exp.exactCallHash, "exactCallHash mismatch");
        require(m.policyModule == address(0) && m.policyModuleIdentityHash == bytes32(0), "policyModule mismatch");
        require(m.rootPrincipalAccount == address(principalAccount), "rootPrincipalAccount mismatch");
        require(m.granter == exp.granter, "granter mismatch");
        require(m.delegate == exp.delegate, "delegate mismatch");
        require(
            m.target == address(evidenceRegistry) && m.selector == AVAEvidenceRegistry.registerEvidence.selector,
            "target/selector mismatch"
        );
        require(m.principalEpoch == exp.principalEpoch, "principalEpoch mismatch");
        require(m.validAfter == exp.validAfter && m.validUntil == exp.validUntil, "validity window mismatch");
        require(m.maxUses == exp.maxUses && m.usedCount == 0, "quota mismatch");
        require(
            m.depth == exp.depth && m.maxSubDelegationDepth == exp.maxSubDelegationDepth
                && m.allowSubDelegation == exp.allowSubDelegation && !m.allowOffchainReceipts && !m.revoked
                && !m.frozen,
            "hierarchy/flags mismatch"
        );
    }

    function testRuntimeBytecodeSizeWithinEip170Headroom() public view {
        require(address(hierarchical).code.length <= 23_552, "AVAHierarchicalDelegation exceeds 23,552 B headroom");
        require(
            address(principalAccount).code.length <= 23_552, "AVAHierarchicalDelegatedAccount exceeds 23,552 B headroom"
        );
    }

    function testWildcardWorkflowKeyResolvesPolicyContextLeasePolicyAndGovernanceIsolation() public {
        uint64 nowTs = uint64(block.timestamp);
        // Register a second workflow so we can test denylist, lease scoping, and governanceController isolation.
        uint256 otherPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                OTHER_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("hierarchical.other.compat"),
                "test:other-wf"
            ),
            _coreBindings(appModule)
        );

        // 1) Workflow-denylist policy receives resolved actualWorkflowKey on wildcard L2 & L1 mandates.
        WorkflowDenylistDelegationPolicy denyPolicy = new WorkflowDenylistDelegationPolicy(OTHER_WORKFLOW);
        AVAHierarchicalDelegation.MandateInput memory l2Wild = _evidenceMandate(
            delegateAlpha, bytes32(0), bytes32(0), bytes32(0), nowTs, nowTs + 4 hours, 5, false, 0
        );
        l2Wild.policyModule = address(denyPolicy);
        requestVm.prank(rootOwner);
        uint256 mDeny = principalAccount.grantRootMandate(l2Wild);

        bytes memory okCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("wild.ok.1"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(delegateAlpha);
        principalAccount.executeDelegated(mDeny, address(evidenceRegistry), okCall);

        AVAEvidenceRegistry.EvidenceRegistrationInput memory deniedEv =
            _evidenceInput(keccak256("wild.denied.1"), EVIDENCE_TYPE_ALLOWED);
        deniedEv.workflowKey = OTHER_WORKFLOW;
        deniedEv.packageId = otherPkgId;
        bytes memory deniedCall = abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (deniedEv));
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(
            abi.encodeWithSelector(WorkflowDenylistDelegationPolicy.DeniedWorkflow.selector, OTHER_WORKFLOW)
        );
        principalAccount.executeDelegated(mDeny, address(evidenceRegistry), deniedCall);

        // 2) AVALeasePolicy works with wildcard workflowKey mandates using the actual resolved workflowKey.
        AVALeasePolicy leasePolicy = new AVALeasePolicy(authorityMatrix, address(0), address(0));
        leasePolicy.grantLease(
            AVALeasePolicy.LeaseInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                subjectId: principalSubjectId,
                leasedAfter: nowTs - 1,
                leasedUntil: nowTs + 6 hours,
                maxRenewals: 0,
                maxRenewalExtension: 0
            })
        );
        AVAHierarchicalDelegation.MandateInput memory l2Lease = _evidenceMandate(
            delegateBeta, bytes32(0), bytes32(0), bytes32(0), nowTs, nowTs + 4 hours, 5, false, 0
        );
        l2Lease.policyModule = address(leasePolicy);
        requestVm.prank(rootOwner);
        uint256 mLease = principalAccount.grantRootMandate(l2Lease);

        bytes memory leaseOkCall = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence, (_evidenceInput(keccak256("wild.lease.ok"), EVIDENCE_TYPE_ALLOWED))
        );
        requestVm.prank(delegateBeta);
        principalAccount.executeDelegated(mLease, address(evidenceRegistry), leaseOkCall);

        requestVm.prank(delegateBeta);
        hvm.expectRevert(
            abi.encodeWithSelector(
                AVALeasePolicy.NoActiveLease.selector, APP, OTHER_WORKFLOW, ROLE_SOURCE, principalSubjectId
            )
        );
        principalAccount.executeDelegated(mLease, address(evidenceRegistry), deniedCall);

        // 3) Wildcard L1 mandate resolves actualWorkflowKey for AVALeasePolicy and denylist policy.
        AVAHierarchicalDelegation.MandateInput memory l1Wild = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: bytes32(0),
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            principalSubjectId: principalSubjectId,
            delegate: delegateGamma,
            target: address(anchor),
            selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(leasePolicy),
            validAfter: nowTs,
            validUntil: nowTs + 4 hours,
            maxUses: 0,
            allowOffchainReceipts: true,
            allowSubDelegation: false,
            maxSubDelegationDepth: 0
        });
        requestVm.prank(rootOwner);
        uint256 mL1Lease = principalAccount.grantRootMandate(l1Wild);

        AVAOffchainAnchorExtension.OffchainReceiptData memory rGood = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("wild.l1.good"),
            scopeHash: EVIDENCE_TYPE_ALLOWED,
            parentReceiptHash: bytes32(0),
            issuedAt: nowTs,
            expiresAt: nowTs + 1 hours,
            nonce: keccak256("wild.l1.n1"),
            uri: "hierarchical:wild-l1-good"
        });
        (bytes32 dGood, bytes memory sigGood) = _buildHierarchicalL1Envelope(mL1Lease, 0, DELEGATE_GAMMA_PK, rGood);
        require(
            principalAccount.isValidSignature(dGood, sigGood) == IERC1271.isValidSignature.selector,
            "wildcard L1 with valid lease must pass"
        );

        AVAOffchainAnchorExtension.OffchainReceiptData memory rNoLease = rGood;
        rNoLease.workflowKey = OTHER_WORKFLOW;
        rNoLease.packageId = otherPkgId;
        rNoLease.nonce = keccak256("wild.l1.n2");
        (bytes32 dNoLease, bytes memory sigNoLease) =
            _buildHierarchicalL1Envelope(mL1Lease, 0, DELEGATE_GAMMA_PK, rNoLease);
        require(
            principalAccount.isValidSignature(dNoLease, sigNoLease) != IERC1271.isValidSignature.selector,
            "wildcard L1 on unleased workflow must fail"
        );

        // 4) governanceController isolation enforced at execution/L1 verification when mandate workflowKey == 0.
        MockDualDecisionGovernanceController dualDecision =
            new MockDualDecisionGovernanceController(kernel, address(packageRegistry));
        dualDecision.setRequest(APP, REQUEST_WORKFLOW, OPTION_PROCEDURE, ACTION_PROCEDURE);
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_PROCEDURE,
                target: address(dualDecision),
                selector: AVADecisionRegistry.choose.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 8 hours,
                maxUsesCap: 5,
                maxDepthCap: 2,
                enabled: true
            })
        );
        requestVm.prank(rootOwner);
        uint256 mDualL2 = principalAccount.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: bytes32(0),
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_PROCEDURE,
                principalSubjectId: principalSubjectId,
                delegate: delegateDelta,
                target: address(dualDecision),
                selector: AVADecisionRegistry.choose.selector,
                scopeHash: bytes32(0),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 4 hours,
                maxUses: 5,
                allowOffchainReceipts: false,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );
        bytes memory chooseCall = abi.encodeCall(
            AVADecisionRegistry.choose,
            (1, OPTION_PROCEDURE, 0, 0, ROLE_SOURCE, principalSubjectId, REASON)
        );
        // Succeeds for REQUEST_WORKFLOW where dualDecision is not governanceController.
        requestVm.prank(delegateDelta);
        principalAccount.executeDelegated(mDualL2, address(dualDecision), chooseCall);
        require(dualDecision.chooseCalls() == 1, "unsealed workflow choose should succeed");

        // Seal dualDecision as governanceController for OTHER_WORKFLOW; wildcard mandate must now reject OTHER_WORKFLOW.
        packageRegistry.sealGovernance(APP, OTHER_WORKFLOW, otherPkgId, dualDecision);
        dualDecision.setRequest(APP, OTHER_WORKFLOW, OPTION_PROCEDURE, ACTION_PROCEDURE);
        requestVm.prank(delegateDelta);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mDualL2));
        principalAccount.executeDelegated(mDualL2, address(dualDecision), chooseCall);

        // Same governanceController isolation for wildcard L1 verification.
        bytes32 thirdWorkflow = keccak256("hierarchical.third.governed.workflow");
        uint256 thirdPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(
                APP,
                thirdWorkflow,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                1,
                keccak256("hierarchical.third.compat"),
                "test:third-wf"
            ),
            _coreBindings(appModule)
        );
        MockDualAnchorGovernanceController dualAnchor =
            new MockDualAnchorGovernanceController(kernel, address(packageRegistry));
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_ATTEST,
                target: address(dualAnchor),
                selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
                allowL1: true,
                allowL2: false,
                maxDuration: 8 hours,
                maxUsesCap: 0,
                maxDepthCap: 2,
                enabled: true
            })
        );
        requestVm.prank(rootOwner);
        uint256 mDualL1 = principalAccount.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: bytes32(0),
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_ATTEST,
                principalSubjectId: principalSubjectId,
                delegate: delegateDelta,
                target: address(dualAnchor),
                selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
                scopeHash: bytes32(0),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 4 hours,
                maxUses: 0,
                allowOffchainReceipts: true,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );
        packageRegistry.sealGovernance(APP, thirdWorkflow, thirdPkgId, dualAnchor);

        AVAOffchainAnchorExtension.OffchainReceiptData memory rGov = rGood;
        rGov.workflowKey = thirdWorkflow;
        rGov.packageId = thirdPkgId;
        rGov.nonce = keccak256("wild.l1.gov");
        bytes32 govDigest = dualAnchor.receiptDigest(rGov);
        bytes32 hGovDigest = hierarchical.hierarchicalL1Digest(address(principalAccount), mDualL1, 0, govDigest);
        bytes memory govPayload = abi.encode(
            mDualL1,
            address(dualAnchor),
            AVAHierarchicalDelegation.L1PreimageKind.OffchainReceipt,
            abi.encode(rGov),
            _signEoa(DELEGATE_DELTA_PK, hGovDigest)
        );
        bytes memory govSig = abi.encodePacked(hierarchical.DELEGATED_SIG_MAGIC(), govPayload);
        require(
            principalAccount.isValidSignature(govDigest, govSig) != IERC1271.isValidSignature.selector,
            "wildcard L1 targeting sealed governanceController must fail"
        );
    }

    function testHighGasProxyForbiddenTargetAndRootGranterAreDetectedByProbe() public {
        HighGasProxyForbiddenTarget proxyTarget = new HighGasProxyForbiddenTarget();
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        hierarchical.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                target: address(proxyTarget),
                selector: HighGasProxyForbiddenTarget.submitMetric.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 8 hours,
                maxUsesCap: 5,
                maxDepthCap: 2,
                enabled: true
            })
        );

        HighGasProxyDelegatedGranter proxyGranter = new HighGasProxyDelegatedGranter(address(v1Delegation));
        bytes32 proxySubj = keccak256("hierarchical.proxy.granter.subject");
        identityRegistry.assignSubject(address(proxyGranter), APP, ROLE_SOURCE, proxySubj, "hierarchical:proxy-granter");

        uint64 nowTs = uint64(block.timestamp);
        AVAHierarchicalDelegation.MandateInput memory inp = _evidenceMandate(
            delegateAlpha, REQUEST_WORKFLOW, bytes32(0), bytes32(0), nowTs, nowTs + 2 hours, 2, false, 0
        );
        inp.principalSubjectId = proxySubj;
        hvm.expectRevert(
            abi.encodeWithSelector(AVAHierarchicalDelegation.DelegatedAccountCannotGrantRoot.selector, address(proxyGranter))
        );
        proxyGranter.grantRoot(hierarchical, inp);
    }

    function testL1OffchainReceiptExpiresAtBoundedByMandate() public {
        uint64 nowTs = uint64(block.timestamp);
        uint64 rootValidUntil = nowTs + 4 hours;
        uint64 leafValidUntil = nowTs + 2 hours;

        AVAHierarchicalDelegation.MandateInput memory l1In = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(anchor),
            selector: AVAOffchainAnchorExtension.materializeAnchoredReceipt.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: rootValidUntil,
            maxUses: 0,
            allowOffchainReceipts: true,
            allowSubDelegation: true,
            maxSubDelegationDepth: 1
        });
        requestVm.prank(rootOwner);
        uint256 rootId = principalAccount.grantRootMandate(l1In);

        l1In.delegate = delegateBeta;
        l1In.validUntil = leafValidUntil;
        l1In.allowSubDelegation = false;
        l1In.maxSubDelegationDepth = 0;
        requestVm.prank(delegateAlpha);
        uint256 leafId = hierarchical.grantSubMandate(rootId, l1In);

        AVAOffchainAnchorExtension.OffchainReceiptData memory base = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("hierarchical.l1.receipt"),
            scopeHash: bytes32(0),
            parentReceiptHash: bytes32(0),
            issuedAt: nowTs,
            expiresAt: leafValidUntil,
            nonce: keccak256("hierarchical.l1.nonce.exact"),
            uri: "hierarchical:l1-expiry"
        });

        // Exact boundary expiresAt == leaf.validUntil is permitted.
        (bytes32 okDigest, bytes memory okSig) = _buildHierarchicalL1Envelope(leafId, 1, DELEGATE_BETA_PK, base);
        require(
            principalAccount.isValidSignature(okDigest, okSig) == IERC1271.isValidSignature.selector,
            "expiresAt == leaf.validUntil must validate"
        );

        // Zero (non-expiring), exceeding leaf.validUntil (even if <= root.validUntil), uint64.max, and < issuedAt must fail.
        uint64[5] memory badExpiries =
            [uint64(0), leafValidUntil + 1, rootValidUntil, type(uint64).max, nowTs - 1];
        for (uint256 i; i < badExpiries.length; ++i) {
            AVAOffchainAnchorExtension.OffchainReceiptData memory bad = base;
            bad.expiresAt = badExpiries[i];
            bad.nonce = keccak256(abi.encode("hierarchical.l1.bad-expiry", i));
            (bytes32 badDigest, bytes memory badSig) = _buildHierarchicalL1Envelope(leafId, 1, DELEGATE_BETA_PK, bad);
            require(
                principalAccount.isValidSignature(badDigest, badSig) == bytes4(0xffffffff),
                "unbounded or inverted expiresAt must be rejected on hierarchical L1"
            );
        }
    }

    function testHasPolicyIdentityEdgeCases() public {
        uint64 nowTs = uint64(block.timestamp);
        HierarchicalIdentityPolicyFixture policy = new HierarchicalIdentityPolicyFixture();
        AVAHierarchicalDelegation.MandateInput memory inp = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(customTarget),
            selector: MockScopedCustomTarget.submitMetric.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(policy),
            validAfter: nowTs,
            validUntil: nowTs + 2 hours,
            maxUses: 5,
            allowOffchainReceipts: false,
            allowSubDelegation: false,
            maxSubDelegationDepth: 0
        });

        requestVm.prank(rootOwner);
        uint256 mId = principalAccount.grantRootMandate(inp);
        require(hierarchical.isMandateActive(mId), "wide 64B policy identity must stay active");

        bytes memory callData = abi.encodeCall(MockScopedCustomTarget.submitMetric, (11));
        requestVm.prank(delegateAlpha);
        principalAccount.executeDelegated(mId, address(customTarget), callData);
        require(customTarget.lastValue() == 11, "wide 64B policy execution failed");

        policy.setMode(1);
        require(hierarchical.isMandateActive(mId), "exact 32B policy identity must stay active");

        uint8[5] memory badModes = [uint8(2), 3, 4, 5, 6];
        for (uint256 i; i < badModes.length; ++i) {
            policy.setMode(badModes[i]);
            require(!hierarchical.isMandateActive(mId), "invalid policy identity must be inactive");
            requestVm.prank(delegateAlpha);
            hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mId));
            principalAccount.executeDelegated(mId, address(customTarget), callData);
        }

        policy.setMode(0);
        require(hierarchical.isMandateActive(mId), "wide 64B policy must recover before etch");
        HierarchicalEtchVm(address(uint160(uint256(keccak256("hevm cheat code"))))).etch(address(policy), "");
        require(!hierarchical.isMandateActive(mId), "no-code policy must be inactive");
        requestVm.prank(delegateAlpha);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mId));
        principalAccount.executeDelegated(mId, address(customTarget), callData);

        inp.policyModule = delegateBeta;
        requestVm.prank(rootOwner);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EmptyValue.selector));
        principalAccount.grantRootMandate(inp);
    }

    function _compactAndBadSigs(uint256 pk, bytes32 digest)
        private
        returns (bytes memory compactSig, bytes memory highSSig, bytes memory badVSig)
    {
        (uint8 v, bytes32 r, bytes32 s) = hvm.sign(pk, digest);
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        compactSig = abi.encodePacked(r, bytes32((uint256(v - 27) << 255) | uint256(s)));
        highSSig = abi.encodePacked(r, bytes32(secp256k1n - uint256(s)), uint8(v == 27 ? 28 : 27));
        badVSig = abi.encodePacked(r, s, uint8(v - 27));
    }

    function testCompactEip2098AndMalleabilityParity() public {
        // 1. AVAHierarchicalDelegatedAccount owner ERC-1271 path (calldata).
        bytes32 ownerDigest = keccak256("hierarchical.owner.compact");
        (bytes memory ownerCompact, bytes memory ownerHighS, bytes memory ownerBadV) =
            _compactAndBadSigs(ROOT_OWNER_PK, ownerDigest);
        require(
            principalAccount.isValidSignature(ownerDigest, ownerCompact) == IERC1271.isValidSignature.selector,
            "hier owner compact"
        );
        require(principalAccount.isValidSignature(ownerDigest, ownerHighS) == bytes4(0xffffffff), "hier owner high-s");
        require(principalAccount.isValidSignature(ownerDigest, ownerBadV) == bytes4(0xffffffff), "hier owner bad-v");

        // 2. AVAHierarchicalDelegation.consumeSignedExecution (calldata).
        uint64 nowTs = uint64(block.timestamp);
        bytes memory callData = abi.encodeCall(MockScopedCustomTarget.submitMetric, (99));
        AVAHierarchicalDelegation.MandateInput memory inp = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(customTarget),
            selector: MockScopedCustomTarget.submitMetric.selector,
            scopeHash: bytes32(0),
            exactCallHash: keccak256(callData),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 2 hours,
            maxUses: 2,
            allowOffchainReceipts: false,
            allowSubDelegation: false,
            maxSubDelegationDepth: 0
        });
        requestVm.prank(rootOwner);
        uint256 l2Id = principalAccount.grantRootMandate(inp);
        uint64 deadline = nowTs + 60;
        bytes32 nonce = keccak256("hier.compact.nonce");
        bytes32 execDigest = hierarchical.hierarchicalExecutionDigest(
            address(principalAccount), l2Id, 0, address(customTarget), keccak256(callData), deadline, nonce
        );
        (bytes memory execCompact, bytes memory execHighS, bytes memory execBadV) =
            _compactAndBadSigs(DELEGATE_ALPHA_PK, execDigest);

        requestVm.prank(RELAYER);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, delegateAlpha, ACTION_CUSTOM));
        principalAccount.executeDelegatedWithSignature(l2Id, address(customTarget), callData, deadline, nonce, execHighS);

        requestVm.prank(RELAYER);
        hvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, delegateAlpha, ACTION_CUSTOM));
        principalAccount.executeDelegatedWithSignature(l2Id, address(customTarget), callData, deadline, nonce, execBadV);

        requestVm.prank(RELAYER);
        principalAccount.executeDelegatedWithSignature(
            l2Id, address(customTarget), callData, deadline, nonce, execCompact
        );
        require(customTarget.lastValue() == 99, "hier compact relayed L2");

        // 3. AVAHierarchicalDelegation.isValidHierarchicalL1Signature (memory).
        AVAHierarchicalDelegation.MandateInput memory l1Inp = AVAHierarchicalDelegation.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            principalSubjectId: principalSubjectId,
            delegate: delegateAlpha,
            target: address(anchor),
            selector: anchor.materializeAnchoredReceipt.selector,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 2 hours,
            maxUses: 0,
            allowOffchainReceipts: true,
            allowSubDelegation: false,
            maxSubDelegationDepth: 0
        });
        requestVm.prank(rootOwner);
        uint256 l1Id = principalAccount.grantRootMandate(l1Inp);
        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_ATTEST,
            authorityId: principalSubjectId,
            signer: address(principalAccount),
            subjectId: principalSubjectId,
            commitment: keccak256("hier.l1.compact"),
            scopeHash: bytes32(0),
            parentReceiptHash: bytes32(0),
            issuedAt: nowTs,
            expiresAt: nowTs + 30 minutes,
            nonce: keccak256("hier.l1.compact.nonce"),
            uri: "ava://hier/compact"
        });
        bytes32 rDigest = anchor.receiptDigest(receipt);
        bytes32 hDigest = hierarchical.hierarchicalL1Digest(address(principalAccount), l1Id, 0, rDigest);
        (bytes memory l1Compact, bytes memory l1HighS, bytes memory l1BadV) =
            _compactAndBadSigs(DELEGATE_ALPHA_PK, hDigest);
        bytes memory encodedReceipt = abi.encode(receipt);
        bytes memory compactEnv = abi.encodePacked(
            hierarchical.DELEGATED_SIG_MAGIC(),
            abi.encode(l1Id, address(anchor), AVAHierarchicalDelegation.L1PreimageKind.OffchainReceipt, encodedReceipt, l1Compact)
        );
        bytes memory highSEnv = abi.encodePacked(
            hierarchical.DELEGATED_SIG_MAGIC(),
            abi.encode(l1Id, address(anchor), AVAHierarchicalDelegation.L1PreimageKind.OffchainReceipt, encodedReceipt, l1HighS)
        );
        bytes memory badVEnv = abi.encodePacked(
            hierarchical.DELEGATED_SIG_MAGIC(),
            abi.encode(l1Id, address(anchor), AVAHierarchicalDelegation.L1PreimageKind.OffchainReceipt, encodedReceipt, l1BadV)
        );
        require(
            principalAccount.isValidSignature(rDigest, compactEnv) == IERC1271.isValidSignature.selector, "hier L1 compact"
        );
        require(principalAccount.isValidSignature(rDigest, highSEnv) == bytes4(0xffffffff), "hier L1 high-s");
        require(principalAccount.isValidSignature(rDigest, badVEnv) == bytes4(0xffffffff), "hier L1 bad-v");
    }
}

interface HierarchicalEtchVm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

contract HierarchicalIdentityPolicyFixture {
    bytes32 private constant IDENT = keccak256("ava.hierarchical.policy.identity.v1");
    bytes32 private constant OTHER = keccak256("ava.hierarchical.policy.identity.other.v1");
    uint8 public mode;

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        if (data.length < 4) revert AVACoreTypes.InvalidState(0);
        bytes4 sel = bytes4(data);
        if (sel == IAVADelegationPolicy.validateDelegation.selector) {
            return "";
        }
        if (sel == RuleModuleIdentity.moduleIdentityHash.selector) {
            uint8 m = mode;
            if (m == 0) {
                bytes32 ident = IDENT;
                assembly ("memory-safe") {
                    mstore(0x00, ident)
                    mstore(0x20, 1)
                    return(0x00, 0x40)
                }
            }
            if (m == 1) return abi.encode(IDENT);
            if (m == 2) {
                assembly ("memory-safe") {
                    mstore(0x00, 0x1234)
                    return(0x00, 0x10)
                }
            }
            if (m == 3) revert AVACoreTypes.InvalidState(0);
            if (m == 4) return abi.encode(bytes32(0));
            if (m == 5) return abi.encode(OTHER);
            if (m == 6) {
                bytes32 other = OTHER;
                bytes32 ident = IDENT;
                assembly ("memory-safe") {
                    mstore(0x00, other)
                    mstore(0x20, ident)
                    return(0x00, 0x40)
                }
            }
        }
        revert AVACoreTypes.InvalidState(0);
    }
}
