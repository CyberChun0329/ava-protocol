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
import {AVAOffchainAnchorExtension} from "../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {AVARequestAllocation} from "../src/extensions/requests/AVARequestAllocation.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {IERC1271} from "../src/vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";

interface DelegationVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectRevert(bytes calldata) external;
    function warp(uint256 timestamp) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
}

contract MockSafeOwner is IERC1271 {
    mapping(bytes32 => bool) public approved;

    function approve(bytes32 digest) external {
        approved[digest] = true;
    }

    function isValidSignature(bytes32 hash, bytes memory) external view returns (bytes4) {
        return approved[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}

contract MockCustomTarget {
    uint256 public calls;
    uint256 public lastValue;

    function ping(uint256 value) external returns (uint256) {
        calls++;
        lastValue = value;
        return value * 2;
    }
}

contract MockCustomGovernanceController is IAVARuleGovernance, RuleModuleIdentity {
    address public immutable override RULE_PACKAGE_REGISTRY;
    uint256 public calls;

    constructor(address rulePackageRegistry_) {
        RULE_PACKAGE_REGISTRY = rulePackageRegistry_;
    }

    function validateGovernanceEnrollment(bytes32, bytes32, uint256) external pure override {}

    function validateRuleRevision(bytes32) external pure override {}

    function ping(uint256 value) external returns (uint256) {
        calls++;
        return value * 2;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(RULE_PACKAGE_REGISTRY));
    }
}

contract ReentrantTarget {
    AVADelegatedAccount private immutable account;
    uint256 public targetMandateId;

    constructor(AVADelegatedAccount account_) {
        account = account_;
    }

    function setMandate(uint256 id) external {
        targetMandateId = id;
    }

    function attack() external {
        account.executeDelegated(targetMandateId, address(this), abi.encodeCall(this.attack, ()));
    }
}

contract ReentrantSmartOwner is IERC1271 {
    AVADelegatedAccount public account;
    uint256 public revokeId;
    uint8 public mode;
    AVADelegationRegistry.MandateInput public nextGrant;

    function setAccount(AVADelegatedAccount account_) external {
        account = account_;
    }

    function configure(uint256 revokeId_, AVADelegationRegistry.MandateInput calldata input_) external {
        revokeId = revokeId_;
        nextGrant = input_;
    }

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function grantFromOwner(AVADelegationRegistry.MandateInput calldata input_) external returns (uint256) {
        return account.grantMandate(input_);
    }

    function revokeFromOwner(uint256 mandateId, bytes32 reasonHash) external {
        account.revokeMandate(mandateId, reasonHash);
    }

    function bumpFromOwner() external returns (uint64) {
        return account.bumpPrincipalEpoch();
    }

    function reenter() external {
        if (mode == 1) {
            account.grantMandate(nextGrant);
        } else if (mode == 2) {
            account.revokeMandate(revokeId, keccak256("reentrant.revoke"));
        } else {
            account.bumpPrincipalEpoch();
        }
    }

    function isValidSignature(bytes32, bytes memory) external pure returns (bytes4) {
        return IERC1271.isValidSignature.selector;
    }
}

contract MutableIdentityDelegationPolicy is IAVADelegationPolicy, RuleModuleIdentity {
    uint256 public requiredMaxValue;
    bytes32 public customHash;

    constructor(uint256 requiredMaxValue_, bytes32 customHash_) {
        requiredMaxValue = requiredMaxValue_;
        customHash = customHash_;
    }

    function tamperIdentity(bytes32 nextHash) external {
        customHash = nextHash;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode(requiredMaxValue, customHash));
    }

    function validateDelegation(DelegationExecutionContext calldata context) external view override {
        if (context.offchain) return;
        uint256 value = abi.decode(context.payload[4:], (uint256));
        if (value > requiredMaxValue) revert AVACoreTypes.InvalidState(value);
    }
}

contract DummyDecisionExecutor {
    function execute() external pure returns (bool) {
        return true;
    }
}

contract ScopedWitnessTestRequestPolicy is DefaultCoreAllocationPolicyModule {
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

contract AgentDelegationTest is RequestAllocationFixture {
    DelegationVm private constant dvm = DelegationVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("delegation.test.app");
    bytes32 private constant OTHER_WORKFLOW = keccak256("delegation.other.workflow");
    bytes32 private constant ACTION_ATTEST = keccak256("delegation.action.attest");
    bytes32 private constant ACTION_CUSTOM = keccak256("delegation.action.custom");
    bytes32 private constant ACTION_PROCEDURE = keccak256("delegation.action.seek-evidence");
    bytes32 private constant EVIDENCE_TYPE = keccak256("delegation.evidence.type");
    bytes32 private constant OTHER_EVIDENCE_TYPE = keccak256("delegation.evidence.type.other");
    bytes32 private constant OBJECT_TYPE = keccak256("delegation.object.type");
    bytes32 private constant OTHER_OBJECT_TYPE = keccak256("delegation.object.type.other");
    bytes32 private constant RESPONSE_CLASS = keccak256("delegation.response");
    bytes32 private constant OTHER_RESPONSE_CLASS = keccak256("delegation.response.other");
    bytes32 private constant BURDEN = keccak256("delegation.burden");
    bytes32 private constant PARAMETERS = keccak256("delegation.parameters");
    bytes32 private constant OPTION_SUBSTANTIVE = keccak256("delegation.option.approve");
    bytes32 private constant OPTION_PROCEDURE = keccak256("delegation.option.seek-evidence");
    bytes32 private constant ROLE_ANCHOR = keccak256("delegation.role.anchor");

    uint256 private constant OWNER_PK = 0x1001;
    uint256 private constant AGENT_PK = 0x2002;
    uint256 private constant OTHER_AGENT_PK = 0x3003;
    address private constant ANCHOR_ACTOR = address(0x8881);
    address private constant RELAYER = address(0x9009);
    address private constant OUTSIDER = address(0xBAD1);

    AVADelegationRegistry private delegation;
    AVADelegatedAccount private principalAccount;
    AVAOffchainAnchorExtension private anchor;
    AVADecisionRegistry private decisions;
    PermissiveApplicationModule private appModule;
    DummyDecisionExecutor private dummyExecutor;

    address private ownerAddr;
    address private agentAddr;
    address private otherAgentAddr;
    bytes32 private principalSubjectId;

    function setUp() public {
        appModule = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appModule, OBJECT_TYPE);
        anchor = new AVAOffchainAnchorExtension(kernel);
        decisions = new AVADecisionRegistry(kernel, requestAllocation);
        delegation = new AVADelegationRegistry(kernel);
        dummyExecutor = new DummyDecisionExecutor();

        ownerAddr = dvm.addr(OWNER_PK);
        agentAddr = dvm.addr(AGENT_PK);
        otherAgentAddr = dvm.addr(OTHER_AGENT_PK);
        principalAccount = new AVADelegatedAccount(ownerAddr, delegation);
        principalSubjectId = keccak256("delegation.principal.subject");

        identityRegistry.assignSubject(
            address(principalAccount), APP, ROLE_SOURCE, principalSubjectId, "test:principal-smart-account"
        );
        identityRegistry.assignSubject(ANCHOR_ACTOR, APP, ROLE_ANCHOR, _authority(ROLE_ANCHOR), "test:anchor");

        authorityMatrix.setPermission(APP, ROLE_ANCHOR, anchor.ACTION_ANCHOR_OFFCHAIN_BATCH(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, requestAllocation.ACTION_CREATE_REQUEST(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, decisions.ACTION_OPEN_REQUEST(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, ACTION_ATTEST, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, ACTION_CUSTOM, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, ACTION_PROCEDURE, true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_RECORD_ALLOCATION, true);
    }

    function _signEoa(uint256 pk, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = dvm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _leaf(bytes32 digest) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), digest));
    }

    function _configureL2(bytes32 role, bytes32 action, address target, bytes4 selector, uint64 maxDur, uint32 cap)
        private
    {
        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: role,
                actionKey: action,
                target: target,
                selector: selector,
                allowL1: false,
                allowL2: true,
                maxDuration: maxDur,
                maxUsesCap: cap,
                enabled: true
            })
        );
    }

    function _configureL1(bytes32 role, bytes32 action, address target, bytes4 selector, uint64 maxDur) private {
        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: role,
                actionKey: action,
                target: target,
                selector: selector,
                allowL1: true,
                allowL2: false,
                maxDuration: maxDur,
                maxUsesCap: 0,
                enabled: true
            })
        );
    }

    function _grantL2(
        bytes32 action,
        address target,
        bytes4 selector,
        bytes32 scopeHash,
        bytes32 exactCallHash,
        address policyModule,
        uint32 maxUses
    ) private returns (uint256) {
        uint64 nowTs = uint64(block.timestamp);
        AVADelegationRegistry.MandateInput memory input = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: action,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: target,
            selector: selector,
            scopeHash: scopeHash,
            exactCallHash: exactCallHash,
            policyModule: policyModule,
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: maxUses,
            allowOffchainReceipts: false
        });
        requestVm.prank(ownerAddr);
        return principalAccount.grantMandate(input);
    }

    function _grantL1(bytes32 action, address target, bytes4 selector, bytes32 scopeHash) private returns (uint256) {
        uint64 nowTs = uint64(block.timestamp);
        AVADelegationRegistry.MandateInput memory input = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: action,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: target,
            selector: selector,
            scopeHash: scopeHash,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: 0,
            allowOffchainReceipts: true
        });
        requestVm.prank(ownerAddr);
        return principalAccount.grantMandate(input);
    }

    function testInstitutionalOptInAndFailClosedConfiguration() public {
        bytes4 regEvidenceSel = delegation.SELECTOR_REGISTER_EVIDENCE();
        uint64 nowTs = uint64(block.timestamp);
        AVADelegationRegistry.MandateInput memory input = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: address(evidenceRegistry),
            selector: regEvidenceSel,
            scopeHash: EVIDENCE_TYPE,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: 3,
            allowOffchainReceipts: false
        });

        // Grants require the application administrator to enable the action.
        requestVm.prank(ownerAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantMandate(input);

        AVADelegationRegistry.DelegatableActionInput memory cfg = AVADelegationRegistry.DelegatableActionInput({
            appId: APP,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            target: address(evidenceRegistry),
            selector: regEvidenceSel,
            allowL1: false,
            allowL2: true,
            maxDuration: 2 hours,
            maxUsesCap: 5,
            enabled: true
        });
        requestVm.prank(OUTSIDER);
        requestVm.expectRevert();
        delegation.configureDelegatableAction(cfg);

        // The registry rejects delegation to protected administrative and governance entry points.
        address[7] memory forbidden = [
            address(delegation),
            address(applicationRegistry),
            address(identityRegistry),
            address(authorityMatrix),
            address(packageRegistry),
            address(disclosureRegistry),
            address(kernel.CORRECTIONS())
        ];
        for (uint256 i; i < forbidden.length; ++i) {
            AVADelegationRegistry.DelegatableActionInput memory bad = AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: forbidden[i],
                selector: bytes4(0x12345678),
                allowL1: false,
                allowL2: true,
                maxDuration: 2 hours,
                maxUsesCap: 5,
                enabled: true
            });
            dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
            delegation.configureDelegatableAction(bad);
        }

        // L2 grants require a bounded use limit.
        AVADelegationRegistry.DelegatableActionInput memory unbounded = AVADelegationRegistry.DelegatableActionInput({
            appId: APP,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            target: address(evidenceRegistry),
            selector: regEvidenceSel,
            allowL1: false,
            allowL2: true,
            maxDuration: 2 hours,
            maxUsesCap: 0,
            enabled: true
        });
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        delegation.configureDelegatableAction(unbounded);

        // An L2-only selector cannot be enabled for L1 receipts.
        AVADelegationRegistry.DelegatableActionInput memory badTier = AVADelegationRegistry.DelegatableActionInput({
            appId: APP,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            target: address(evidenceRegistry),
            selector: regEvidenceSel,
            allowL1: true,
            allowL2: true,
            maxDuration: 2 hours,
            maxUsesCap: 5,
            enabled: true
        });
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        delegation.configureDelegatableAction(badTier);

        // An enabled action admits grants within both the duration and use limits.
        delegation.configureDelegatableAction(cfg);

        AVADelegationRegistry.MandateInput memory tooLong = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: address(evidenceRegistry),
            selector: regEvidenceSel,
            scopeHash: EVIDENCE_TYPE,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 3 hours,
            maxUses: 3,
            allowOffchainReceipts: false
        });
        requestVm.prank(ownerAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantMandate(tooLong);

        AVADelegationRegistry.MandateInput memory tooMany = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: address(evidenceRegistry),
            selector: regEvidenceSel,
            scopeHash: EVIDENCE_TYPE,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: 6,
            allowOffchainReceipts: false
        });
        requestVm.prank(ownerAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantMandate(tooMany);

        requestVm.prank(ownerAddr);
        uint256 mandateId = principalAccount.grantMandate(input);
        require(mandateId == 1, "expected mandate id 1");
        require(delegation.isMandateActive(mandateId), "mandate must be active");
        require(delegation.getMandate(mandateId).principalSubjectId == principalSubjectId, "subject pinned");
    }

    function testL2ScopedEvidenceAndGovernedObjectExecutionWithQuotaAndRelayedSignature() public {
        bytes4 regEvidenceSel = delegation.SELECTOR_REGISTER_EVIDENCE();
        bytes4 regObjectSel = delegation.SELECTOR_REGISTER_GOVERNED_OBJECT();
        _configureL2(ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, 2 hours, 2);
        _configureL2(ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, address(kernel), regObjectSel, 2 hours, 2);

        uint256 evMandateId =
            _grantL2(AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, EVIDENCE_TYPE, bytes32(0), address(0), 2);
        uint256 objMandateId =
            _grantL2(AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, address(kernel), regObjectSel, OBJECT_TYPE, bytes32(0), address(0), 1);

        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: principalSubjectId,
            commitment: keccak256("agent.ev.1"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: principalSubjectId,
            uri: "ava://agent-ev-1"
        });
        bytes memory evCall = abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn));

        evIn.evidenceTypeHash = OTHER_EVIDENCE_TYPE;
        bytes memory wrongTypeCall = abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn));
        evIn.evidenceTypeHash = EVIDENCE_TYPE;
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, evMandateId));
        principalAccount.executeDelegated(evMandateId, address(evidenceRegistry), wrongTypeCall);

        evIn.workflowKey = OTHER_WORKFLOW;
        bytes memory wrongWfCall = abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn));
        evIn.workflowKey = REQUEST_WORKFLOW;
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, evMandateId));
        principalAccount.executeDelegated(evMandateId, address(evidenceRegistry), wrongWfCall);

        requestVm.prank(OUTSIDER);
        dvm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, OUTSIDER, AVACoreTypes.ACTION_REGISTER_EVIDENCE)
        );
        principalAccount.executeDelegated(evMandateId, address(evidenceRegistry), evCall);

        // Direct execution attributes the evidence to the principal account.
        requestVm.prank(agentAddr);
        bytes memory ret = principalAccount.executeDelegated(evMandateId, address(evidenceRegistry), evCall);
        uint256 evidenceId1 = abi.decode(ret, (uint256));
        require(evidenceRegistry.getEvidence(evidenceId1).registeredBy == address(principalAccount), "registeredBy principal");
        require(delegation.getMandate(evMandateId).usedCount == 1, "usedCount 1");

        // A relayer can submit the delegate's EIP-712 execution signature.
        evIn.commitment = keccak256("agent.ev.2");
        bytes memory evCall2 = abi.encodeCall(AVAEvidenceRegistry.registerEvidence, (evIn));
        uint64 deadline = uint64(block.timestamp + 10 minutes);
        bytes32 nonce = keccak256("delegated.exec.nonce.1");
        bytes32 execDigest = delegation.delegatedExecutionDigest(
            address(principalAccount), evMandateId, address(evidenceRegistry), keccak256(evCall2), deadline, nonce
        );
        bytes memory sig = _signEoa(AGENT_PK, execDigest);

        // The cancelled nonce rejects the relay while a fresh nonce permits it.
        bytes32 cancelledNonce = keccak256("delegated.exec.nonce.cancelled");
        requestVm.prank(agentAddr);
        delegation.cancelDelegatedExecutionNonce(cancelledNonce);
        bytes32 cancelledDigest = delegation.delegatedExecutionDigest(
            address(principalAccount), evMandateId, address(evidenceRegistry), keccak256(evCall2), deadline, cancelledNonce
        );
        bytes memory cancelledSig = _signEoa(AGENT_PK, cancelledDigest);
        requestVm.prank(RELAYER);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, evMandateId));
        principalAccount.executeDelegatedWithSignature(
            evMandateId, address(evidenceRegistry), evCall2, deadline, cancelledNonce, cancelledSig
        );

        requestVm.prank(RELAYER);
        bytes memory ret2 = principalAccount.executeDelegatedWithSignature(
            evMandateId, address(evidenceRegistry), evCall2, deadline, nonce, sig
        );
        uint256 evidenceId2 = abi.decode(ret2, (uint256));
        require(evidenceId2 > evidenceId1, "second evidence registered");
        require(delegation.getMandate(evMandateId).usedCount == 2, "quota filled");
        require(!delegation.isMandateActive(evMandateId), "exhausted mandate inactive");

        // After quota is exhausted, both the relayed replay and a direct execution revert.
        requestVm.prank(RELAYER);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, evMandateId));
        principalAccount.executeDelegatedWithSignature(
            evMandateId, address(evidenceRegistry), evCall2, deadline, nonce, sig
        );

        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, evMandateId));
        principalAccount.executeDelegated(evMandateId, address(evidenceRegistry), evCall);

        // The object mandate binds the registered object type.
        AVAGovernanceKernel.GovernedObjectInput memory objIn = AVAGovernanceKernel.GovernedObjectInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            objectTypeKey: OTHER_OBJECT_TYPE,
            objectCommitment: keccak256("agent.obj.1"),
            parentObjectId: 0,
            subjectId: principalSubjectId,
            evidenceReceiptId: evidenceId1,
            disclosurePolicyId: requestPolicyId,
            metadataHash: keccak256("agent.obj.meta"),
            authorityId: principalSubjectId,
            uri: "ava://agent-obj-1"
        });
        bytes memory badObjCall = abi.encodeCall(AVAGovernanceKernel.registerGovernedObject, (objIn));
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, objMandateId));
        principalAccount.executeDelegated(objMandateId, address(kernel), badObjCall);

        objIn.objectTypeKey = OBJECT_TYPE;
        bytes memory okObjCall = abi.encodeCall(AVAGovernanceKernel.registerGovernedObject, (objIn));
        requestVm.prank(agentAddr);
        bytes memory objRet = principalAccount.executeDelegated(objMandateId, address(kernel), okObjCall);
        uint256 objectId = abi.decode(objRet, (uint256));
        require(kernel.getGovernedObject(objectId).registeredBy == address(principalAccount), "object registeredBy principal");
    }

    function testDecisionChooseActionIsolationPreventsProceduralAgentFromApprovingAllocation() public {
        // The policy offers both a procedural option and a substantive allocation option.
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
            parametersHash: keccak256("delegation.proc.params"),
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
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = new AVACoreRulePackageRegistry.ModuleBinding[](20);
        for (uint256 i; i < base.length; ++i) {
            bindings[i] = base[i];
        }
        bindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(bridge));
        bindings[19] = _coreBinding(AVACapabilityKeys.DECISION_SET, address(decPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "test:delegation-decision-pkg"
            ),
            requestPackageId,
            bindings
        );

        // The vested state supplies the scope required by the allocation option.
        uint64 expiry = uint64(block.timestamp + 2 days);
        bytes32 reqHash = keccak256("delegation.decision.req.1");
        IAVARequestPolicy.RecognitionScope memory scope = IAVARequestPolicy.RecognitionScope({
            claimHash: reqHash,
            useHash: RESPONSE_CLASS,
            burdenHash: BURDEN
        });
        uint256 stateId = _createStateForCommitment(requestAllocation.recognitionScopeHash(scope));
        uint256 transitionId = kernel.getRecognisedState(stateId).lastTransitionId;

        IAVARequestPolicy.WitnessInput[] memory pool = new IAVARequestPolicy.WitnessInput[](1);
        pool[0] = IAVARequestPolicy.WitnessInput({recognisedStateId: stateId, transitionId: transitionId, scope: scope});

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
                pool,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(ownerAddr);
        uint256 decRequestId = abi.decode(principalAccount.execute(address(decisions), openCall), (uint256));

        IAVADecisionPolicy.Option[] memory admissible =
            decisions.getAdmissibleDecisions(decRequestId, address(principalAccount), ROLE_SOURCE, principalSubjectId);
        require(admissible.length == 2, "principal must have both options admissible");

        // The administrator enables procedural authority on a selector that also serves allocation choices.
        bytes4 chooseSel = delegation.SELECTOR_DECISION_CHOOSE();
        _configureL2(ROLE_SOURCE, ACTION_PROCEDURE, address(decisions), chooseSel, 2 hours, 2);

        uint256 mandateId = _grantL2(
            ACTION_PROCEDURE,
            address(decisions),
            chooseSel,
            delegation.decisionRequestScopeHash(decRequestId),
            bytes32(0),
            address(0),
            2
        );

        // The substantive option has a matching execution request, so the test isolates the missing delegated action.
        bytes memory createExecCall = abi.encodeCall(
            AVARequestAllocation.createDecisionRequest,
            (
                decRequestId,
                AVARequestAllocation.RequestInput({
                    recognisedStateId: stateId,
                    executor: address(dummyExecutor),
                    responseClass: RESPONSE_CLASS,
                    parametersHash: PARAMETERS,
                    burdenHash: BURDEN,
                    validUntil: expiry
                }),
                pool,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(ownerAddr);
        uint256 execRequestId = abi.decode(principalAccount.execute(address(requestAllocation), createExecCall), (uint256));

        // The substantive option requires allocation authority on the same decision selector.
        bytes memory escalateCall = abi.encodeCall(
            AVADecisionRegistry.choose,
            (decRequestId, OPTION_SUBSTANTIVE, execRequestId, 0, ROLE_SOURCE, principalSubjectId, keccak256("try.escalate"))
        );
        requestVm.prank(agentAddr);
        dvm.expectRevert(
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, agentAddr, AVACoreTypes.ACTION_RECORD_ALLOCATION
            )
        );
        principalAccount.executeDelegated(mandateId, address(decisions), escalateCall);

        // The procedural option is within the mandate.
        bytes memory procCall = abi.encodeCall(
            AVADecisionRegistry.choose,
            (decRequestId, OPTION_PROCEDURE, 0, 0, ROLE_SOURCE, principalSubjectId, keccak256("need.more.evidence"))
        );
        requestVm.prank(agentAddr);
        uint256 decisionId = abi.decode(principalAccount.executeDelegated(mandateId, address(decisions), procCall), (uint256));
        require(decisions.getDecision(decisionId).option.key == OPTION_PROCEDURE, "procedural decision recorded");
        require(
            requestAllocation.getRequest(execRequestId).allocator == address(0),
            "substantive allocation untouched"
        );
    }

    function testCreateRequestScopeAndCustomExactCallHashAndPolicyTamperAndReentrancy() public {
        bytes4 createReqSel = delegation.SELECTOR_CREATE_REQUEST();
        bytes32 createReqAction = requestAllocation.ACTION_CREATE_REQUEST();
        _configureL2(ROLE_SOURCE, createReqAction, address(requestAllocation), createReqSel, 2 hours, 2);
        uint256 reqMandateId =
            _grantL2(createReqAction, address(requestAllocation), createReqSel, RESPONSE_CLASS, bytes32(0), address(0), 2);

        uint64 expiry = uint64(block.timestamp + 1 days);
        bytes32 badCommitment = requestAllocation.commitmentFor(
            APP, address(dummyExecutor), OTHER_RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
        );
        uint256 badStateId = _createStateForCommitment(badCommitment);
        bytes memory badReqCall = abi.encodeCall(
            AVARequestAllocation.createRequest,
            (
                AVARequestAllocation.RequestInput(
                    badStateId, address(dummyExecutor), OTHER_RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
                ),
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, reqMandateId));
        principalAccount.executeDelegated(reqMandateId, address(requestAllocation), badReqCall);

        bytes32 okCommitment =
            requestAllocation.commitmentFor(APP, address(dummyExecutor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry);
        uint256 okStateId = _createStateForCommitment(okCommitment);
        bytes memory okReqCall = abi.encodeCall(
            AVARequestAllocation.createRequest,
            (
                AVARequestAllocation.RequestInput(
                    okStateId, address(dummyExecutor), RESPONSE_CLASS, PARAMETERS, BURDEN, expiry
                ),
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(agentAddr);
        uint256 createdReqId =
            abi.decode(principalAccount.executeDelegated(reqMandateId, address(requestAllocation), okReqCall), (uint256));
        require(requestAllocation.getRequest(createdReqId).creator == address(principalAccount), "request created");

        // A witness-backed request still has to match the mandate scope.
        ScopedWitnessTestRequestPolicy scopedReqPolicy = new ScopedWitnessTestRequestPolicy();
        AVACoreRulePackageRegistry.ModuleBinding[] memory supBindings = _coreBindings(appModule);
        supBindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(scopedReqPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "test:scoped-supported-request-pkg"
            ),
            requestPackageId,
            supBindings
        );

        bytes4 createSupSel = delegation.SELECTOR_CREATE_SUPPORTED_REQUEST();
        _configureL2(ROLE_SOURCE, createReqAction, address(requestAllocation), createSupSel, 2 hours, 2);
        uint256 supMandateId =
            _grantL2(createReqAction, address(requestAllocation), createSupSel, RESPONSE_CLASS, bytes32(0), address(0), 2);
        IAVARequestPolicy.RecognitionScope memory supScope = IAVARequestPolicy.RecognitionScope({
            claimHash: keccak256("sup.claim"),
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
                    supStateId, address(dummyExecutor), OTHER_RESPONSE_CLASS, keccak256("sup.params"), BURDEN, expiry
                ),
                supWitness,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, supMandateId));
        principalAccount.executeDelegated(supMandateId, address(requestAllocation), badSupCall);

        bytes memory okSupCall = abi.encodeCall(
            AVARequestAllocation.createSupportedRequest,
            (
                AVARequestAllocation.RequestInput(
                    supStateId, address(dummyExecutor), RESPONSE_CLASS, keccak256("sup.params"), BURDEN, expiry
                ),
                supWitness,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(agentAddr);
        uint256 createdSupReqId =
            abi.decode(principalAccount.executeDelegated(supMandateId, address(requestAllocation), okSupCall), (uint256));
        require(requestAllocation.getRequest(createdSupReqId).creator == address(principalAccount), "supported request created");

        // A custom target needs a calldata commitment or a policy at grant time.
        MockCustomTarget custom = new MockCustomTarget();
        bytes4 pingSel = MockCustomTarget.ping.selector;
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(custom), pingSel, 2 hours, 3);

        uint64 nowTs = uint64(block.timestamp);
        AVADelegationRegistry.MandateInput memory unboundedCustom = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: address(custom),
            selector: pingSel,
            scopeHash: bytes32(0),
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: 2,
            allowOffchainReceipts: false
        });
        requestVm.prank(ownerAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantMandate(unboundedCustom);

        bytes memory ping42 = abi.encodeCall(MockCustomTarget.ping, (42));
        bytes memory ping99 = abi.encodeCall(MockCustomTarget.ping, (99));
        uint256 exactMandateId =
            _grantL2(ACTION_CUSTOM, address(custom), pingSel, bytes32(0), keccak256(ping42), address(0), 1);

        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, exactMandateId));
        principalAccount.executeDelegated(exactMandateId, address(custom), ping99);

        requestVm.prank(agentAddr);
        uint256 doubled = abi.decode(principalAccount.executeDelegated(exactMandateId, address(custom), ping42), (uint256));
        require(doubled == 84 && custom.calls() == 1, "exactCallHash executed");

        // The policy's recorded identity must remain current for a policy-bound mandate.
        MutableIdentityDelegationPolicy pol = new MutableIdentityDelegationPolicy(50, keccak256("v1"));
        uint256 polMandateId = _grantL2(ACTION_CUSTOM, address(custom), pingSel, bytes32(0), bytes32(0), address(pol), 3);

        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 99));
        principalAccount.executeDelegated(polMandateId, address(custom), ping99);

        requestVm.prank(agentAddr);
        principalAccount.executeDelegated(polMandateId, address(custom), ping42);
        require(custom.calls() == 2, "policy permitted 42");

        pol.tamperIdentity(keccak256("v2-tampered"));
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, polMandateId));
        principalAccount.executeDelegated(polMandateId, address(custom), ping42);

        // The transient execution lock rejects nested delegated execution.
        ReentrantTarget attacker = new ReentrantTarget(principalAccount);
        bytes4 attackSel = ReentrantTarget.attack.selector;
        bytes memory attackCall = abi.encodeCall(ReentrantTarget.attack, ());
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(attacker), attackSel, 2 hours, 3);
        uint256 reenterMandateId =
            _grantL2(ACTION_CUSTOM, address(attacker), attackSel, bytes32(0), keccak256(attackCall), address(0), 3);
        attacker.setMandate(reenterMandateId);

        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.executeDelegated(reenterMandateId, address(attacker), attackCall);
    }

    function testL1DelegatedOffchainReceiptAndSignedEvidenceWithErc1271AndOwnerCompatibility() public {
        bytes4 offchainSel = delegation.SELECTOR_OFFCHAIN_RECEIPT();
        bytes4 signedEvSel = delegation.SELECTOR_SIGNED_EVIDENCE();
        _configureL1(ROLE_SOURCE, ACTION_ATTEST, address(anchor), offchainSel, 2 hours);
        _configureL1(ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), signedEvSel, 2 hours);

        bytes32 allowedQuestionsHash = keccak256("ava.questions.v1");
        uint256 l1MandateId = _grantL1(ACTION_ATTEST, address(anchor), offchainSel, allowedQuestionsHash);
        uint256 l1EvMandateId = _grantL1(
            AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), signedEvSel, EVIDENCE_TYPE
        );

        // The delegate signs an L1 receipt for the principal account.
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
            commitment: keccak256("ai.assessment.receipt.1"),
            scopeHash: allowedQuestionsHash,
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 30 minutes),
            nonce: keccak256("l1.receipt.nonce.1"),
            uri: "ava://ai-assessment-1"
        });
        bytes32 receiptDigest = anchor.receiptDigest(receipt);
        bytes32 delegatedDigest = delegation.delegatedL1Digest(address(principalAccount), l1MandateId, receiptDigest);
        bytes memory agentSig = _signEoa(AGENT_PK, delegatedDigest);
        bytes memory erc1271Envelope = abi.encodePacked(
            delegation.DELEGATED_SIG_MAGIC(),
            abi.encode(
                l1MandateId,
                address(anchor),
                AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
                abi.encode(receipt),
                agentSig
            )
        );

        require(
            principalAccount.isValidSignature(receiptDigest, erc1271Envelope) == IERC1271.isValidSignature.selector,
            "ERC-1271 must accept valid delegated L1 receipt"
        );

        // The relayer materialises the receipt from a single-leaf batch.
        requestVm.prank(ANCHOR_ACTOR);
        uint256 batchId = anchor.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: _leaf(receiptDigest),
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp),
                batchURI: "ava://batch-1"
            })
        );
        bytes32[] memory proof = new bytes32[](0);
        requestVm.prank(RELAYER);
        uint256 matId = anchor.materializeAnchoredReceipt(batchId, receipt, proof, erc1271Envelope);
        require(anchor.getMaterializedReceipt(matId).signer == address(principalAccount), "materialized signer");

        // The envelope binds the recomputed receipt digest.
        require(
            principalAccount.isValidSignature(keccak256("blind.other.digest"), erc1271Envelope) == bytes4(0xffffffff),
            "blind digest mismatch must be rejected"
        );
        // A malformed delegated envelope returns the ERC-1271 invalid value.
        bytes memory malformed = abi.encodePacked(delegation.DELEGATED_SIG_MAGIC(), new bytes(80));
        require(
            principalAccount.isValidSignature(receiptDigest, malformed) == bytes4(0xffffffff),
            "malformed magic payload must return invalid"
        );
        // A correctly signed receipt can still fail the mandate's scope check.
        AVAOffchainAnchorExtension.OffchainReceiptData memory wrongScope = receipt;
        wrongScope.scopeHash = keccak256("ava.questions.other");
        wrongScope.nonce = keccak256("l1.receipt.nonce.wrong-scope");
        bytes32 wrongScopeDigest = anchor.receiptDigest(wrongScope);
        bytes memory wrongScopeEnv = abi.encodePacked(
            delegation.DELEGATED_SIG_MAGIC(),
            abi.encode(
                l1MandateId,
                address(anchor),
                AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
                abi.encode(wrongScope),
                _signEoa(AGENT_PK, delegation.delegatedL1Digest(address(principalAccount), l1MandateId, wrongScopeDigest))
            )
        );
        require(
            principalAccount.isValidSignature(wrongScopeDigest, wrongScopeEnv) == bytes4(0xffffffff),
            "wrong scopeHash must be rejected"
        );
        // The envelope must be signed by the named delegate.
        bytes memory wrongKeyEnv = abi.encodePacked(
            delegation.DELEGATED_SIG_MAGIC(),
            abi.encode(
                l1MandateId,
                address(anchor),
                AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
                abi.encode(receipt),
                _signEoa(OTHER_AGENT_PK, delegatedDigest)
            )
        );
        require(
            principalAccount.isValidSignature(receiptDigest, wrongKeyEnv) == bytes4(0xffffffff),
            "wrong agent key must be rejected"
        );

        // An EOA owner signs the underlying digest directly.
        bytes memory ownerSig = _signEoa(OWNER_PK, receiptDigest);
        require(
            principalAccount.isValidSignature(receiptDigest, ownerSig) == IERC1271.isValidSignature.selector,
            "direct owner EOA signature must still work"
        );

        // A contract owner verifies the underlying digest through its own ERC-1271 implementation.
        MockSafeOwner safeOwner = new MockSafeOwner();
        AVADelegatedAccount safePrincipal = new AVADelegatedAccount(address(safeOwner), delegation);
        bytes32 safeDigest = keccak256("safe.owner.digest");
        require(safePrincipal.isValidSignature(safeDigest, "") == bytes4(0xffffffff), "unapproved safe sig invalid");
        safeOwner.approve(safeDigest);
        require(
            safePrincipal.isValidSignature(safeDigest, "") == IERC1271.isValidSignature.selector,
            "approved safe sig valid"
        );

        // A delegated L1 signature can also authorise a Core evidence registration.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory signedEvIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: principalSubjectId,
            commitment: keccak256("l1.signed.ev.1"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: principalSubjectId,
            uri: "ava://signed-ev-1"
        });
        uint64 evDeadline = uint64(block.timestamp + 30 minutes);
        bytes32 evNonce = keccak256("l1.signed.ev.nonce.1");
        bytes32 evDigest =
            evidenceRegistry.signedEvidenceDigest(signedEvIn, address(principalAccount), evDeadline, evNonce);
        bytes memory evEnvelope = abi.encodePacked(
            delegation.DELEGATED_SIG_MAGIC(),
            abi.encode(
                l1EvMandateId,
                address(evidenceRegistry),
                AVADelegationRegistry.L1PreimageKind.SignedEvidenceRegistration,
                abi.encode(signedEvIn, address(principalAccount), evDeadline, evNonce),
                _signEoa(AGENT_PK, delegation.delegatedL1Digest(address(principalAccount), l1EvMandateId, evDigest))
            )
        );
        requestVm.prank(RELAYER);
        uint256 materializedEvId = evidenceRegistry.registerSignedEvidence(
            signedEvIn, address(principalAccount), evDeadline, evNonce, evEnvelope
        );
        require(
            evidenceRegistry.getEvidence(materializedEvId).registeredBy == address(principalAccount),
            "delegated signed evidence materialized"
        );
    }

    function testThreeLevelKillSwitchesAndLiveAuthorityRevocation() public {
        bytes4 regEvidenceSel = delegation.SELECTOR_REGISTER_EVIDENCE();
        bytes4 offchainSel = delegation.SELECTOR_OFFCHAIN_RECEIPT();
        _configureL2(ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, 2 hours, 5);
        _configureL1(ROLE_SOURCE, ACTION_ATTEST, address(anchor), offchainSel, 2 hours);

        uint256 m1 =
            _grantL2(AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, EVIDENCE_TYPE, bytes32(0), address(0), 5);
        uint256 m2 =
            _grantL2(AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, EVIDENCE_TYPE, bytes32(0), address(0), 5);
        uint256 m3 =
            _grantL2(AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, EVIDENCE_TYPE, bytes32(0), address(0), 5);
        uint256 l1m = _grantL1(ACTION_ATTEST, address(anchor), offchainSel, bytes32(0));

        requestVm.prank(ownerAddr);
        principalAccount.revokeMandate(m1, keccak256("done"));
        require(!delegation.isMandateActive(m1) && delegation.isMandateActive(m2), "only m1 revoked");

        delegation.freezeMandate(m2, keccak256("incident"));
        require(!delegation.isMandateActive(m2) && delegation.isMandateActive(m3), "only m2 frozen");

        requestVm.prank(agentAddr);
        delegation.renounceMandate(m3, keccak256("self-stop"));
        require(!delegation.isMandateActive(m3), "m3 renounced");

        // An epoch increase invalidates existing L1 and L2 mandates for this principal.
        uint256 m4 =
            _grantL2(AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, EVIDENCE_TYPE, bytes32(0), address(0), 5);
        require(delegation.isMandateActive(m4) && delegation.isMandateActive(l1m), "m4 and l1m active");
        requestVm.prank(ownerAddr);
        uint64 epoch = principalAccount.bumpPrincipalEpoch();
        require(epoch == 1, "epoch incremented");
        require(!delegation.isMandateActive(m4) && !delegation.isMandateActive(l1m), "epoch bump kills all");

        // A grant made after the epoch increase starts in the new epoch.
        uint256 m5 =
            _grantL2(AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, EVIDENCE_TYPE, bytes32(0), address(0), 5);
        require(delegation.isMandateActive(m5), "m5 active under epoch 1");

        delegation.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_SOURCE,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: regEvidenceSel,
                allowL1: false,
                allowL2: false,
                maxDuration: 0,
                maxUsesCap: 0,
                enabled: false
            })
        );
        require(!delegation.isMandateActive(m5), "admin disable immediately blocks m5");

        // With the action enabled again, removing the principal's Core permission prevents execution.
        _configureL2(ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, 2 hours, 5);
        require(delegation.isMandateActive(m5), "m5 active again");
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, false);
        require(!delegation.isMandateActive(m5), "Core permission revocation blocks m5");

        // Deactivating the subject prevents execution after permission is restored.
        authorityMatrix.setPermission(APP, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        require(delegation.isMandateActive(m5), "m5 active before deactivation");
        identityRegistry.deactivateSubject(principalSubjectId);
        require(!delegation.isMandateActive(m5), "Core subject deactivation blocks m5");
    }

    function testRuntimeBytecodeSizeWellBelowEip170() public view {
        require(address(delegation).code.length < 20_000, "AVADelegationRegistry size budget");
        require(address(principalAccount).code.length < 8_000, "AVADelegatedAccount size budget");
    }

    function testRejectsSealedGovernanceControllerAndCrossDelegationTargets() public {
        AVARecognisedRuleGovernance ruleGov = new AVARecognisedRuleGovernance(kernel, keccak256("delegation.rule.gov"));
        AVADelegationRegistry secondDelegation = new AVADelegationRegistry(kernel);
        AVADelegatedAccount secondAccount = new AVADelegatedAccount(ownerAddr, delegation);
        AVAHierarchicalDelegation hierarchical = new AVAHierarchicalDelegation(kernel, address(delegation), address(ruleGov));
        AVAHierarchicalDelegatedAccount hierarchicalAccount = new AVAHierarchicalDelegatedAccount(ownerAddr, hierarchical);

        address[5] memory forbiddenTargets = [
            address(ruleGov),
            address(secondDelegation),
            address(secondAccount),
            address(hierarchical),
            address(hierarchicalAccount)
        ];
        bytes4[5] memory selectors = [
            AVARecognisedRuleGovernance.executeProposal.selector,
            AVADelegationRegistry.grantMandate.selector,
            secondAccount.executeDelegated.selector,
            AVAHierarchicalDelegation.grantRootMandate.selector,
            hierarchicalAccount.executeDelegated.selector
        ];
        for (uint256 i; i < forbiddenTargets.length; ++i) {
            dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
            _configureL2(ROLE_SOURCE, ACTION_CUSTOM, forbiddenTargets[i], selectors[i], 2 hours, 1);
        }

        // A plain target configured before sealGovernance must become non-delegable once sealed as controller.
        MockCustomGovernanceController customController = new MockCustomGovernanceController(address(packageRegistry));
        bytes4 pingSel = MockCustomGovernanceController.ping.selector;
        bytes memory pingCall = abi.encodeCall(MockCustomGovernanceController.ping, (11));
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(customController), pingSel, 2 hours, 3);
        uint256 preSealMandate = _grantL2(
            ACTION_CUSTOM, address(customController), pingSel, bytes32(0), keccak256(pingCall), address(0), 2
        );
        require(delegation.isMandateActive(preSealMandate), "mandate must be active before sealGovernance");

        packageRegistry.sealGovernance(APP, REQUEST_WORKFLOW, requestPackageId, customController);

        require(!delegation.isMandateActive(preSealMandate), "sealed governance controller must invalidate existing mandate");
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, preSealMandate));
        principalAccount.executeDelegated(preSealMandate, address(customController), pingCall);

        uint64 nowTs = uint64(block.timestamp);
        AVADelegationRegistry.MandateInput memory sealedInput = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: address(customController),
            selector: pingSel,
            scopeHash: bytes32(0),
            exactCallHash: keccak256(pingCall),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: 1,
            allowOffchainReceipts: false
        });
        requestVm.prank(ownerAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        principalAccount.grantMandate(sealedInput);
    }

    function testFuzzQuotaBoundsNeverExceeded(uint8 rawCap, uint8 rawMaxUses) public {
        uint32 cap = uint32(rawCap % 10) + 1;
        uint32 maxUses = uint32(rawMaxUses % 15);
        MockCustomTarget custom = new MockCustomTarget();
        bytes4 pingSel = MockCustomTarget.ping.selector;
        bytes memory pingCall = abi.encodeCall(MockCustomTarget.ping, (7));
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(custom), pingSel, 2 hours, cap);

        if (maxUses == 0 || maxUses > cap) {
            uint64 nowTs = uint64(block.timestamp);
            AVADelegationRegistry.MandateInput memory badInput = AVADelegationRegistry.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_SOURCE,
                actionKey: ACTION_CUSTOM,
                principalSubjectId: principalSubjectId,
                delegate: agentAddr,
                target: address(custom),
                selector: pingSel,
                scopeHash: bytes32(0),
                exactCallHash: keccak256(pingCall),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 1 hours,
                maxUses: maxUses,
                allowOffchainReceipts: false
            });
            requestVm.prank(ownerAddr);
            dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
            principalAccount.grantMandate(badInput);
            return;
        }

        uint256 mId = _grantL2(ACTION_CUSTOM, address(custom), pingSel, bytes32(0), keccak256(pingCall), address(0), maxUses);
        for (uint32 i; i < maxUses; ++i) {
            requestVm.prank(agentAddr);
            principalAccount.executeDelegated(mId, address(custom), pingCall);
        }
        require(custom.calls() == maxUses, "exact uses executed");
        require(delegation.getMandate(mId).usedCount == maxUses, "usedCount matches maxUses");

        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mId));
        principalAccount.executeDelegated(mId, address(custom), pingCall);
    }

    function testSmartContractOwnerCannotReenterOwnerActionsDuringExecuteDelegated() public {
        ReentrantSmartOwner smartOwner = new ReentrantSmartOwner();
        AVADelegatedAccount smartAccount = new AVADelegatedAccount(address(smartOwner), delegation);
        bytes32 smartSubject = keccak256("delegation.reentrant.smart.owner");
        identityRegistry.assignSubject(address(smartAccount), APP, ROLE_SOURCE, smartSubject, "test:smart-owner");

        bytes4 reenterSel = ReentrantSmartOwner.reenter.selector;
        bytes memory reenterCall = abi.encodeCall(ReentrantSmartOwner.reenter, ());
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(smartOwner), reenterSel, 2 hours, 5);

        uint64 nowTs = uint64(block.timestamp);
        AVADelegationRegistry.MandateInput memory mandateInput = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: ACTION_CUSTOM,
            principalSubjectId: smartSubject,
            delegate: agentAddr,
            target: address(smartOwner),
            selector: reenterSel,
            scopeHash: bytes32(0),
            exactCallHash: keccak256(reenterCall),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: 5,
            allowOffchainReceipts: false
        });
        smartOwner.setAccount(smartAccount);
        uint256 mId = smartOwner.grantFromOwner(mandateInput);
        smartOwner.configure(mId, mandateInput);

        for (uint8 mode = 1; mode <= 3; ++mode) {
            smartOwner.setMode(mode);
            requestVm.prank(agentAddr);
            dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
            smartAccount.executeDelegated(mId, address(smartOwner), reenterCall);
        }

        // Outside delegated execution, the smart-contract owner retains full control.
        uint256 secondId = smartOwner.grantFromOwner(mandateInput);
        smartOwner.revokeFromOwner(secondId, keccak256("owner.revoke"));
        require(smartOwner.bumpFromOwner() == 1, "owner epoch bump should succeed outside delegated lock");
    }

    function testIsMandateActiveReturnsFalseAfterPolicyModuleIdentityTamper() public {
        MockCustomTarget custom = new MockCustomTarget();
        bytes4 pingSel = MockCustomTarget.ping.selector;
        bytes memory pingCall = abi.encodeCall(MockCustomTarget.ping, (5));
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(custom), pingSel, 2 hours, 2);

        MutableIdentityDelegationPolicy policy =
            new MutableIdentityDelegationPolicy(10, keccak256("delegation.policy.v1"));
        uint256 mId =
            _grantL2(ACTION_CUSTOM, address(custom), pingSel, bytes32(0), keccak256(pingCall), address(policy), 2);
        require(delegation.isMandateActive(mId), "mandate must be active before tamper");

        policy.tamperIdentity(keccak256("delegation.policy.tampered"));
        require(!delegation.isMandateActive(mId), "mandate must report inactive after policy identity drift");
    }

    function testHighGasProxyForbiddenTargetRejectedByProbe() public {
        HighGasProxyRuleGovTarget proxyTarget = new HighGasProxyRuleGovTarget();
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(proxyTarget), HighGasProxyRuleGovTarget.ping.selector, 2 hours, 2);
    }

    function testDecisionChooseTruncatedCalldataFailsClosedBeforeExternalCalls() public {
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
            parametersHash: keccak256("delegation.proc.truncated.params"),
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
        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = new AVACoreRulePackageRegistry.ModuleBinding[](20);
        for (uint256 i; i < base.length; ++i) {
            bindings[i] = base[i];
        }
        bindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(bridge));
        bindings[19] = _coreBinding(AVACapabilityKeys.DECISION_SET, address(decPolicy));
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                2,
                keccak256("request.compatibility"),
                "test:delegation-truncated-choose-pkg"
            ),
            requestPackageId,
            bindings
        );

        uint64 expiry = uint64(block.timestamp + 2 days);
        bytes32 reqHash = keccak256("delegation.decision.truncated.req.1");
        IAVARequestPolicy.RecognitionScope memory scope = IAVARequestPolicy.RecognitionScope({
            claimHash: reqHash,
            useHash: RESPONSE_CLASS,
            burdenHash: BURDEN
        });
        uint256 stateId = _createStateForCommitment(requestAllocation.recognitionScopeHash(scope));
        uint256 transitionId = kernel.getRecognisedState(stateId).lastTransitionId;
        IAVARequestPolicy.WitnessInput[] memory pool = new IAVARequestPolicy.WitnessInput[](1);
        pool[0] = IAVARequestPolicy.WitnessInput({recognisedStateId: stateId, transitionId: transitionId, scope: scope});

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
                pool,
                ROLE_SOURCE,
                principalSubjectId
            )
        );
        requestVm.prank(ownerAddr);
        uint256 decRequestId = abi.decode(principalAccount.execute(address(decisions), openCall), (uint256));

        bytes4 chooseSel = delegation.SELECTOR_DECISION_CHOOSE();
        _configureL2(ROLE_SOURCE, ACTION_PROCEDURE, address(decisions), chooseSel, 2 hours, 2);
        uint256 mandateId = _grantL2(
            ACTION_PROCEDURE,
            address(decisions),
            chooseSel,
            delegation.decisionRequestScopeHash(decRequestId),
            bytes32(0),
            address(0),
            2
        );

        // 6-word truncated choose calldata (4 + 6*32 = 196 bytes, missing reasonHash) targeting
        // OPTION_SUBSTANTIVE on an open request must fail closed at extractDecisionChooseCalldata with
        // InvalidState(mandateId) rather than reaching findAdmissibleOptionActionKey (NotAuthorised).
        bytes memory truncatedChoose = abi.encodeWithSelector(
            chooseSel, decRequestId, OPTION_SUBSTANTIVE, uint256(0), uint256(0), ROLE_SOURCE, principalSubjectId
        );
        require(truncatedChoose.length == 4 + 6 * 32, "expected 6-word truncated choose payload");

        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mandateId));
        principalAccount.executeDelegated(mandateId, address(decisions), truncatedChoose);
    }

    function testVerifyDelegatedL1SignatureReturnsFalseOnMalformedPreimage() public {
        bytes4 receiptSel = delegation.SELECTOR_OFFCHAIN_RECEIPT();
        bytes4 evidenceSel = delegation.SELECTOR_SIGNED_EVIDENCE();
        _configureL1(ROLE_SOURCE, ACTION_ATTEST, address(anchor), receiptSel, 2 hours);
        _configureL1(ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), evidenceSel, 2 hours);

        uint256 receiptMandate = _grantL1(ACTION_ATTEST, address(anchor), receiptSel, bytes32(0));
        uint256 evidenceMandate =
            _grantL1(AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), evidenceSel, bytes32(0));

        bytes32 digest = keccak256("delegation.malformed.l1.digest");
        bytes memory dummySig = _signEoa(AGENT_PK, delegation.delegatedL1Digest(address(principalAccount), receiptMandate, digest));

        // Truncated receipt preimage returns false cleanly rather than reverting.
        bytes memory payloadShortReceipt = abi.encode(
            receiptMandate,
            address(anchor),
            AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
            hex"1234",
            dummySig
        );
        require(
            !delegation.verifyDelegatedL1Signature(address(principalAccount), digest, payloadShortReceipt),
            "truncated receipt preimage must return false"
        );

        // Out-of-bounds offset in receipt preimage returns false cleanly.
        bytes memory payloadBadOffset = abi.encode(
            receiptMandate,
            address(anchor),
            AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
            abi.encode(uint256(9999)),
            dummySig
        );
        require(
            !delegation.verifyDelegatedL1Signature(address(principalAccount), digest, payloadBadOffset),
            "oob offset receipt preimage must return false"
        );

        // Truncated signed-evidence preimage returns false cleanly.
        bytes memory evidenceSig =
            _signEoa(AGENT_PK, delegation.delegatedL1Digest(address(principalAccount), evidenceMandate, digest));
        bytes memory payloadShortEvidence = abi.encode(
            evidenceMandate,
            address(evidenceRegistry),
            AVADelegationRegistry.L1PreimageKind.SignedEvidenceRegistration,
            hex"deadbeef",
            evidenceSig
        );
        require(
            !delegation.verifyDelegatedL1Signature(address(principalAccount), digest, payloadShortEvidence),
            "truncated evidence preimage must return false"
        );

        // Out-of-bounds offset in signed-evidence preimage (len >= 128) returns false cleanly.
        bytes memory payloadOobEvidence = abi.encode(
            evidenceMandate,
            address(evidenceRegistry),
            AVADelegationRegistry.L1PreimageKind.SignedEvidenceRegistration,
            abi.encode(uint256(9999), address(principalAccount), uint64(block.timestamp + 100), bytes32(uint256(1))),
            evidenceSig
        );
        require(
            !delegation.verifyDelegatedL1Signature(address(principalAccount), digest, payloadOobEvidence),
            "oob offset evidence preimage must return false"
        );

        // Valid signed-evidence header/scope/signer/timestamp with corrupted string uri offset exercises
        // verifyL1Digest's reverted staticcall -> false path cleanly.
        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn = AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            subjectId: principalSubjectId,
            commitment: keccak256("delegation.malformed.uri"),
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: principalSubjectId,
            uri: "ava://delegation-uri"
        });
        uint64 deadline = uint64(block.timestamp + 100);
        bytes32 nonce = keccak256("delegation.malformed.uri.nonce");
        bytes32 validEvDigest = evidenceRegistry.signedEvidenceDigest(evIn, address(principalAccount), deadline, nonce);
        bytes memory validEvSig =
            _signEoa(AGENT_PK, delegation.delegatedL1Digest(address(principalAccount), evidenceMandate, validEvDigest));
        bytes memory validEvPreimage = abi.encode(evIn, address(principalAccount), deadline, nonce);
        require(
            delegation.verifyDelegatedL1Signature(
                address(principalAccount),
                validEvDigest,
                abi.encode(
                    evidenceMandate,
                    address(evidenceRegistry),
                    AVADelegationRegistry.L1PreimageKind.SignedEvidenceRegistration,
                    validEvPreimage,
                    validEvSig
                )
            ),
            "uncorrupted signed-evidence preimage must verify"
        );
        // Overwrite struct word 9 (relative offset to `string uri` inside EvidenceRegistrationInput at 0x80 + 9*32 = 0x1a0).
        assembly {
            mstore(add(validEvPreimage, add(0x20, 0x1a0)), 0xffff)
        }
        require(
            !delegation.verifyDelegatedL1Signature(
                address(principalAccount),
                validEvDigest,
                abi.encode(
                    evidenceMandate,
                    address(evidenceRegistry),
                    AVADelegationRegistry.L1PreimageKind.SignedEvidenceRegistration,
                    validEvPreimage,
                    validEvSig
                )
            ),
            "corrupted uri offset evidence preimage must return false"
        );
    }

    function testL1OffchainReceiptExpiresAtBoundedByMandate() public {
        bytes4 offchainSel = delegation.SELECTOR_OFFCHAIN_RECEIPT();
        _configureL1(ROLE_SOURCE, ACTION_ATTEST, address(anchor), offchainSel, 2 hours);
        uint256 l1MandateId = _grantL1(ACTION_ATTEST, address(anchor), offchainSel, bytes32(0));
        uint64 validUntil = delegation.getMandate(l1MandateId).validUntil;
        uint64 issuedAt = uint64(block.timestamp);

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
            commitment: keccak256("delegation.l1.receipt"),
            scopeHash: bytes32(0),
            parentReceiptHash: bytes32(0),
            issuedAt: issuedAt,
            expiresAt: validUntil,
            nonce: keccak256("delegation.l1.nonce.exact"),
            uri: "ava://delegation-l1-expiry"
        });

        // Exact boundary expiresAt == validUntil is permitted.
        {
            bytes32 digest = anchor.receiptDigest(base);
            bytes memory env = abi.encodePacked(
                delegation.DELEGATED_SIG_MAGIC(),
                abi.encode(
                    l1MandateId,
                    address(anchor),
                    AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
                    abi.encode(base),
                    _signEoa(AGENT_PK, delegation.delegatedL1Digest(address(principalAccount), l1MandateId, digest))
                )
            );
            require(
                principalAccount.isValidSignature(digest, env) == IERC1271.isValidSignature.selector,
                "expiresAt == validUntil must validate"
            );
        }

        // Non-expiring (0), outliving validUntil (validUntil + 1, uint64.max), and pre-issuance (issuedAt - 1) must fail.
        uint64[4] memory badExpiries = [uint64(0), validUntil + 1, type(uint64).max, issuedAt - 1];
        for (uint256 i; i < badExpiries.length; ++i) {
            AVAOffchainAnchorExtension.OffchainReceiptData memory bad = base;
            bad.expiresAt = badExpiries[i];
            bad.nonce = keccak256(abi.encode("delegation.l1.bad-expiry", i));
            bytes32 digest = anchor.receiptDigest(bad);
            bytes memory env = abi.encodePacked(
                delegation.DELEGATED_SIG_MAGIC(),
                abi.encode(
                    l1MandateId,
                    address(anchor),
                    AVADelegationRegistry.L1PreimageKind.OffchainReceipt,
                    abi.encode(bad),
                    _signEoa(AGENT_PK, delegation.delegatedL1Digest(address(principalAccount), l1MandateId, digest))
                )
            );
            require(
                principalAccount.isValidSignature(digest, env) == bytes4(0xffffffff),
                "unbounded or inverted expiresAt must be rejected"
            );
        }
    }

    function testGrantMandateBlocksDisallowedRootGrantersAndValidUntilBoundary() public {
        bytes4 regEvidenceSel = delegation.SELECTOR_REGISTER_EVIDENCE();
        _configureL2(ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, 2 hours, 2);

        uint64 nowTs = uint64(block.timestamp);
        AVADelegationRegistry.MandateInput memory baseInput = AVADelegationRegistry.MandateInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            roleKey: ROLE_SOURCE,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            principalSubjectId: principalSubjectId,
            delegate: agentAddr,
            target: address(evidenceRegistry),
            selector: regEvidenceSel,
            scopeHash: EVIDENCE_TYPE,
            exactCallHash: bytes32(0),
            policyModule: address(0),
            validAfter: nowTs,
            validUntil: nowTs + 1 hours,
            maxUses: 1,
            allowOffchainReceipts: false
        });

        // 1. Hierarchical delegated account cannot grant a single-hop mandate.
        AVAHierarchicalDelegation hierarchical = new AVAHierarchicalDelegation(kernel, address(delegation), address(0));
        AVAHierarchicalDelegatedAccount v2Acc = new AVAHierarchicalDelegatedAccount(ownerAddr, hierarchical);
        bytes32 v2Subj = keccak256("delegation.root.hierarchical.subj");
        identityRegistry.assignSubject(address(v2Acc), APP, ROLE_SOURCE, v2Subj, "delegation:root:hierarchical");
        AVADelegationRegistry.MandateInput memory v2In = baseInput;
        v2In.principalSubjectId = v2Subj;
        requestVm.prank(ownerAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        v2Acc.execute(address(delegation), abi.encodeCall(AVADelegationRegistry.grantMandate, (v2In)));

        // 2. Foreign single-hop delegated account (bound to another registry) cannot grant on this registry.
        AVADelegationRegistry foreignReg = new AVADelegationRegistry(kernel);
        AVADelegatedAccount foreignAcc = new AVADelegatedAccount(ownerAddr, foreignReg);
        bytes32 foreignSubj = keccak256("delegation.root.foreign.subj");
        identityRegistry.assignSubject(address(foreignAcc), APP, ROLE_SOURCE, foreignSubj, "delegation:root:foreign");
        AVADelegationRegistry.MandateInput memory foreignIn = baseInput;
        foreignIn.principalSubjectId = foreignSubj;
        requestVm.prank(ownerAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        foreignAcc.execute(address(delegation), abi.encodeCall(AVADelegationRegistry.grantMandate, (foreignIn)));

        // 3. Nested single-hop delegated account (owner is another AVADelegatedAccount) cannot grant.
        AVADelegatedAccount nestedAcc = new AVADelegatedAccount(address(principalAccount), delegation);
        bytes32 nestedSubj = keccak256("delegation.root.nested.subj");
        identityRegistry.assignSubject(address(nestedAcc), APP, ROLE_SOURCE, nestedSubj, "delegation:root:nested");
        AVADelegationRegistry.MandateInput memory nestedIn = baseInput;
        nestedIn.principalSubjectId = nestedSubj;
        requestVm.prank(address(principalAccount));
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        nestedAcc.grantMandate(nestedIn);

        // 4. EIP-7702 delegated EOA pointing at a foreign/hierarchical delegated account cannot grant.
        address eip7702Granter = dvm.addr(uint256(keccak256("delegation.root.eip7702.granter")));
        dvm.etch(eip7702Granter, abi.encodePacked(hex"ef0100", address(v2Acc)));
        bytes32 eoaSubj = keccak256("delegation.root.eip7702.subj");
        identityRegistry.assignSubject(eip7702Granter, APP, ROLE_SOURCE, eoaSubj, "delegation:root:eip7702");
        AVADelegationRegistry.MandateInput memory eoaIn = baseInput;
        eoaIn.principalSubjectId = eoaSubj;
        requestVm.prank(eip7702Granter);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, 0));
        delegation.grantMandate(eoaIn);

        // 5. Valid principal mandate expires strictly at block.timestamp == validUntil (matching hierarchical/Core).
        uint256 mId = _grantL2(
            AVACoreTypes.ACTION_REGISTER_EVIDENCE, address(evidenceRegistry), regEvidenceSel, EVIDENCE_TYPE, bytes32(0), address(0), 1
        );
        uint64 expiry = delegation.getMandate(mId).validUntil;
        dvm.warp(expiry - 1);
        require(delegation.isMandateActive(mId), "mandate must be active at validUntil - 1");
        dvm.warp(expiry);
        require(!delegation.isMandateActive(mId), "mandate must be expired at block.timestamp == validUntil");
    }

    function testHasPolicyIdentityEdgeCases() public {
        MockCustomTarget customTarget = new MockCustomTarget();
        ConfigurableIdentityDelegationPolicy policy = new ConfigurableIdentityDelegationPolicy();
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(customTarget), MockCustomTarget.ping.selector, 2 hours, 5);

        // Wide (>32B) returndata must match grant-time ABI decoding, active checks, and execution.
        uint256 mId = _grantL2(
            ACTION_CUSTOM, address(customTarget), MockCustomTarget.ping.selector, bytes32(0), bytes32(0), address(policy), 5
        );
        require(delegation.isMandateActive(mId), "wide 64B policy identity must stay active");

        bytes memory callData = abi.encodeCall(MockCustomTarget.ping, (7));
        requestVm.prank(agentAddr);
        principalAccount.executeDelegated(mId, address(customTarget), callData);
        require(customTarget.lastValue() == 7, "wide 64B policy execution failed");

        // Exact 32B matching identity remains active and executable.
        policy.setMode(1);
        require(delegation.isMandateActive(mId), "exact 32B policy identity must stay active");

        // Short (<32B), reverting, zero, mismatched 32B, and mismatched wide-64B returndata must fail closed.
        uint8[5] memory badModes = [uint8(2), 3, 4, 5, 6];
        for (uint256 i; i < badModes.length; ++i) {
            policy.setMode(badModes[i]);
            require(!delegation.isMandateActive(mId), "invalid policy identity must be inactive");
            requestVm.prank(agentAddr);
            dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mId));
            principalAccount.executeDelegated(mId, address(customTarget), callData);
        }

        // Code removal (no-code / EOA target) must fail closed on both active checks and execution.
        policy.setMode(0);
        require(delegation.isMandateActive(mId), "wide 64B policy must recover before etch");
        dvm.etch(address(policy), "");
        require(!delegation.isMandateActive(mId), "no-code policy must be inactive");
        requestVm.prank(agentAddr);
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, mId));
        principalAccount.executeDelegated(mId, address(customTarget), callData);

        // Granting directly with an EOA policy address must revert.
        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.EmptyValue.selector));
        _grantL2(
            ACTION_CUSTOM, address(customTarget), MockCustomTarget.ping.selector, bytes32(0), bytes32(0), OUTSIDER, 1
        );
    }

    function _compactAndBadSigs(uint256 pk, bytes32 digest)
        private
        returns (bytes memory compactSig, bytes memory highSSig, bytes memory badVSig)
    {
        (uint8 v, bytes32 r, bytes32 s) = dvm.sign(pk, digest);
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        compactSig = abi.encodePacked(r, bytes32((uint256(v - 27) << 255) | uint256(s)));
        highSSig = abi.encodePacked(r, bytes32(secp256k1n - uint256(s)), uint8(v == 27 ? 28 : 27));
        badVSig = abi.encodePacked(r, s, uint8(v - 27));
    }

    function testCompactEip2098AndMalleabilityParity() public {
        // 1. AVABaseDelegatedAccount owner ERC-1271 path (calldata).
        bytes32 ownerDigest = keccak256("delegation.owner.compact");
        (bytes memory ownerCompact, bytes memory ownerHighS, bytes memory ownerBadV) =
            _compactAndBadSigs(OWNER_PK, ownerDigest);
        require(
            principalAccount.isValidSignature(ownerDigest, ownerCompact) == IERC1271.isValidSignature.selector,
            "owner compact"
        );
        require(principalAccount.isValidSignature(ownerDigest, ownerHighS) == bytes4(0xffffffff), "owner high-s");
        require(principalAccount.isValidSignature(ownerDigest, ownerBadV) == bytes4(0xffffffff), "owner bad-v");

        // 2. AVADelegationRegistry.consumeSignedExecution (calldata).
        MockCustomTarget customTarget = new MockCustomTarget();
        _configureL2(ROLE_SOURCE, ACTION_CUSTOM, address(customTarget), MockCustomTarget.ping.selector, 2 hours, 5);
        uint256 l2Id = _grantL2(
            ACTION_CUSTOM, address(customTarget), MockCustomTarget.ping.selector, bytes32(0), keccak256(abi.encodeCall(MockCustomTarget.ping, (42))), address(0), 2
        );
        bytes memory callData = abi.encodeCall(MockCustomTarget.ping, (42));
        uint64 deadline = uint64(block.timestamp + 60);
        bytes32 nonce = keccak256("delegation.compact.nonce");
        bytes32 execDigest = delegation.delegatedExecutionDigest(
            address(principalAccount), l2Id, address(customTarget), keccak256(callData), deadline, nonce
        );
        (bytes memory execCompact, bytes memory execHighS, bytes memory execBadV) =
            _compactAndBadSigs(AGENT_PK, execDigest);

        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, agentAddr, ACTION_CUSTOM));
        requestVm.prank(RELAYER);
        principalAccount.executeDelegatedWithSignature(l2Id, address(customTarget), callData, deadline, nonce, execHighS);

        dvm.expectRevert(abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, agentAddr, ACTION_CUSTOM));
        requestVm.prank(RELAYER);
        principalAccount.executeDelegatedWithSignature(l2Id, address(customTarget), callData, deadline, nonce, execBadV);

        requestVm.prank(RELAYER);
        principalAccount.executeDelegatedWithSignature(
            l2Id, address(customTarget), callData, deadline, nonce, execCompact
        );
        require(customTarget.lastValue() == 42, "compact relayed L2");

        // 3. AVADelegationRegistry.verifyDelegatedL1Signature (memory).
        _configureL1(ROLE_SOURCE, ACTION_ATTEST, address(anchor), anchor.materializeAnchoredReceipt.selector, 2 hours);
        uint256 l1Id = _grantL1(ACTION_ATTEST, address(anchor), anchor.materializeAnchoredReceipt.selector, bytes32(0));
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
            commitment: keccak256("delegation.l1.compact"),
            scopeHash: bytes32(0),
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 30 minutes),
            nonce: keccak256("delegation.l1.compact.nonce"),
            uri: "ava://delegation/compact"
        });
        bytes32 rDigest = anchor.receiptDigest(receipt);
        bytes32 l1Digest = delegation.delegatedL1Digest(address(principalAccount), l1Id, rDigest);
        (bytes memory l1Compact, bytes memory l1HighS, bytes memory l1BadV) = _compactAndBadSigs(AGENT_PK, l1Digest);
        bytes memory encodedReceipt = abi.encode(receipt);
        bytes memory compactEnv = abi.encodePacked(
            delegation.DELEGATED_SIG_MAGIC(),
            abi.encode(l1Id, address(anchor), AVADelegationRegistry.L1PreimageKind.OffchainReceipt, encodedReceipt, l1Compact)
        );
        bytes memory highSEnv = abi.encodePacked(
            delegation.DELEGATED_SIG_MAGIC(),
            abi.encode(l1Id, address(anchor), AVADelegationRegistry.L1PreimageKind.OffchainReceipt, encodedReceipt, l1HighS)
        );
        bytes memory badVEnv = abi.encodePacked(
            delegation.DELEGATED_SIG_MAGIC(),
            abi.encode(l1Id, address(anchor), AVADelegationRegistry.L1PreimageKind.OffchainReceipt, encodedReceipt, l1BadV)
        );
        require(principalAccount.isValidSignature(rDigest, compactEnv) == IERC1271.isValidSignature.selector, "L1 compact");
        require(principalAccount.isValidSignature(rDigest, highSEnv) == bytes4(0xffffffff), "L1 high-s");
        require(principalAccount.isValidSignature(rDigest, badVEnv) == bytes4(0xffffffff), "L1 bad-v");
    }
}

contract ConfigurableIdentityDelegationPolicy {
    bytes32 private constant IDENT = keccak256("ava.delegation.policy.identity.v1");
    bytes32 private constant OTHER = keccak256("ava.delegation.policy.identity.other.v1");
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

contract HighGasProxyRuleGovTarget {
    bytes32 private constant REVISE_MARKER = keccak256("ava.extension.rule-governance.revise.v1");

    function ACTION_REVISE_RULE() external pure returns (bytes32) {
        bytes32 acc = REVISE_MARKER;
        for (uint256 i; i < 40; ++i) {
            acc = keccak256(abi.encodePacked(acc, i));
        }
        require(acc != bytes32(0), "keep burn");
        return REVISE_MARKER;
    }

    function ping(uint256 v) external pure returns (uint256) {
        return v;
    }
}
