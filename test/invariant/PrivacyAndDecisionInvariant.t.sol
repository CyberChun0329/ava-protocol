// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVAApplicationRegistry} from "../../src/AVAApplicationRegistry.sol";
import {AVAIdentityRegistry} from "../../src/core/AVAIdentityRegistry.sol";
import {AVAAuthorityMatrix} from "../../src/core/AVAAuthorityMatrix.sol";
import {AVACoreTypes} from "../../src/core/AVACoreTypes.sol";
import {AVACapabilityKeys} from "../../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../../src/core/AVACoreRulePackageRegistry.sol";
import {AVAPrivacyRegistry} from "../../src/extensions/privacy/AVAPrivacyRegistry.sol";
import {AVADecisionRegistry} from "../../src/extensions/decisions/AVADecisionRegistry.sol";
import {AVAFiniteDecisionPolicy} from "../../src/extensions/decisions/AVAFiniteDecisionPolicy.sol";
import {IAVADecisionPolicy} from "../../src/core/interfaces/IAVADecisionPolicy.sol";
import {IAVARequestPolicy} from "../../src/core/interfaces/IAVARequestPolicy.sol";
import {RequestAllocationFixture} from "../helpers/RequestAllocationFixture.sol";
import {PermissiveApplicationModule} from "../helpers/PermissiveApplicationModule.sol";

interface PrivacyInvVm {
    function prank(address sender) external;
    function warp(uint256 timestamp) external;
}

contract PrivacyRegistryInvariantHandler {
    PrivacyInvVm private constant vm = PrivacyInvVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 private constant APP = keccak256("privacy.inv.app");
    bytes32 private constant MANAGER_ROLE = keccak256("privacy.inv.manager");
    bytes32 private constant AUTH = keccak256("privacy.inv.auth");
    bytes32 private constant CASE_ID = keccak256("privacy.inv.case");
    bytes32 private constant SECONDARY_CASE_ID = keccak256("privacy.inv.case.secondary");
    bytes32 private constant SECONDARY_RESOURCE = keccak256("privacy.inv.res.secondary");
    bytes32 private constant MATERIAL = keccak256("privacy.inv.material");
    bytes32 private constant READER = keccak256("privacy.inv.reader");
    bytes32 private constant REVIEW = keccak256("privacy.inv.review");
    bytes32 private constant PERSONA = keccak256("privacy.inv.persona");
    address private constant MANAGER = address(0xA11CE);

    AVAPrivacyRegistry public privacy;
    bytes32[2] private resources;
    uint256 public policyId;
    uint256 public secondaryPolicyId;
    uint256 public lastMemberGeneration;
    uint256[2] public lastGrantRevision;
    uint256[2] public grantMemberGen;
    uint8 public currentPhase;
    bool[2] public resourceDeactivated;
    bool public policyDeactivated;
    bool public invalidStateObserved;
    uint256 public successfulMembershipEnables;
    uint256 public successfulMembershipDisables;
    uint256 public successfulGrants;
    uint256 public successfulRevokes;

    constructor() {
        vm.warp(1_000);
        AVAApplicationRegistry apps = new AVAApplicationRegistry(address(this));
        apps.registerApplication(APP, keccak256("p.app"), keccak256("p.auth"), address(this), "test:p");
        AVAIdentityRegistry identities = new AVAIdentityRegistry(apps);
        AVAAuthorityMatrix matrix = new AVAAuthorityMatrix(apps, identities);
        privacy = new AVAPrivacyRegistry(matrix);
        identities.assignSubject(MANAGER, APP, MANAGER_ROLE, AUTH, "test:mgr");
        matrix.setPermission(APP, MANAGER_ROLE, privacy.MANAGE_POLICY(), true);
        matrix.setPermission(APP, MANAGER_ROLE, privacy.MANAGE_CASE(), true);
        matrix.setPermission(APP, MANAGER_ROLE, privacy.REGISTER_RESOURCE(), true);
        matrix.setPermission(APP, MANAGER_ROLE, privacy.GRANT_ACCESS(), true);

        AVAPrivacyRegistry.Rule[] memory rules = new AVAPrivacyRegistry.Rule[](1);
        rules[0] = AVAPrivacyRegistry.Rule(MATERIAL, READER, REVIEW, 0x7, 1_000, address(0));
        vm.prank(MANAGER);
        policyId = privacy.publishPolicy(APP, MANAGER_ROLE, AUTH, rules);
        vm.prank(MANAGER);
        privacy.openCase(CASE_ID, APP, policyId, MANAGER_ROLE, AUTH);

        resources[0] = keccak256("privacy.inv.res.0");
        resources[1] = keccak256("privacy.inv.res.1");
        for (uint256 i; i < 2; ++i) {
            vm.prank(MANAGER);
            privacy.registerResource(resources[i], CASE_ID, MATERIAL, keccak256(abi.encode("ct", i)), MANAGER_ROLE, AUTH);
        }
        vm.prank(MANAGER);
        secondaryPolicyId = privacy.publishPolicy(APP, MANAGER_ROLE, AUTH, rules);
        vm.prank(MANAGER);
        privacy.openCase(SECONDARY_CASE_ID, APP, secondaryPolicyId, MANAGER_ROLE, AUTH);
        vm.prank(MANAGER);
        privacy.setMember(SECONDARY_CASE_ID, PERSONA, READER, 10_000, true, MANAGER_ROLE, AUTH);
        vm.prank(MANAGER);
        privacy.registerResource(
            SECONDARY_RESOURCE, SECONDARY_CASE_ID, MATERIAL, keccak256("ct.secondary"), MANAGER_ROLE, AUTH
        );
        vm.prank(MANAGER);
        privacy.grantAccess(
            SECONDARY_RESOURCE, PERSONA, READER, REVIEW, uint64(block.timestamp + 600), MANAGER_ROLE, AUTH
        );
        setMembership(true, 600);
    }

    function setMembership(bool enabled, uint16 ttl) public {
        uint64 expiry = enabled ? uint64(block.timestamp + (uint256(ttl) % 800) + 10) : 0;
        vm.prank(MANAGER);
        (bool ok,) = address(privacy)
            .call(
                abi.encodeCall(
                    AVAPrivacyRegistry.setMember, (CASE_ID, PERSONA, READER, expiry, enabled, MANAGER_ROLE, AUTH)
                )
            );
        if (ok) {
            uint256 gen = privacy.membershipGeneration(CASE_ID, PERSONA, READER);
            if (gen < lastMemberGeneration) invalidStateObserved = true;
            lastMemberGeneration = gen;
            if (enabled) {
                ++successfulMembershipEnables;
            } else {
                ++successfulMembershipDisables;
                if (privacy.isMember(CASE_ID, PERSONA, READER)) invalidStateObserved = true;
                for (uint256 i; i < 2; ++i) {
                    if (privacy.canAccess(resources[i], PERSONA, READER, REVIEW)) invalidStateObserved = true;
                }
            }
        }
    }

    function grant(uint8 idx, uint16 ttl) public {
        uint256 i = idx % 2;
        uint64 expiry = uint64(block.timestamp + (uint256(ttl) % 500) + 10);
        vm.prank(MANAGER);
        (bool ok,) = address(privacy)
            .call(
                abi.encodeCall(
                    AVAPrivacyRegistry.grantAccess, (resources[i], PERSONA, READER, REVIEW, expiry, MANAGER_ROLE, AUTH)
                )
            );
        if (ok) {
            if (resourceDeactivated[i]) invalidStateObserved = true;
            uint256 rev = privacy.grantRevision(resources[i], PERSONA, READER, REVIEW);
            if (rev <= lastGrantRevision[i]) invalidStateObserved = true;
            lastGrantRevision[i] = rev;
            grantMemberGen[i] = privacy.membershipGeneration(CASE_ID, PERSONA, READER);
            ++successfulGrants;
        }
    }

    function revoke(uint8 idx) public {
        uint256 i = idx % 2;
        vm.prank(MANAGER);
        (bool ok,) = address(privacy)
            .call(
                abi.encodeCall(
                    AVAPrivacyRegistry.revokeAccess, (resources[i], PERSONA, READER, REVIEW, MANAGER_ROLE, AUTH)
                )
            );
        if (ok) {
            uint256 rev = privacy.grantRevision(resources[i], PERSONA, READER, REVIEW);
            if (rev < lastGrantRevision[i]) invalidStateObserved = true;
            lastGrantRevision[i] = rev;
            if (privacy.canAccess(resources[i], PERSONA, READER, REVIEW)) invalidStateObserved = true;
            ++successfulRevokes;
        }
    }

    function advancePhase(uint8 nextPhase) public {
        uint8 phase = nextPhase % 4;
        vm.prank(MANAGER);
        (bool ok,) = address(privacy)
            .call(abi.encodeCall(AVAPrivacyRegistry.advancePhase, (CASE_ID, phase, MANAGER_ROLE, AUTH)));
        if (ok) {
            if (phase <= currentPhase) invalidStateObserved = true;
            currentPhase = phase;
        }
    }

    function deactivateOneResource(uint8 idx) public {
        uint256 i = idx % 2;
        vm.prank(MANAGER);
        (bool ok,) = address(privacy)
            .call(abi.encodeCall(AVAPrivacyRegistry.deactivateResource, (resources[i], MANAGER_ROLE, AUTH)));
        if (ok) resourceDeactivated[i] = true;
    }

    function deactivatePolicy() public {
        vm.prank(MANAGER);
        (bool ok,) = address(privacy)
            .call(abi.encodeCall(AVAPrivacyRegistry.deactivatePolicy, (secondaryPolicyId, MANAGER_ROLE, AUTH)));
        if (ok) policyDeactivated = true;
    }

    function warpForward(uint16 delta) public {
        vm.warp(block.timestamp + (uint256(delta) % 400) + 1);
    }

    function warpToDeadline(uint8 idx) public {
        uint64 deadline = privacy.accessDeadline(resources[idx % 2], PERSONA, READER, REVIEW);
        if (deadline > block.timestamp) vm.warp(deadline);
    }

    function isMemberNow() external view returns (bool) {
        return privacy.isMember(CASE_ID, PERSONA, READER);
    }

    function canAccessResource(uint8 idx) external view returns (bool) {
        return privacy.canAccess(resources[idx % 2], PERSONA, READER, REVIEW);
    }

    function assertInvariants() external view {
        require(!invalidStateObserved, "privacy registry invariant violated");
        uint256 gen = privacy.membershipGeneration(CASE_ID, PERSONA, READER);
        require(gen >= lastMemberGeneration, "membership generation regressed");
        for (uint256 i; i < 2; ++i) {
            uint256 rev = privacy.grantRevision(resources[i], PERSONA, READER, REVIEW);
            require(rev >= lastGrantRevision[i], "grant revision regressed");
            bool allowed = privacy.canAccess(resources[i], PERSONA, READER, REVIEW);
            uint64 deadline = privacy.accessDeadline(resources[i], PERSONA, READER, REVIEW);
            if (resourceDeactivated[i] || currentPhase == 3 || grantMemberGen[i] != gen) {
                require(!allowed, "deactivated, out-of-phase, or stale-generation grant allowed access");
            }
            if (allowed) {
                require(deadline > block.timestamp, "expired grant allowed access");
                require(privacy.isMember(CASE_ID, PERSONA, READER), "non-member granted access");
            }
        }
        if (policyDeactivated) {
            require(
                !privacy.canAccess(SECONDARY_RESOURCE, PERSONA, READER, REVIEW),
                "deactivated policy granted access"
            );
        }
    }
}

contract PrivacyRegistryInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    PrivacyRegistryInvariantHandler private handler;

    function setUp() public {
        handler = new PrivacyRegistryInvariantHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](8);
        selectors[0] = PrivacyRegistryInvariantHandler.setMembership.selector;
        selectors[1] = PrivacyRegistryInvariantHandler.grant.selector;
        selectors[2] = PrivacyRegistryInvariantHandler.revoke.selector;
        selectors[3] = PrivacyRegistryInvariantHandler.advancePhase.selector;
        selectors[4] = PrivacyRegistryInvariantHandler.deactivateOneResource.selector;
        selectors[5] = PrivacyRegistryInvariantHandler.deactivatePolicy.selector;
        selectors[6] = PrivacyRegistryInvariantHandler.warpForward.selector;
        selectors[7] = PrivacyRegistryInvariantHandler.warpToDeadline.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantPrivacyGenerationRevisionAndNonRevival() public view {
        handler.assertInvariants();
    }

    function testWitnessExplicitMembershipDisableImmediatelyRevokesActiveGrants() public {
        handler.grant(0, 200);
        handler.grant(1, 200);
        require(handler.successfulGrants() == 2, "expected both grants to succeed");
        require(handler.isMemberNow(), "expected active membership");
        require(handler.canAccessResource(0) && handler.canAccessResource(1), "expected active access on both resources");

        uint256 genBefore = handler.lastMemberGeneration();
        handler.setMembership(false, 300);
        require(handler.successfulMembershipDisables() == 1, "explicit membership disable did not succeed");
        require(handler.lastMemberGeneration() == genBefore + 1, "membership disable did not advance generation");
        require(!handler.isMemberNow(), "disabled membership still active");
        require(!handler.canAccessResource(0) && !handler.canAccessResource(1), "active grants survived membership disable");

        // Re-enabling membership advances generation again and must not revive grants from the prior generation.
        handler.setMembership(true, 300);
        require(handler.isMemberNow(), "membership re-enable failed");
        require(!handler.canAccessResource(0) && !handler.canAccessResource(1), "prior-generation grants revived");

        // A fresh grant is denied strictly at its exact deadline boundary (deadline == block.timestamp).
        handler.grant(0, 100);
        require(handler.canAccessResource(0), "fresh grant should allow access");
        handler.warpToDeadline(0);
        require(!handler.canAccessResource(0), "exact deadline boundary must deny access");
        handler.assertInvariants();
    }
}

contract DecisionInvariantHandler is RequestAllocationFixture {
    bytes32 private constant APP = keccak256("decision.inv.app");
    bytes32 private constant OPT_HOLD = keccak256("decision.inv.opt.hold");
    bytes32 private constant OPT_PAUSE = keccak256("decision.inv.opt.pause");
    bytes32 private constant OPT_RESUME = keccak256("decision.inv.opt.resume");
    bytes32 private constant OPT_CLOSE = keccak256("decision.inv.opt.close");
    bytes32 private constant OPT_HOLD_PARAMS = keccak256("decision.inv.opt.hold.params");
    bytes32 private constant OPT_PAUSE_PARAMS = keccak256("decision.inv.opt.pause.params");
    bytes32 private constant OPT_RESUME_PARAMS = keccak256("decision.inv.opt.resume.params");
    bytes32 private constant OPT_CLOSE_PARAMS = keccak256("decision.inv.opt.close.params");
    bytes32 private constant ACTION_OPEN = keccak256("ava.extension.decision.open.v1");
    bytes32 private constant ACTION_SUPPORT = keccak256("ava.extension.decision.update-support.v1");
    bytes32 private constant ACTION_CHOOSE = keccak256("ava.extension.decision.choose.v1");

    AVADecisionRegistry public decisions;
    uint256[] private requestIds;
    uint256[] private decisionIds;
    mapping(uint256 => uint256) private expectedLastDecision;
    mapping(uint256 => uint256) private expectedSupportRev;
    mapping(uint256 => bool) private expectedPaused;
    mapping(uint256 => bool) private expectedClosed;
    mapping(uint256 => bytes32) private chosenOptionByDecision;
    mapping(uint256 => bytes32) private chosenParamsByDecision;
    mapping(uint256 => uint256) private expectedPrevDecisionByDecision;
    mapping(uint256 => uint256) private expectedSupportRevByDecision;
    bool public invalidStateObserved;
    uint256 public successfulChoices;
    uint256 public successfulCasTransitions;
    uint256 public successfulHoldChoices;
    uint256 public successfulPauseChoices;
    uint256 public successfulResumeChoices;
    uint256 public successfulCloseChoices;
    uint256 public rejectedStaleCasChoices;
    uint256 private seq;

    constructor() {
        _setUpRequestAllocation(APP, new PermissiveApplicationModule(APP), keccak256("decision.inv.obj"));
        decisions = new AVADecisionRegistry(kernel, requestAllocation);
        IAVADecisionPolicy.Option[] memory opts = new IAVADecisionPolicy.Option[](4);
        opts[0] = IAVADecisionPolicy.Option({
            key: OPT_HOLD,
            kind: IAVADecisionPolicy.Kind.Withhold,
            actionKey: ACTION_CHOOSE,
            parametersHash: OPT_HOLD_PARAMS,
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
        opts[1] = IAVADecisionPolicy.Option({
            key: OPT_PAUSE,
            kind: IAVADecisionPolicy.Kind.Pause,
            actionKey: ACTION_CHOOSE,
            parametersHash: OPT_PAUSE_PARAMS,
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
        opts[2] = IAVADecisionPolicy.Option({
            key: OPT_RESUME,
            kind: IAVADecisionPolicy.Kind.Resume,
            actionKey: ACTION_CHOOSE,
            parametersHash: OPT_RESUME_PARAMS,
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
        opts[3] = IAVADecisionPolicy.Option({
            key: OPT_CLOSE,
            kind: IAVADecisionPolicy.Kind.Close,
            actionKey: ACTION_CHOOSE,
            parametersHash: OPT_CLOSE_PARAMS,
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
        AVAFiniteDecisionPolicy policy = new AVAFiniteDecisionPolicy(APP, REQUEST_WORKFLOW, opts);
        AVACoreRulePackageRegistry.ModuleBinding[] memory base = _coreBindings(new PermissiveApplicationModule(APP));
        AVACoreRulePackageRegistry.ModuleBinding[] memory withDecision =
            new AVACoreRulePackageRegistry.ModuleBinding[](base.length + 1);
        for (uint256 i; i < base.length; ++i) {
            withDecision[i] = base[i];
        }
        withDecision[base.length] = AVACoreRulePackageRegistry.ModuleBinding(AVACapabilityKeys.DECISION_SET, policy);
        requestPackageId = packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP, REQUEST_WORKFLOW, ROLE_PACKAGE, _authority(ROLE_PACKAGE), 2, keccak256("request.compatibility"), "test:dec"
            ),
            requestPackageId,
            withDecision
        );
        authorityMatrix.setPermission(APP, ROLE_SOURCE, decisions.ACTION_OPEN_REQUEST(), true);
        authorityMatrix.setPermission(APP, ROLE_SOURCE, decisions.ACTION_UPDATE_SUPPORT(), true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, ACTION_CHOOSE, true);
        openDecisionRequest();
    }

    function openDecisionRequest() public {
        if (requestIds.length >= 6) return;
        IAVARequestPolicy.WitnessInput[] memory emptyWitness = new IAVARequestPolicy.WitnessInput[](0);
        requestVm.prank(SOURCE_ACTOR);
        uint256 reqId = decisions.openRequest(
            IAVADecisionPolicy.Request({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                requestHash: keccak256(abi.encode("dec.claim", ++seq)),
                executor: address(kernel),
                responseClass: keccak256("dec.resp"),
                burdenHash: keccak256("dec.burden"),
                validUntil: uint64(block.timestamp + 30 days)
            }),
            emptyWitness,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );
        requestIds.push(reqId);
        expectedSupportRev[reqId] = 1;
    }

    function updateSupport(uint256 seed) public {
        if (requestIds.length == 0) return;
        uint256 reqId = requestIds[seed % requestIds.length];
        uint256 rev = expectedSupportRev[reqId];
        IAVARequestPolicy.WitnessInput[] memory emptyWitness = new IAVARequestPolicy.WitnessInput[](0);
        requestVm.prank(SOURCE_ACTOR);
        (bool ok,) = address(decisions)
            .call(
                abi.encodeCall(
                    AVADecisionRegistry.updateSupport, (reqId, emptyWitness, rev, ROLE_SOURCE, _authority(ROLE_SOURCE))
                )
            );
        if (ok) {
            if (expectedClosed[reqId]) invalidStateObserved = true;
            expectedSupportRev[reqId] = rev + 1;
        }
    }

    function chooseOption(uint256 seed, uint8 kindMode, bool useStalePrev) public {
        if (requestIds.length == 0) return;
        uint8 mode = kindMode % 4;
        uint256 reqId = requestIds[seed % requestIds.length];
        uint256 prev = expectedLastDecision[reqId];
        uint256 suppliedPrev = useStalePrev ? prev + 1 : prev;
        bool wasPaused = expectedPaused[reqId];
        bool wasClosed = expectedClosed[reqId];
        bytes32 opt;
        bytes32 expectedParams;
        if (mode == 0) {
            opt = OPT_HOLD;
            expectedParams = OPT_HOLD_PARAMS;
        } else if (mode == 1) {
            opt = OPT_PAUSE;
            expectedParams = OPT_PAUSE_PARAMS;
        } else if (mode == 2) {
            opt = OPT_RESUME;
            expectedParams = OPT_RESUME_PARAMS;
        } else {
            opt = OPT_CLOSE;
            expectedParams = OPT_CLOSE_PARAMS;
        }
        bool shouldReject = useStalePrev || wasClosed || (mode == 2 && !wasPaused);
        requestVm.prank(ALLOCATOR_ACTOR);
        (bool ok, bytes memory ret) = address(decisions)
            .call(
                abi.encodeCall(
                    AVADecisionRegistry.choose,
                    (reqId, opt, 0, suppliedPrev, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR), keccak256(abi.encode("r", ++seq)))
                )
            );
        if (ok) {
            if (shouldReject) invalidStateObserved = true;
            uint256 decId = abi.decode(ret, (uint256));
            if (prev != 0) ++successfulCasTransitions;
            expectedLastDecision[reqId] = decId;
            if (mode == 3) expectedClosed[reqId] = true;
            else if (mode == 2) expectedPaused[reqId] = false;
            else expectedPaused[reqId] = true;
            decisionIds.push(decId);
            chosenOptionByDecision[decId] = opt;
            chosenParamsByDecision[decId] = expectedParams;
            expectedPrevDecisionByDecision[decId] = prev;
            expectedSupportRevByDecision[decId] = expectedSupportRev[reqId];
            ++successfulChoices;
            if (mode == 0) ++successfulHoldChoices;
            else if (mode == 1) ++successfulPauseChoices;
            else if (mode == 2) ++successfulResumeChoices;
            else ++successfulCloseChoices;
        } else if (useStalePrev) {
            ++rejectedStaleCasChoices;
        } else if (!shouldReject) {
            invalidStateObserved = true;
        }
    }

    function assertInvariants() external view {
        require(!invalidStateObserved, "decision registry invariant violated");
        require(decisions.nextRequestId() == requestIds.length + 1, "request counter diverged");
        require(decisions.nextDecisionId() == decisionIds.length + 1, "decision counter diverged");
        for (uint256 i; i < requestIds.length; ++i) {
            uint256 reqId = requestIds[i];
            AVADecisionRegistry.AtomicRequest memory r = decisions.getRequest(reqId);
            require(r.supportRevision == expectedSupportRev[reqId], "supportRevision diverged");
            require(r.lastDecisionId == expectedLastDecision[reqId], "lastDecisionId diverged");
            require(r.paused == expectedPaused[reqId], "paused state diverged");
            require(r.closed == expectedClosed[reqId], "closed state diverged");
        }
        for (uint256 i; i < decisionIds.length; ++i) {
            uint256 decId = decisionIds[i];
            AVADecisionRegistry.DecisionRecord memory d = decisions.getDecision(decId);
            require(d.option.key == chosenOptionByDecision[decId], "chosen option mutated");
            require(d.option.parametersHash == chosenParamsByDecision[decId], "option parametersHash mutated");
            require(d.previousDecisionId == expectedPrevDecisionByDecision[decId], "previousDecisionId mutated");
            require(d.supportRevision == expectedSupportRevByDecision[decId], "decision supportRevision mutated");
            require(d.actor == ALLOCATOR_ACTOR, "decision actor mutated");
        }
    }
}

contract DecisionRegistryInvariantTest {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    DecisionInvariantHandler private handler;

    function setUp() public {
        handler = new DecisionInvariantHandler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() public view returns (FuzzSelector[] memory targets) {
        bytes4[] memory selectors = new bytes4[](3);
        selectors[0] = DecisionInvariantHandler.openDecisionRequest.selector;
        selectors[1] = DecisionInvariantHandler.updateSupport.selector;
        selectors[2] = DecisionInvariantHandler.chooseOption.selector;
        targets = new FuzzSelector[](1);
        targets[0] = FuzzSelector(address(handler), selectors);
    }

    function invariantDecisionCasMonotonicityAndImmutability() public view {
        handler.assertInvariants();
    }

    function testWitnessChooseTransitionsCasPauseHoldAndImmutability() public {
        AVADecisionRegistry reg = handler.decisions();
        require(reg.nextDecisionId() == 1, "expected fresh decision counter");

        // 1. Hold choice succeeds (decisionId = 1), mutating paused/hold state.
        handler.chooseOption(0, 0, false);
        require(reg.nextDecisionId() == 2, "hold choice did not record decision");
        require(handler.successfulHoldChoices() == 1, "hold counter missing");
        require(reg.getRequest(1).paused, "hold choice did not enter paused/hold state");

        // 2. Stale CAS previousDecisionId must be rejected without mutating state.
        handler.chooseOption(0, 1, true);
        require(handler.rejectedStaleCasChoices() == 1, "stale CAS was not rejected");
        require(reg.nextDecisionId() == 2, "stale CAS advanced decision counter");

        // 3. Support update + Pause choice performs a real CAS transition (1 -> 2).
        handler.updateSupport(0);
        handler.chooseOption(0, 1, false);
        require(reg.nextDecisionId() == 3, "pause choice did not advance decision counter");
        require(handler.successfulPauseChoices() == 1, "pause counter missing");
        require(handler.successfulCasTransitions() == 1, "CAS transition counter missing");
        require(reg.getDecision(2).previousDecisionId == 1, "CAS previousDecisionId link broken");
        require(reg.getDecision(2).supportRevision == 2, "decision did not capture updated supportRevision");
        require(reg.getRequest(1).paused, "pause state lost");

        // 4. Resume clears paused state (2 -> 3); repeating Resume while unpaused is rejected.
        handler.chooseOption(0, 2, false);
        require(reg.nextDecisionId() == 4, "resume choice did not advance decision counter");
        require(handler.successfulResumeChoices() == 1, "resume counter missing");
        require(!reg.getRequest(1).paused, "resume did not clear paused state");
        handler.chooseOption(0, 2, false);
        require(reg.nextDecisionId() == 4, "redundant resume should have been rejected");

        // 5. Close terminates the request (3 -> 4); further choices are rejected.
        handler.chooseOption(0, 3, false);
        require(reg.nextDecisionId() == 5, "close choice did not advance decision counter");
        require(handler.successfulCloseChoices() == 1, "close counter missing");
        require(reg.getRequest(1).closed, "close did not set closed state");
        handler.chooseOption(0, 1, false);
        require(reg.nextDecisionId() == 5, "choice after close should have been rejected");

        handler.assertInvariants();
    }
}
