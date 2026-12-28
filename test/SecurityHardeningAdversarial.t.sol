// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {AVACapabilityKeys} from "../src/core/AVACapabilityKeys.sol";
import {AVACoreRulePackageRegistry} from "../src/core/AVACoreRulePackageRegistry.sol";
import {AVACoreTypes} from "../src/core/AVACoreTypes.sol";
import {AVACorrectionRegistry} from "../src/core/AVACorrectionRegistry.sol";
import {AVAEventTime} from "../src/core/AVAEventTime.sol";
import {AVAEvidenceRegistry} from "../src/core/AVAEvidenceRegistry.sol";
import {AVAGovernanceKernel} from "../src/core/AVAGovernanceKernel.sol";
import {AVAGovernedObjectValidation} from "../src/core/AVAGovernedObjectValidation.sol";
import {AVARecognitionDependencies} from "../src/core/AVARecognitionDependencies.sol";
import {AVAWorkflowPolicyRouter} from "../src/core/AVAWorkflowPolicyRouter.sol";
import {IAVACorrectionReview, IAVACorrectionReviewOrigin} from "../src/core/interfaces/IAVACorrectionReview.sol";
import {IAVADecisionPolicy} from "../src/core/interfaces/IAVADecisionPolicy.sol";
import {IAVAPostTransitionHook} from "../src/core/interfaces/IAVAPostTransitionHook.sol";
import {IAVATransitionGuard} from "../src/core/interfaces/IAVATransitionGuard.sol";
import {IAVARequestPolicy} from "../src/core/interfaces/IAVARequestPolicy.sol";
import {
    IAVAAntiAbusePolicyModule,
    IAVAAttributionModule,
    IAVAEvidencePolicyModule,
    IAVAFieldPolicyModule,
    IAVATransitionRuleModule
} from "../src/core/interfaces/IAVACoreRuleModules.sol";
import {AVAEvidenceUseHelper} from "../src/extensions/shared/AVAEvidenceUseHelper.sol";
import {IAVAApplicationModule} from "../src/interfaces/IAVAApplicationModule.sol";
import {RuleModuleIdentity} from "../src/interfaces/IRuleModuleIdentity.sol";
import {AVAChallengeExtension} from "../src/extensions/challenge/AVAChallengeExtension.sol";
import {AVABatchCommitmentExtension} from "../src/extensions/commitment/AVABatchCommitmentExtension.sol";
import {AVACommitmentRuleLib} from "../src/extensions/commitment/AVACommitmentRuleLib.sol";
import {AVADispatchTrackGuard} from "../src/extensions/commitment/AVADispatchTrackGuard.sol";
import {AVANoticeObligationExtension} from "../src/extensions/commitment/AVANoticeObligationExtension.sol";
import {AVACrossKernelAnchor} from "../src/extensions/crosskernel/AVACrossKernelAnchor.sol";
import {AVADecisionRegistry} from "../src/extensions/decisions/AVADecisionRegistry.sol";
import {AVAFiniteDecisionPolicy} from "../src/extensions/decisions/AVAFiniteDecisionPolicy.sol";
import {AVARecognisedDecisionPolicy} from "../src/extensions/decisions/AVARecognisedDecisionPolicy.sol";
import {AVADelegatedAccount} from "../src/extensions/delegation/AVADelegatedAccount.sol";
import {AVADelegationRegistry} from "../src/extensions/delegation/AVADelegationRegistry.sol";
import {AVAHierarchicalDelegatedAccount} from "../src/extensions/delegation/AVAHierarchicalDelegatedAccount.sol";
import {AVAHierarchicalDelegation} from "../src/extensions/delegation/AVAHierarchicalDelegation.sol";
import {AVALocalRuleRevisionPolicy} from "../src/extensions/governance/AVALocalRuleRevisionPolicy.sol";
import {AVARecognisedRuleGovernance} from "../src/extensions/governance/AVARecognisedRuleGovernance.sol";
import {AVAKeeperGateway} from "../src/extensions/liveness/AVAKeeperGateway.sol";
import {AVALivenessGuard} from "../src/extensions/liveness/AVALivenessGuard.sol";
import {AVAOffchainAnchorExtension} from "../src/extensions/offchain/AVAOffchainAnchorExtension.sol";
import {AVAExecutionLifecycle, IAVAFencedSplitExecutor} from "../src/extensions/requests/AVAExecutionLifecycle.sol";
import {AVARequestAllocation, AVARequestCorrectionActions} from "../src/extensions/requests/AVARequestAllocation.sol";
import {IERC1271} from "../src/vendor/openzeppelin-v4.9.6/interfaces/IERC1271.sol";
import {PermissiveApplicationModule} from "./helpers/PermissiveApplicationModule.sol";
import {RequestAllocationFixture} from "./helpers/RequestAllocationFixture.sol";

interface AdvVm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address sender) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function warp(uint256 timestamp) external;
    function expectRevert(bytes calldata revertData) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
    function store(address target, bytes32 slot, bytes32 value) external;
}

// -----------------------------------------------------------------------------
// Transient Reentrancy Lock Fixtures: Reentrant Callbacks & Inner-Revert Cleanup
// -----------------------------------------------------------------------------

contract AdversarialPostTransitionHook is IAVAPostTransitionHook, RuleModuleIdentity {
    error HookAborted();

    AVAGovernanceKernel public immutable KERNEL;
    uint8 public mode; // 0 = clean, 1 = attempt reentrancy, 2 = attempt reentrancy then revert
    uint256 public targetStateId;
    uint256 public targetObjectId;
    bytes32 public roleKey;
    bytes32 public authorityId;
    bool public attemptedTransitionReentry;
    bool public blockedTransitionReentry;
    bool public attemptedVestReentry;
    bool public blockedVestReentry;
    bool public attemptedFormReentry;
    bool public blockedFormReentry;

    constructor(AVAGovernanceKernel kernel_) {
        KERNEL = kernel_;
    }

    function configure(uint8 mode_, uint256 stateId_, uint256 objectId_, bytes32 roleKey_, bytes32 authorityId_)
        external
    {
        mode = mode_;
        targetStateId = stateId_;
        targetObjectId = objectId_;
        roleKey = roleKey_;
        authorityId = authorityId_;
        attemptedTransitionReentry = false;
        blockedTransitionReentry = false;
        attemptedVestReentry = false;
        blockedVestReentry = false;
        attemptedFormReentry = false;
        blockedFormReentry = false;
    }

    function onRecognisedStateTransition(TransitionContext calldata) external override {
        if (mode == 0) return;

        attemptedTransitionReentry = true;
        try KERNEL.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: targetStateId,
                roleKey: roleKey,
                authorityId: authorityId,
                toStatus: AVACoreTypes.RecognisedStateStatus.Frozen,
                reasonHash: keccak256("adv.reenter.transition"),
                reasonURI: ""
            })
        ) {
            blockedTransitionReentry = false;
        } catch (bytes memory err) {
            blockedTransitionReentry = _isInvalidStateZero(err);
        }

        attemptedVestReentry = true;
        try KERNEL.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: targetStateId,
                roleKey: roleKey,
                authorityId: authorityId,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("adv.reenter.vest"),
                reasonURI: ""
            })
        ) {
            blockedVestReentry = false;
        } catch (bytes memory err) {
            blockedVestReentry = _isInvalidStateZero(err);
        }

        attemptedFormReentry = true;
        try KERNEL.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: targetObjectId,
                roleKey: roleKey,
                authorityId: authorityId,
                stage: AVACoreTypes.Stage.Attribution,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("adv.reenter.form"),
                reasonURI: ""
            })
        ) {
            blockedFormReentry = false;
        } catch (bytes memory err) {
            blockedFormReentry = _isInvalidStateZero(err);
        }

        if (mode == 2) revert HookAborted();
    }

    function _isInvalidStateZero(bytes memory err) private pure returns (bool) {
        return err.length == 36
            && keccak256(err) == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0)));
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode("adv.post.hook.v1", address(KERNEL)));
    }
}

contract HooklessFormOrderApp is IAVAApplicationModule, RuleModuleIdentity {
    error FormationPolicyFailed();
    error TransitionPolicyFailed();

    bytes32 public immutable APP_ID;
    AVAGovernanceKernel public immutable KERNEL;
    uint256 public expectedStateId;
    uint256 public expectedTransitionId;
    bool public failFormation;
    bool public failTransition;

    constructor(bytes32 appId_, AVAGovernanceKernel kernel_) {
        APP_ID = appId_;
        KERNEL = kernel_;
    }

    function configure(uint256 expectedStateId_, uint256 expectedTransitionId_, bool failFormation_, bool failTransition_)
        external
    {
        expectedStateId = expectedStateId_;
        expectedTransitionId = expectedTransitionId_;
        failFormation = failFormation_;
        failTransition = failTransition_;
    }

    function applicationId() external view returns (bytes32) {
        return APP_ID;
    }

    function validateGovernedObject(GovernedObjectContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateRecognisedStateFormation(RecognisedStateFormationContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
        require(!KERNEL.recognisedStateUseStartedByPackage(context.packageId), "formation saw useStarted=true");
        require(KERNEL.nextRecognisedStateId() == expectedStateId, "formation saw incremented nextRecognisedStateId");
        require(KERNEL.nextTransitionId() == expectedTransitionId, "formation saw incremented nextTransitionId");
        try KERNEL.getRecognisedState(expectedStateId) {
            revert("formation saw existing state");
        } catch (bytes memory err) {
            require(
                keccak256(err)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, expectedStateId)),
                "unexpected state-absent revert"
            );
        }
        if (failFormation) revert FormationPolicyFailed();
    }

    function validateRecognisedStateTransition(RecognisedStateTransitionContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
        require(KERNEL.recognisedStateUseStartedByPackage(context.packageId), "transition saw useStarted=false");
        AVAGovernanceKernel.RecognisedStateReference memory st =
            KERNEL.getRecognisedStateReference(context.recognisedStateId);
        require(st.status == AVACoreTypes.RecognisedStateStatus.Provisional, "transition did not see Provisional");
        require(st.lastTransitionId == expectedTransitionId, "transition did not see initial transition");
        if (failTransition) revert TransitionPolicyFailed();
    }

    function validateEvidence(EvidenceContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function validateDownstreamRecord(DownstreamRecordContext calldata context) external view {
        if (context.appId != APP_ID) revert AVACoreTypes.InvalidState(context.packageId);
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode("hookless.form.order.app.v1", APP_ID, address(KERNEL)));
    }
}

contract HooklessFormOrderGuard is IAVATransitionGuard, RuleModuleIdentity {
    error TransitionGuardFailed();

    bool public failGuard;

    function setFailGuard(bool failGuard_) external {
        failGuard = failGuard_;
    }

    function validateTransition(
        uint256,
        uint256,
        AVACoreTypes.RecognisedStateStatus,
        AVACoreTypes.RecognisedStateStatus,
        AVACoreTypes.TransitionKind
    ) external view {
        if (failGuard) revert TransitionGuardFailed();
    }

    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("hookless.form.order.guard.v1");
    }
}

contract AdversarialResolvedDecisionPolicy is AVARecognisedDecisionPolicy {
    error ApprovalHookReverted();

    uint8 public mode; // 0 = allow, 1 = revert mid-choose, 2 = probe spoofed callbacks while transient proof active

    constructor(AVADecisionRegistry registry_) AVARecognisedDecisionPolicy(registry_) {}

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function validateRequestAllocation(
        IAVARequestPolicy.RequestContext calldata request,
        IAVARequestPolicy.Witness[] calldata witness,
        IAVARequestPolicy.DecisionContext calldata decision
    ) external view override {
        if (mode == 1) revert ApprovalHookReverted();
        if (mode == 2) {
            AVADecisionRegistry reg = AVADecisionRegistry(DECISION_REGISTRY);
            // While ACTIVE_CHOOSE_PROOF_SLOT is live on the stack, an untrusted caller cannot call
            // validateSupportResolvedExecutionDecision directly (restricted to REQUEST_SUPPORT).
            try reg.validateSupportResolvedExecutionDecision(request, witness, decision) {
                revert("spoofed support callback unexpectedly succeeded");
            } catch (bytes memory err1) {
                require(
                    keccak256(err1)
                        == keccak256(
                            abi.encodeWithSelector(
                                AVACoreTypes.NotAuthorised.selector, address(this), AVACoreTypes.ACTION_RECORD_ALLOCATION
                            )
                        ),
                    "unexpected support callback revert"
                );
            }

            // Spoofing a mismatched actor via validateResolvedExecutionDecision must also fail even with proof live.
            IAVARequestPolicy.DecisionContext memory spoofActor = IAVARequestPolicy.DecisionContext({
                roleKey: decision.roleKey,
                authorityId: decision.authorityId,
                actor: address(0xDEAD),
                evaluatedAt: decision.evaluatedAt
            });
            try reg.validateResolvedExecutionDecision(request, witness, spoofActor) {
                revert("spoofed actor callback unexpectedly succeeded");
            } catch (bytes memory err2) {
                require(
                    keccak256(err2)
                        == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, request.requestId)),
                    "unexpected spoofed actor revert"
                );
            }
        }
        // Complete the real resolved decision check (consumes ACTIVE_CHOOSE_PROOF_SLOT fast path).
        AVADecisionRegistry(DECISION_REGISTRY).validateResolvedExecutionDecision(request, witness, decision);
    }
}

contract AdversarialEscrowToken {
    error EscrowHookRevert();

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    AVARequestAllocation public target;
    uint256 public challengeId;
    uint8 public transferFromMode; // 0 = clean, 1 = reenter fund & claim, 2 = revert
    uint8 public transferMode; // 0 = clean, 1 = reenter claim & fund, 2 = revert
    bool public fundReentryBlocked;
    bool public claimDuringFundBlocked;
    bool public claimReentryBlocked;
    bool public fundDuringClaimBlocked;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function configure(AVARequestAllocation target_, uint256 challengeId_, uint8 tfMode, uint8 tMode) external {
        target = target_;
        challengeId = challengeId_;
        transferFromMode = tfMode;
        transferMode = tMode;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (transferFromMode == 2) revert EscrowHookRevert();
        if (transferFromMode == 1) {
            transferFromMode = 0;
            (bool ok1, bytes memory err1) =
                address(target).call(abi.encodeCall(AVARequestAllocation.fundCompensation, (challengeId)));
            (bool ok2, bytes memory err2) =
                address(target).call(abi.encodeCall(AVARequestAllocation.claimCompensation, (challengeId)));
            bytes32 expected = keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0)));
            fundReentryBlocked = !ok1 && keccak256(err1) == expected;
            claimDuringFundBlocked = !ok2 && keccak256(err2) == expected;
            require(fundReentryBlocked && claimDuringFundBlocked, "escrow lock did not block transferFrom reentry");
        }
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (transferMode == 2) revert EscrowHookRevert();
        if (transferMode == 1) {
            transferMode = 0;
            (bool ok1, bytes memory err1) =
                address(target).call(abi.encodeCall(AVARequestAllocation.claimCompensation, (challengeId)));
            (bool ok2, bytes memory err2) =
                address(target).call(abi.encodeCall(AVARequestAllocation.fundCompensation, (challengeId)));
            bytes32 expected = keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0)));
            claimReentryBlocked = !ok1 && keccak256(err1) == expected;
            fundDuringClaimBlocked = !ok2 && keccak256(err2) == expected;
            require(claimReentryBlocked && fundDuringClaimBlocked, "escrow lock did not block transfer reentry");
        }
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract AdversarialCorrectionOrigin is IAVACorrectionReviewOrigin {
    error OriginApplyFailed();

    address public immutable override GOVERNANCE_KERNEL;
    AVACorrectionRegistry public immutable CORRECTIONS;
    uint8 public mode; // 0 = clean, 1 = reenter review/registerCase/recordFinding, 2 = revert
    uint256 public observedActiveReviewId;
    bool public reviewReentryBlocked;
    bool public registerCaseReentryBlocked;
    bool public recordFindingReentryBlocked;
    uint256 public targetCaseId;
    IAVACorrectionReview.CaseInput private reentryCaseInput;
    IAVACorrectionReview.ReviewInput private reentryReviewInput;
    IAVACorrectionReview.FindingFormation private reentryFindingInput;

    constructor(AVAGovernanceKernel kernel_) {
        GOVERNANCE_KERNEL = address(kernel_);
        CORRECTIONS = kernel_.CORRECTIONS();
    }

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function setReentryPayloads(
        uint256 caseId_,
        IAVACorrectionReview.CaseInput calldata caseInput_,
        IAVACorrectionReview.ReviewInput calldata reviewInput_,
        IAVACorrectionReview.FindingFormation calldata findingInput_
    ) external {
        targetCaseId = caseId_;
        reentryCaseInput = caseInput_;
        reentryReviewInput = reviewInput_;
        reentryFindingInput = findingInput_;
    }

    function accept(IAVACorrectionReview.CaseInput calldata input) external returns (uint256) {
        return CORRECTIONS.registerCase(input);
    }

    function correctionTargetVersion(uint256) external pure override returns (uint256) {
        return 1;
    }

    function applyCorrectionReview(uint256 reviewId) external override {
        observedActiveReviewId = CORRECTIONS.activeReviewId();
        require(observedActiveReviewId == reviewId, "activeReviewId mismatch during callback");

        if (mode == 2) revert OriginApplyFailed();
        if (mode == 1) {
            try CORRECTIONS.review(reentryReviewInput) {
                reviewReentryBlocked = false;
            } catch (bytes memory err1) {
                reviewReentryBlocked = keccak256(err1)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, reentryReviewInput.caseId));
            }
            try CORRECTIONS.registerCase(reentryCaseInput) {
                registerCaseReentryBlocked = false;
            } catch (bytes memory err2) {
                registerCaseReentryBlocked = keccak256(err2)
                    == keccak256(
                        abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, reentryCaseInput.originCaseId)
                    );
            }
            try CORRECTIONS.recordFinding(reentryFindingInput) {
                recordFindingReentryBlocked = false;
            } catch (bytes memory err3) {
                recordFindingReentryBlocked = keccak256(err3)
                    == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, reentryFindingInput.caseId));
            }
            require(
                reviewReentryBlocked && registerCaseReentryBlocked && recordFindingReentryBlocked,
                "activeReviewId lock failed to block reentry"
            );
        }
    }
}

contract AdversarialSplitExecutor is IAVAFencedSplitExecutor {
    error SplitEffectAborted();

    AVARequestAllocation public immutable ALLOCATION;
    bytes32 public constant CONFIG_HASH = keccak256("adv.split.executor.config.v1");
    uint8 public mode; // 0 = clean, 1 = reenter completeAttempt/reportAttempt/consumeSplit, 2 = revert
    bytes32 public responseClass;
    uint256 public secondRequestId;
    bytes32 public secondParamsHash;
    bool public completeReentryBlocked;
    bool public reportReentryBlocked;
    bool public consumeReentryBlocked;

    constructor(AVARequestAllocation allocation_) {
        ALLOCATION = allocation_;
    }

    function configure(uint8 mode_, bytes32 responseClass_, uint256 secondRequestId_, bytes32 secondParamsHash_)
        external
    {
        mode = mode_;
        responseClass = responseClass_;
        secondRequestId = secondRequestId_;
        secondParamsHash = secondParamsHash_;
    }

    function fencedSplitInterfaceVersion() external pure override returns (uint256) {
        return 1;
    }

    function fencedExecutionConfigurationHash() external pure override returns (bytes32) {
        return CONFIG_HASH;
    }

    function start(uint256 requestId, bytes32 response, bytes32 params) external returns (uint256) {
        return ALLOCATION.consumeSplit(requestId, response, params, msg.sender);
    }

    function finish(uint256 requestId, uint256 attemptId, bytes calldata data) external {
        ALLOCATION.completeAttempt(requestId, attemptId, data);
    }

    function report(uint256 requestId, uint256 attemptId, AVAExecutionLifecycle.ReportKind kind, bytes32 receipt)
        external
        returns (uint256)
    {
        return ALLOCATION.reportAttempt(requestId, attemptId, kind, receipt);
    }

    function executeFencedEffect(uint256 requestId, uint256 attemptId, bytes calldata parameters)
        external
        override
        returns (bytes32)
    {
        if (mode == 2) revert SplitEffectAborted();
        if (mode == 1) {
            mode = 0;
            bytes32 expectedLockErr = keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0)));
            (bool ok1, bytes memory err1) = address(ALLOCATION)
                .call(abi.encodeCall(AVARequestAllocation.completeAttempt, (requestId, attemptId, parameters)));
            (bool ok2, bytes memory err2) = address(ALLOCATION)
                .call(
                    abi.encodeCall(
                        AVARequestAllocation.reportAttempt,
                        (requestId, attemptId, AVAExecutionLifecycle.ReportKind.FailedNoEffect, keccak256("reenter"))
                    )
                );
            // Target an unconsumed second split request so consumeSplit reaches EXECUTION.begin and hits EXECUTING_LOCK_SLOT (InvalidState(0)),
            // rather than reverting early on FLAG_CONSUMED (InvalidState(requestId)).
            (bool ok3, bytes memory err3) = address(ALLOCATION)
                .call(
                    abi.encodeCall(
                        AVARequestAllocation.consumeSplit,
                        (secondRequestId, responseClass, secondParamsHash, address(this))
                    )
                );
            completeReentryBlocked = !ok1 && keccak256(err1) == expectedLockErr;
            reportReentryBlocked = !ok2 && keccak256(err2) == expectedLockErr;
            consumeReentryBlocked = !ok3 && keccak256(err3) == expectedLockErr;
            require(
                completeReentryBlocked && reportReentryBlocked && consumeReentryBlocked,
                "execution lifecycle lock failed to block reentry"
            );
        }
        return keccak256(abi.encode("adv.split.effect", requestId, attemptId));
    }
}

contract SimpleAtomicExecutor {
    function execute(AVARequestAllocation allocation, uint256 requestId, bytes32 response, bytes32 params) external {
        allocation.consume(requestId, response, params, msg.sender);
        allocation.complete(requestId, keccak256(abi.encode("simple.effect", requestId)));
    }
}

contract AdversarialDelegatedAccountTarget {
    error TargetHookAborted();

    AVADelegatedAccount public account;
    uint256 public mandateId;
    uint8 public mode; // 0 = clean, 1 = probe all 5 reentry vectors, 2 = probe then revert
    uint256 public cleanCalls;
    bool public execDelegatedBlocked;
    bool public execSignedBlocked;
    bool public ownerExecuteBlocked;
    bool public ownerRevokeBlocked;
    bool public ownerBumpBlocked;

    function setAccount(AVADelegatedAccount account_) external {
        account = account_;
    }

    function configure(uint8 mode_, uint256 mandateId_) external {
        mode = mode_;
        mandateId = mandateId_;
        execDelegatedBlocked = false;
        execSignedBlocked = false;
        ownerExecuteBlocked = false;
        ownerRevokeBlocked = false;
        ownerBumpBlocked = false;
    }

    function grantFromOwner(AVADelegationRegistry.MandateInput calldata inp) external returns (uint256) {
        return account.grantMandate(inp);
    }

    function bumpFromOwner() external returns (uint64) {
        return account.bumpPrincipalEpoch();
    }

    function invoke() external returns (uint256) {
        uint8 m = mode;
        if (m == 0) {
            return ++cleanCalls;
        }
        bytes32 expectedLockErr = keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0)));
        bytes memory selfCall = abi.encodeCall(this.invoke, ());

        (bool ok1, bytes memory err1) = address(account)
            .call(abi.encodeCall(account.executeDelegated, (mandateId, address(this), selfCall)));
        (bool ok2, bytes memory err2) = address(account)
            .call(
                abi.encodeCall(
                    account.executeDelegatedWithSignature,
                    (mandateId, address(this), selfCall, uint64(block.timestamp + 1 hours), keccak256("reenter"), hex"01")
                )
            );
        (bool ok3, bytes memory err3) =
            address(account).call(abi.encodeCall(account.execute, (address(this), selfCall)));
        (bool ok4, bytes memory err4) =
            address(account).call(abi.encodeCall(account.revokeMandate, (mandateId, keccak256("reenter.revoke"))));
        (bool ok5, bytes memory err5) = address(account).call(abi.encodeCall(account.bumpPrincipalEpoch, ()));

        execDelegatedBlocked = !ok1 && keccak256(err1) == expectedLockErr;
        execSignedBlocked = !ok2 && keccak256(err2) == expectedLockErr;
        ownerExecuteBlocked = !ok3 && keccak256(err3) == expectedLockErr;
        ownerRevokeBlocked = !ok4 && keccak256(err4) == expectedLockErr;
        ownerBumpBlocked = !ok5 && keccak256(err5) == expectedLockErr;

        require(
            execDelegatedBlocked && execSignedBlocked && ownerExecuteBlocked && ownerRevokeBlocked && ownerBumpBlocked,
            "DELEGATED_LOCK_SLOT failed to block reentry"
        );
        if (m == 2) revert TargetHookAborted();
        return ++cleanCalls;
    }
}

contract AdversarialRuleGovernanceProbeModule is RuleModuleIdentity {
    error BindingIdentityAborted();

    AVARecognisedRuleGovernance public immutable GOVERNOR;
    uint8 public mode; // 0 = clean, 1 = probe live transient slots and succeed, 2 = probe then revert
    bytes32 public expectedCommitment;
    uint256 public expectedProposalId;

    constructor(AVARecognisedRuleGovernance governor_) {
        GOVERNOR = governor_;
    }

    function configure(uint8 mode_, bytes32 expectedCommitment_, uint256 expectedProposalId_) external {
        mode = mode_;
        expectedCommitment = expectedCommitment_;
        expectedProposalId = expectedProposalId_;
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        uint8 m = mode;
        if (m != 0) {
            // Even while all 3 governance transient slots are live inside supersedeRulePackage,
            // non-registry callers MUST be rejected with NotAuthorised(this, ACTION_REVISE_RULE).
            try GOVERNOR.validateRuleRevision(expectedCommitment) {
                revert("non-registry validateRuleRevision unexpectedly succeeded");
            } catch (bytes memory err) {
                require(
                    keccak256(err)
                        == keccak256(
                            abi.encodeWithSelector(
                                AVACoreTypes.NotAuthorised.selector, address(this), GOVERNOR.ACTION_REVISE_RULE()
                            )
                        ),
                    "unexpected validateRuleRevision revert"
                );
            }
            if (m == 2) revert BindingIdentityAborted();
        }
        return keccak256(abi.encode("adv.rulegov.probe.v1", address(GOVERNOR)));
    }
}

contract AdversarialChallengeLifecycleHook is IAVAPostTransitionHook, RuleModuleIdentity {
    error ChallengeHookAborted();

    AVAChallengeExtension public immutable CHALLENGES;
    uint8 public mode; // 0 = clean, 1 = attempt reentry and pass, 2 = attempt reentry then revert
    uint256 public targetChallengeId;
    bytes32 public roleKey;
    bytes32 public authorityId;
    bool public screenReentryBlocked;
    bool public closeReentryBlocked;
    bool public fileReentryBlocked;

    constructor(AVAChallengeExtension challenges_) {
        CHALLENGES = challenges_;
    }

    function configure(uint8 mode_, uint256 challengeId_, bytes32 roleKey_, bytes32 authorityId_) external {
        mode = mode_;
        targetChallengeId = challengeId_;
        roleKey = roleKey_;
        authorityId = authorityId_;
        screenReentryBlocked = false;
        closeReentryBlocked = false;
        fileReentryBlocked = false;
    }

    function onRecognisedStateTransition(TransitionContext calldata) external override {
        uint8 m = mode;
        if (m == 0) return;

        bytes32 expectedLockErr = keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0)));
        (bool ok1, bytes memory err1) = address(CHALLENGES)
            .call(abi.encodeCall(AVAChallengeExtension.screenChallenge, (targetChallengeId, roleKey, authorityId)));
        (bool ok2, bytes memory err2) = address(CHALLENGES)
            .call(
                abi.encodeCall(
                    AVAChallengeExtension.closeChallenge,
                    (targetChallengeId, roleKey, authorityId, keccak256("reenter.close"), "")
                )
            );
        AVAChallengeExtension.ChallengeFilingInput memory dummyFile;
        (bool ok3, bytes memory err3) =
            address(CHALLENGES).call(abi.encodeCall(AVAChallengeExtension.fileChallenge, (dummyFile)));

        screenReentryBlocked = !ok1 && keccak256(err1) == expectedLockErr;
        closeReentryBlocked = !ok2 && keccak256(err2) == expectedLockErr;
        fileReentryBlocked = !ok3 && keccak256(err3) == expectedLockErr;

        require(
            screenReentryBlocked && closeReentryBlocked && fileReentryBlocked,
            "LIFECYCLE_LOCK_SLOT failed to block reentry"
        );
        if (m == 2) revert ChallengeHookAborted();
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode("adv.challenge.hook.v1", address(CHALLENGES)));
    }
}

contract AdversarialKeeperGatewayHook is IAVAPostTransitionHook, RuleModuleIdentity {
    error KeeperHookAborted();

    AVAKeeperGateway public immutable GATEWAY;
    uint8 public mode; // 0 = clean, 1 = attempt reentry and pass, 2 = attempt reentry then revert
    uint256 public secondStateId;
    bytes32 public secondCommit;
    bool public singleReentryBlocked;
    bool public batchReentryBlocked;

    constructor(AVAKeeperGateway gateway_) {
        GATEWAY = gateway_;
    }

    function configure(uint8 mode_, uint256 secondStateId_, bytes32 secondCommit_) external {
        mode = mode_;
        secondStateId = secondStateId_;
        secondCommit = secondCommit_;
        singleReentryBlocked = false;
        batchReentryBlocked = false;
    }

    function onRecognisedStateTransition(TransitionContext calldata) external override {
        uint8 m = mode;
        if (m == 0) return;

        bytes32 expectedLockErr = keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0)));
        (bool ok1, bytes memory err1) = address(GATEWAY)
            .call(
                abi.encodeCall(
                    AVAKeeperGateway.triggerTimeoutTransition,
                    (secondStateId, secondCommit, keccak256("reenter.keeper.single"))
                )
            );
        uint256[] memory ids = new uint256[](1);
        ids[0] = secondStateId;
        bytes32[] memory commits = new bytes32[](1);
        commits[0] = secondCommit;
        (bool ok2, bytes memory err2) = address(GATEWAY)
            .call(
                abi.encodeCall(
                    AVAKeeperGateway.triggerTimeoutTransitionsBatch,
                    (ids, commits, keccak256("reenter.keeper.batch"))
                )
            );

        singleReentryBlocked = !ok1 && keccak256(err1) == expectedLockErr;
        batchReentryBlocked = !ok2 && keccak256(err2) == expectedLockErr;
        require(singleReentryBlocked && batchReentryBlocked, "EXECUTION_LOCK_SLOT failed to block reentry");
        if (m == 2) revert KeeperHookAborted();
    }

    function _moduleConfigurationHash() internal view override returns (bytes32) {
        return keccak256(abi.encode("adv.keeper.hook.v1", address(GATEWAY)));
    }
}

// -----------------------------------------------------------------------------
// ERC-1271 Fixture: Malicious Contract Wallet
// -----------------------------------------------------------------------------

contract AdversarialERC1271Wallet {
    uint8 public constant MODE_VALID = 0;
    uint8 public constant MODE_EMPTY_REVERT = 1;
    uint8 public constant MODE_OOG = 2;
    uint8 public constant MODE_WRONG_MAGIC = 3;
    uint8 public constant MODE_SHORT_RETURN = 4;
    uint8 public constant MODE_OVERSIZED_WRONG_MAGIC = 5;
    uint8 public constant MODE_REENTRANT_CALL = 6;
    uint8 public constant MODE_REENTRANT_SSTORE = 7;

    uint8 public mode;
    mapping(bytes32 => bool) public approved;
    address public reentryTarget;
    bytes public reentryCalldata;
    uint256 public dummyState;

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function approve(bytes32 digest) external {
        approved[digest] = true;
    }

    function setReentry(address target_, bytes calldata data_) external {
        reentryTarget = target_;
        reentryCalldata = data_;
    }

    function isValidSignature(bytes32 hash, bytes memory) external returns (bytes4) {
        uint8 m = mode;
        if (m == MODE_VALID) {
            return approved[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
        }
        if (m == MODE_EMPTY_REVERT) {
            assembly {
                revert(0, 0)
            }
        }
        if (m == MODE_OOG) {
            // Consumes all forwarded 63/64 gas and fails with empty returndata.
            assembly {
                invalid()
            }
        }
        if (m == MODE_WRONG_MAGIC) {
            return bytes4(0xdeadbeef);
        }
        if (m == MODE_SHORT_RETURN) {
            // Return only 4 bytes (< 32 bytes required by SignatureChecker).
            bytes4 magic = IERC1271.isValidSignature.selector;
            assembly {
                mstore(0x00, magic)
                return(0x00, 0x04)
            }
        }
        if (m == MODE_OVERSIZED_WRONG_MAGIC) {
            // Return 64 KiB starting with a wrong magic word.
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0xdeadbeef))
                return(ptr, 0x10000)
            }
        }
        if (m == MODE_REENTRANT_CALL) {
            // SignatureChecker uses staticcall; any state-mutating call back into the target MUST fail.
            address tgt = reentryTarget;
            bytes memory data = reentryCalldata;
            require(tgt != address(0) && data.length >= 4, "reentry payload not configured");
            bool ok;
            assembly {
                ok := call(gas(), tgt, 0, add(data, 0x20), mload(data), 0, 0)
            }
            // If staticcall somehow allowed state mutation (impossible on EVM), signal success; otherwise fail closed.
            if (ok) return IERC1271.isValidSignature.selector;
            return bytes4(0xffffffff);
        }
        if (m == MODE_REENTRANT_SSTORE) {
            // Direct SSTORE inside staticcall triggers StaticCallStateChange revert -> SignatureChecker returns false.
            assembly {
                sstore(dummyState.slot, 1)
            }
            return IERC1271.isValidSignature.selector;
        }
        return bytes4(0xffffffff);
    }

    /// @notice Executes the configured reentry payload outside staticcall to prove the call itself is valid.
    function executeConfiguredReentry() external returns (bool ok) {
        (ok,) = reentryTarget.call(reentryCalldata);
    }
}

// -----------------------------------------------------------------------------
// Liveness Probe Fixture: OOG / Empty-Revert Challenge Extension Probe
// -----------------------------------------------------------------------------

contract AdversarialChallengeProbe is IAVATransitionRuleModule, RuleModuleIdentity {
    error ProbeFailed(uint256 recognisedStateId);

    uint8 public constant MODE_OPEN = 0;
    uint8 public constant MODE_CLEAR = 1;
    uint8 public constant MODE_EMPTY_REVERT = 2;
    uint8 public constant MODE_OOG = 3;
    uint8 public constant MODE_CUSTOM_REVERT = 4;

    uint8 public mode;

    function setMode(uint8 mode_) external {
        mode = mode_;
    }

    function validateTransition(IAVAApplicationModule.RecognisedStateTransitionContext calldata)
        external
        pure
        override
    {}

    function openChallengeCountByRecognisedState(uint256 recognisedStateId) external view returns (uint256) {
        uint8 m = mode;
        if (m == MODE_OPEN) return 1;
        if (m == MODE_CLEAR) return 0;
        if (m == MODE_EMPTY_REVERT) {
            assembly {
                revert(0, 0)
            }
        }
        if (m == MODE_OOG) {
            assembly {
                invalid()
            }
        }
        revert ProbeFailed(recognisedStateId);
    }

    function _moduleConfigurationHash() internal pure override returns (bytes32) {
        return keccak256("adv.challenge.probe.v1");
    }
}

contract EvidencePolicyUseHarness {
    function checkAvailable(
        address policy,
        bytes32 appId,
        bytes32 workflowKey,
        uint256 packageId,
        bytes32 subjectId,
        uint256 evidenceId,
        bytes32 evidenceTypeHash,
        uint256 disclosurePolicyId
    ) external view returns (bool) {
        bytes memory callBuf = AVAEvidenceUseHelper.initEvidenceUseCallBuf();
        return AVAEvidenceUseHelper.isEvidencePolicyAvailable(
            policy,
            callBuf,
            appId,
            workflowKey,
            packageId,
            subjectId,
            evidenceId,
            evidenceTypeHash,
            disclosurePolicyId
        );
    }
}

// -----------------------------------------------------------------------------
// Main Adversarial Security Test Suite (100% Deterministic)
// -----------------------------------------------------------------------------

contract SecurityHardeningAdversarialTest is RequestAllocationFixture {
    AdvVm private constant vm = AdvVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant APP = keccak256("ava.sec.adv.app.v1");
    bytes32 private constant OBJECT_TYPE = keccak256("ava.sec.adv.object.v1");
    bytes32 private constant EVIDENCE_TYPE = keccak256("ava.sec.adv.evidence.v1");
    bytes32 private constant RESPONSE = keccak256("ava.sec.adv.response.v1");
    bytes32 private constant PARAMS = keccak256("ava.sec.adv.params.v1");
    bytes32 private constant BURDEN = keccak256("ava.sec.adv.burden.v1");

    bytes32 private constant ROLE_REVIEWER = keccak256("ava.sec.adv.role.reviewer.v1");
    bytes32 private constant ROLE_CHALLENGER = keccak256("ava.sec.adv.role.challenger.v1");
    bytes32 private constant ROLE_RESOLVER = keccak256("ava.sec.adv.role.resolver.v1");
    bytes32 private constant ROLE_BRIDGE = keccak256("ava.sec.adv.role.bridge.v1");
    bytes32 private constant ROLE_ANCHOR = keccak256("ava.sec.adv.role.anchor.v1");
    bytes32 private constant ROLE_WALLET = keccak256("ava.sec.adv.role.wallet.v1");

    bytes32 private constant ACTION_STAY = keccak256("ava.sec.adv.action.stay.v1");
    bytes32 private constant ACTION_AUTHORISE_BATCH = keccak256("ava.sec.adv.action.authorise.v1");

    address private constant REVIEWER_ACTOR = address(0xA701);
    address private constant CHALLENGER_ACTOR = address(0xA702);
    address private constant RESOLVER_ACTOR = address(0xA703);
    address private constant ANCHOR_ACTOR = address(0xA704);
    address private constant RELAYER = address(0xA705);
    address private constant RECIPIENT = address(0xA706);
    address private constant KEEPER = address(0xA707);

    PermissiveApplicationModule private appMod;

    function setUp() public {
        vm.warp(1_700_000_000);
        appMod = new PermissiveApplicationModule(APP);
        _setUpRequestAllocation(APP, appMod, OBJECT_TYPE);

        identityRegistry.assignSubject(REVIEWER_ACTOR, APP, ROLE_REVIEWER, _authority(ROLE_REVIEWER), "sec:reviewer");
        identityRegistry.assignSubject(
            CHALLENGER_ACTOR, APP, ROLE_CHALLENGER, _authority(ROLE_CHALLENGER), "sec:challenger"
        );
        identityRegistry.assignSubject(RESOLVER_ACTOR, APP, ROLE_RESOLVER, _authority(ROLE_RESOLVER), "sec:resolver");
        identityRegistry.assignSubject(ANCHOR_ACTOR, APP, ROLE_ANCHOR, _authority(ROLE_ANCHOR), "sec:anchor");

        authorityMatrix.setPermission(APP, ROLE_REVIEWER, AVACoreTypes.ACTION_REVIEW_CORRECTION, true);
        authorityMatrix.setPermission(APP, ROLE_CHALLENGER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_CHALLENGER, AVARequestCorrectionActions.FILE, true);
        authorityMatrix.setPermission(APP, ROLE_RESOLVER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_RESOLVER, AVARequestCorrectionActions.RESOLVE, true);
        authorityMatrix.setPermission(APP, ROLE_RESOLVER, AVARequestCorrectionActions.AUTHORISE_REMEDY, true);
        authorityMatrix.setPermission(APP, ROLE_RESOLVER, ACTION_STAY, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, requestAllocation.ACTION_AUTHORISE_RECOVERY(), true);
        authorityMatrix.setPermission(APP, ROLE_WALLET, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(APP, ROLE_WALLET, ACTION_AUTHORISE_BATCH, true);
    }

    // =========================================================================
    // Transient Reentrancy Locks & Inner-Revert Cleanup
    // =========================================================================

    function testKernelTransientLockBlocksReentrantHookAndCleansUpAfterInnerRevert() public {
        uint256 hookPkgId = _supersedeWithBindings(2, _coreBindings(appMod));
        AdversarialPostTransitionHook hook = new AdversarialPostTransitionHook(kernel);
        kernel.bindPostTransitionHook(hookPkgId, address(hook));

        // Grant the hook itself verifier permissions so any reentrancy block is strictly due to the transient lock.
        bytes32 hookSubject = keccak256("sec.hook.subject");
        identityRegistry.assignSubject(address(hook), APP, ROLE_VERIFIER, hookSubject, "sec:hook");

        uint256 evId = _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, hookPkgId, keccak256("sec.hook.ev1"));
        uint256 objId = _registerObjectForPackage(hookPkgId, evId, keccak256("sec.hook.obj1"));

        vm.prank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("sec.hook.form"),
                reasonURI: ""
            })
        );

        // Mode 2: hook attempts 3 reentrant Kernel calls (all blocked by transient lock) and then reverts outer call.
        hook.configure(2, stateId, objId, ROLE_VERIFIER, hookSubject);
        vm.prank(VERIFIER_ACTOR);
        try kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable))
        {
            revert("expected HookAborted");
        } catch (bytes memory err) {
            require(
                keccak256(err) == keccak256(abi.encodeWithSelector(AdversarialPostTransitionHook.HookAborted.selector)),
                "unexpected hook revert"
            );
        }
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Provisional,
            "state must roll back on hook revert"
        );

        // Mode 1 in the SAME transaction: proves transient lock cleaned up after inner revert AND blocks all 3 reentries.
        hook.configure(1, stateId, objId, ROLE_VERIFIER, hookSubject);
        vm.prank(VERIFIER_ACTOR);
        uint256 trId = kernel.transitionRecognisedState(
            _transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable)
        );
        require(trId != 0, "post-revert transition must succeed");
        require(
            hook.attemptedTransitionReentry() && hook.blockedTransitionReentry(),
            "reentrant transitionRecognisedState must revert InvalidState(0)"
        );
        require(
            hook.attemptedVestReentry() && hook.blockedVestReentry(),
            "reentrant vestRecognisedState must revert InvalidState(0)"
        );
        require(
            hook.attemptedFormReentry() && hook.blockedFormReentry(),
            "reentrant formRecognisedState must revert InvalidState(0)"
        );

        // Clean mode 0 follow-up vest in the same transaction confirms transient lock cleared on normal return.
        hook.configure(0, stateId, objId, ROLE_VERIFIER, hookSubject);
        vm.prank(VERIFIER_ACTOR);
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        require(
            kernel.getRecognisedStateReference(stateId).status == AVACoreTypes.RecognisedStateStatus.Vested,
            "clean follow-up vest must succeed"
        );
    }

    function testDecisionRegistryTransientChooseProofBlocksSpoofAndCleansUpAfterInnerRevert() public {
        AVADecisionRegistry decReg = new AVADecisionRegistry(kernel, requestAllocation);
        AdversarialResolvedDecisionPolicy resolvedPolicy = new AdversarialResolvedDecisionPolicy(decReg);
        SimpleAtomicExecutor exec = new SimpleAtomicExecutor();

        bytes32 optKey = keccak256("sec.dec.opt.substantive");
        IAVADecisionPolicy.Option[] memory opts = new IAVADecisionPolicy.Option[](1);
        opts[0] = IAVADecisionPolicy.Option({
            key: optKey,
            kind: IAVADecisionPolicy.Kind.Substantive,
            actionKey: AVACoreTypes.ACTION_RECORD_ALLOCATION,
            parametersHash: PARAMS,
            notBefore: 0,
            conditionsHash: bytes32(0)
        });
        AVAFiniteDecisionPolicy decPolicy = new AVAFiniteDecisionPolicy(APP, REQUEST_WORKFLOW, opts);

        AVACoreRulePackageRegistry.ModuleBinding[] memory base = _coreBindings(appMod);
        AVACoreRulePackageRegistry.ModuleBinding[] memory ext =
            new AVACoreRulePackageRegistry.ModuleBinding[](base.length + 1);
        for (uint256 i; i < base.length; ++i) {
            ext[i] = base[i];
        }
        ext[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(resolvedPolicy));
        ext[base.length] = _coreBinding(AVACapabilityKeys.DECISION_SET, address(decPolicy));
        uint256 decPkgId = _supersedeWithBindings(2, ext);

        authorityMatrix.setPermission(APP, ROLE_SOURCE, decReg.ACTION_OPEN_REQUEST(), true);
        authorityMatrix.setPermission(APP, ROLE_ALLOCATOR, decReg.ACTION_OPEN_REQUEST(), true);

        // Create support state under decPkgId with scoped metadataHash matching reqHash/RESPONSE/BURDEN.
        bytes32 reqHash = keccak256("sec.dec.req.hash");
        IAVARequestPolicy.RecognitionScope memory scope = IAVARequestPolicy.RecognitionScope(reqHash, RESPONSE, BURDEN);
        uint256 evId = _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, decPkgId, keccak256("sec.dec.ev"));
        uint256 objId = _registerObjectForPackageWithMeta(
            decPkgId, evId, keccak256("sec.dec.obj"), requestAllocation.recognitionScopeHash(scope)
        );
        uint256 stateId = _vestObject(objId);
        uint256 stateTr = kernel.getRecognisedStateReference(stateId).lastTransitionId;

        uint64 validUntil = uint64(block.timestamp + 1 days);
        IAVARequestPolicy.WitnessInput[] memory pool = new IAVARequestPolicy.WitnessInput[](1);
        pool[0] = IAVARequestPolicy.WitnessInput({recognisedStateId: stateId, transitionId: stateTr, scope: scope});

        vm.prank(SOURCE_ACTOR);
        uint256 atomicReqId = decReg.openRequest(
            IAVADecisionPolicy.Request({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: decPkgId,
                requestHash: reqHash,
                executor: address(exec),
                responseClass: RESPONSE,
                burdenHash: BURDEN,
                validUntil: validUntil
            }),
            pool,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );

        vm.prank(SOURCE_ACTOR);
        uint256 execReqId = requestAllocation.createDecisionRequest(
            atomicReqId,
            AVARequestAllocation.RequestInput({
                recognisedStateId: stateId,
                executor: address(exec),
                responseClass: RESPONSE,
                parametersHash: PARAMS,
                burdenHash: BURDEN,
                validUntil: validUntil
            }),
            pool,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE)
        );

        // Mode 1: resolvedPolicy reverts inside approveFromDecision AFTER choose tstores ACTIVE_CHOOSE_PROOF_SLOT.
        resolvedPolicy.setMode(1);
        vm.prank(ALLOCATOR_ACTOR);
        try decReg.choose(atomicReqId, optKey, execReqId, 0, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR), keccak256("r1"))
        {
            revert("expected ApprovalHookReverted");
        } catch (bytes memory err) {
            require(
                keccak256(err)
                    == keccak256(abi.encodeWithSelector(AdversarialResolvedDecisionPolicy.ApprovalHookReverted.selector)),
                "unexpected approval revert"
            );
        }
        require(decReg.getRequest(atomicReqId).lastDecisionId == 0, "choose state must roll back");
        require(requestAllocation.getRequest(execReqId).approvedAt == 0, "approval must roll back");

        // Mode 2 in the SAME tx: transient slots rolled back cleanly; during live choose, spoofed callbacks fail,
        // and the legitimate choose + approveFromDecision completes cleanly.
        resolvedPolicy.setMode(2);
        vm.prank(ALLOCATOR_ACTOR);
        uint256 decId =
            decReg.choose(atomicReqId, optKey, execReqId, 0, ROLE_ALLOCATOR, _authority(ROLE_ALLOCATOR), keccak256("r2"));
        require(decId == 1, "clean choose after inner revert must succeed");
        require(requestAllocation.getRequest(execReqId).approvedAt != 0, "execution request must be approved");
    }

    function testRequestAllocationEscrowLockBlocksReentrantErc20AndCleansUpAfterInnerRevert() public {
        SimpleAtomicExecutor exec = new SimpleAtomicExecutor();
        uint64 validUntil = uint64(block.timestamp + 1 days);
        uint256 stateId = _createRequestState(address(exec), RESPONSE, PARAMS, BURDEN, validUntil);
        uint256 reqId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(exec), RESPONSE, PARAMS, BURDEN, validUntil)
        );
        _approveRequest(reqId);
        exec.execute(requestAllocation, reqId, RESPONSE, PARAMS);

        uint256 filingEv =
            _registerEvidenceForPackage(CHALLENGER_ACTOR, ROLE_CHALLENGER, requestPackageId, keccak256("sec.esc.file"));
        vm.prank(CHALLENGER_ACTOR);
        uint256 chalId = requestAllocation.fileRequestChallenge(
            reqId,
            AVARequestAllocation.ChallengeTarget.Effect,
            filingEv,
            ROLE_CHALLENGER,
            _authority(ROLE_CHALLENGER),
            keccak256("sec.esc.reason")
        );

        AdversarialEscrowToken token = new AdversarialEscrowToken();
        uint256 amount = 500;
        token.mint(address(this), amount);
        token.approve(address(requestAllocation), amount);

        uint256 decEv =
            _registerEvidenceForPackage(RESOLVER_ACTOR, ROLE_RESOLVER, requestPackageId, keccak256("sec.esc.dec"));
        vm.prank(RESOLVER_ACTOR);
        requestAllocation.resolveRequestChallenge(
            AVARequestAllocation.ResolutionInput({
                challengeId: chalId,
                expectedPreviousResolutionId: 0,
                roleKey: ROLE_RESOLVER,
                authorityId: _authority(ROLE_RESOLVER),
                decisionEvidenceId: decEv,
                outcome: AVARequestAllocation.ResolutionOutcome.Compensate,
                reasonHash: keccak256("sec.esc.comp"),
                remedy: AVARequestAllocation.RemedyTerms(address(token), RECIPIENT, amount),
                finding: _findingInput(true)
            })
        );

        // 1. Inner revert during fundCompensation must clean up ESCROW_LOCK_SLOT.
        // AVARequestCompensation._transferAsset normalizes low-level token reverts into InvalidState(0).
        token.configure(requestAllocation, chalId, 2, 0);
        try requestAllocation.fundCompensation(chalId) {
            revert("expected InvalidState(0) on fund");
        } catch (bytes memory err) {
            require(
                keccak256(err) == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0))),
                "unexpected fund revert"
            );
        }

        // 2. Same tx: reentrant fundCompensation (attempts fund & claim reentry) -> both blocked, outer fund succeeds.
        token.configure(requestAllocation, chalId, 1, 0);
        requestAllocation.fundCompensation(chalId);
        require(token.fundReentryBlocked() && token.claimDuringFundBlocked(), "fund reentry checks failed");
        require(token.balanceOf(address(requestAllocation)) == amount, "escrow balance mismatch");

        // 3. Inner revert during claimCompensation must clean up ESCROW_LOCK_SLOT.
        token.configure(requestAllocation, chalId, 0, 2);
        vm.prank(RECIPIENT);
        try requestAllocation.claimCompensation(chalId) {
            revert("expected InvalidState(0) on claim");
        } catch (bytes memory err) {
            require(
                keccak256(err) == keccak256(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(0))),
                "unexpected claim revert"
            );
        }

        // 4. Same tx: reentrant claimCompensation (attempts claim & fund reentry) -> both blocked, outer claim pays once.
        token.configure(requestAllocation, chalId, 0, 1);
        vm.prank(RECIPIENT);
        requestAllocation.claimCompensation(chalId);
        require(token.claimReentryBlocked() && token.fundDuringClaimBlocked(), "claim reentry checks failed");
        require(token.balanceOf(RECIPIENT) == amount && token.balanceOf(address(requestAllocation)) == 0, "payout mismatch");
    }

    function testCorrectionRegistryTransientReviewLockBlocksReentryAndCleansUpAfterInnerRevert() public {
        AVACorrectionRegistry corrections = kernel.CORRECTIONS();
        AdversarialCorrectionOrigin origin = new AdversarialCorrectionOrigin(kernel);
        corrections.bindRequestOrigin(APP, address(origin));

        uint256 filingEv =
            _registerEvidenceForPackage(CHALLENGER_ACTOR, ROLE_CHALLENGER, requestPackageId, keccak256("sec.corr.file"));

        IAVACorrectionReview.CaseInput memory caseIn = IAVACorrectionReview.CaseInput({
            kind: IAVACorrectionReview.TargetKind.Allocation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            targetPackageId: requestPackageId,
            sourceStateId: 0,
            originCaseId: 1,
            targetId: 1,
            originalTargetVersion: 1,
            filingEvidenceId: filingEv,
            challengerSubjectId: _authority(ROLE_CHALLENGER),
            originalActor: ALLOCATOR_ACTOR,
            challenger: CHALLENGER_ACTOR,
            affectedActor: SOURCE_ACTOR
        });
        uint256 caseId = origin.accept(caseIn);

        vm.prank(REVIEWER_ACTOR);
        uint256 reviewEv = evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_REVIEWER,
                subjectId: _authority(ROLE_REVIEWER),
                commitment: keccak256("sec.corr.review.ev"),
                evidenceTypeHash: EVIDENCE_TYPE,
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_REVIEWER),
                uri: "sec:review-ev"
            }),
            corrections,
            caseId
        );

        IAVACorrectionReview.ReviewInput memory revIn = IAVACorrectionReview.ReviewInput({
            caseId: caseId,
            expectedTargetVersion: 1,
            outcome: IAVACorrectionReview.Outcome.Affirmed,
            evidenceId: reviewEv,
            roleKey: ROLE_REVIEWER,
            authorityId: _authority(ROLE_REVIEWER),
            reasonHash: keccak256("sec.corr.affirm"),
            asset: address(0),
            recipient: address(0),
            amount: 0,
            finding: _findingInput(true)
        });

        IAVACorrectionReview.CaseInput memory caseIn2 = caseIn;
        caseIn2.originCaseId = 2;
        IAVACorrectionReview.FindingFormation memory findIn = IAVACorrectionReview.FindingFormation({
            caseId: caseId,
            targetVersion: 1,
            evidenceId: filingEv,
            roleKey: ROLE_RESOLVER,
            authorityId: _authority(ROLE_RESOLVER),
            verifier: RESOLVER_ACTOR,
            substantive: true,
            finding: _findingInput(true)
        });
        origin.setReentryPayloads(caseId, caseIn2, revIn, findIn);

        // Mode 2: origin reverts mid-review -> ACTIVE_REVIEW_ID_SLOT MUST roll back to 0.
        origin.setMode(2);
        vm.prank(REVIEWER_ACTOR);
        try corrections.review(revIn) {
            revert("expected OriginApplyFailed");
        } catch (bytes memory err) {
            require(
                keccak256(err)
                    == keccak256(abi.encodeWithSelector(AdversarialCorrectionOrigin.OriginApplyFailed.selector)),
                "unexpected origin revert"
            );
        }
        require(corrections.activeReviewId() == 0, "activeReviewId must clean up on inner revert");

        // Mode 1 in the SAME tx: review succeeds while blocking reentrant review, registerCase, and recordFinding.
        origin.setMode(1);
        vm.prank(REVIEWER_ACTOR);
        uint256 reviewId = corrections.review(revIn);
        require(reviewId == 1 && origin.observedActiveReviewId() == 1, "reviewId mismatch");
        require(
            origin.reviewReentryBlocked() && origin.registerCaseReentryBlocked() && origin.recordFindingReentryBlocked(),
            "correction lock failed to block reentry"
        );
        require(corrections.activeReviewId() == 0, "activeReviewId must be 0 after return");
    }

    function testExecutionLifecycleTransientLockBlocksReentrantExecutorAndCleansUpAfterInnerRevert() public {
        AdversarialSplitExecutor exec = new AdversarialSplitExecutor(requestAllocation);
        bytes memory paramBytes = abi.encode(uint256(77));
        bytes32 paramHash = keccak256(paramBytes);
        uint64 validUntil = uint64(block.timestamp + 1 days);
        uint256 stateId = _createRequestState(address(exec), RESPONSE, paramHash, BURDEN, validUntil);
        uint256 reqId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(exec), RESPONSE, paramHash, BURDEN, validUntil)
        );
        bytes32 cfgHash = exec.CONFIG_HASH();
        vm.prank(SOURCE_ACTOR);
        requestAllocation.declareSplitMode(reqId, cfgHash);
        _approveRequest(reqId);

        // Prepare a second approved, unconsumed split request so reentrant consumeSplit genuinely reaches
        // AVAExecutionLifecycle.begin and hits EXECUTING_LOCK_SLOT (InvalidState(0)).
        bytes memory paramBytes2 = abi.encode(uint256(88));
        bytes32 paramHash2 = keccak256(paramBytes2);
        uint256 stateId2 = _createRequestState(address(exec), RESPONSE, paramHash2, BURDEN, validUntil);
        uint256 reqId2 = _createRequest(
            AVARequestAllocation.RequestInput(stateId2, address(exec), RESPONSE, paramHash2, BURDEN, validUntil)
        );
        vm.prank(SOURCE_ACTOR);
        requestAllocation.declareSplitMode(reqId2, cfgHash);
        _approveRequest(reqId2);

        uint256 attemptId = exec.start(reqId, RESPONSE, paramHash);

        // Mode 2: executeFencedEffect reverts -> EXECUTING_LOCK_SLOT must roll back cleanly.
        exec.configure(2, RESPONSE, reqId2, paramHash2);
        try exec.finish(reqId, attemptId, paramBytes) {
            revert("expected SplitEffectAborted");
        } catch (bytes memory err) {
            require(
                keccak256(err)
                    == keccak256(abi.encodeWithSelector(AdversarialSplitExecutor.SplitEffectAborted.selector)),
                "unexpected split revert"
            );
        }

        // Mode 1 in the SAME tx: reentrant completeAttempt, reportAttempt, and consumeSplit(reqId2) all revert
        // InvalidState(0) from EXECUTING_LOCK_SLOT, while outer completion succeeds and clears EXECUTING_LOCK_SLOT.
        exec.configure(1, RESPONSE, reqId2, paramHash2);
        exec.finish(reqId, attemptId, paramBytes);
        require(
            exec.completeReentryBlocked() && exec.reportReentryBlocked() && exec.consumeReentryBlocked(),
            "execution lifecycle lock failed"
        );
        require(requestAllocation.getRequest(reqId).completed, "request must be completed");

        // Post-completion consumeSplit(reqId2) and reportAttempt in the same tx verify EXECUTING_LOCK_SLOT is unlocked
        // and prove reqId2 was genuinely consumable once the transient lock cleared.
        uint256 attemptId2 = exec.start(reqId2, RESPONSE, paramHash2);
        require(attemptId2 != 0, "second split request must be consumable once lock clears");
        uint256 postRepId = exec.report(
            reqId, attemptId, AVAExecutionLifecycle.ReportKind.ContradictoryEffect, keccak256("sec.post.report")
        );
        require(postRepId != 0, "post-completion report must see unlocked transient slot");
    }

    function testDelegatedAccountTransientLockBlocksAllReentryAndCleansUpAfterInnerRevert() public {
        AVADelegationRegistry reg = new AVADelegationRegistry(kernel);
        AdversarialDelegatedAccountTarget smartOwner = new AdversarialDelegatedAccountTarget();
        AVADelegatedAccount acc = new AVADelegatedAccount(address(smartOwner), reg);
        smartOwner.setAccount(acc);

        bytes32 accSubj = keccak256("sec.del.lock.subj");
        bytes32 customAction = keccak256("sec.del.lock.action");
        identityRegistry.assignSubject(address(acc), APP, ROLE_WALLET, accSubj, "sec:del-lock");
        authorityMatrix.setPermission(APP, ROLE_WALLET, customAction, true);

        uint256 delegatePk = 0xD00D01;
        address delegateAddr = vm.addr(delegatePk);
        bytes4 invokeSel = AdversarialDelegatedAccountTarget.invoke.selector;
        bytes memory invokeCall = abi.encodeCall(AdversarialDelegatedAccountTarget.invoke, ());

        reg.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_WALLET,
                actionKey: customAction,
                target: address(smartOwner),
                selector: invokeSel,
                allowL1: false,
                allowL2: true,
                maxDuration: 2 hours,
                maxUsesCap: 10,
                enabled: true
            })
        );

        uint64 nowTs = uint64(block.timestamp);
        uint256 mId = smartOwner.grantFromOwner(
            AVADelegationRegistry.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_WALLET,
                actionKey: customAction,
                principalSubjectId: accSubj,
                delegate: delegateAddr,
                target: address(smartOwner),
                selector: invokeSel,
                scopeHash: bytes32(0),
                exactCallHash: keccak256(invokeCall),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 1 hours,
                maxUses: 5,
                allowOffchainReceipts: false
            })
        );

        // Mode 2: target probes all 5 reentry vectors (blocked with InvalidState(0)) then reverts -> lock cleans up.
        smartOwner.configure(2, mId);
        vm.prank(delegateAddr);
        vm.expectRevert(abi.encodeWithSelector(AdversarialDelegatedAccountTarget.TargetHookAborted.selector));
        acc.executeDelegated(mId, address(smartOwner), invokeCall);

        // Mode 1 via executeDelegated in the SAME tx: proves lock cleaned up and blocks all 5 reentry vectors.
        smartOwner.configure(1, mId);
        vm.prank(delegateAddr);
        acc.executeDelegated(mId, address(smartOwner), invokeCall);
        require(
            smartOwner.execDelegatedBlocked() && smartOwner.execSignedBlocked() && smartOwner.ownerExecuteBlocked()
                && smartOwner.ownerRevokeBlocked() && smartOwner.ownerBumpBlocked(),
            "executeDelegated lock assertions failed"
        );

        // Mode 2 then Mode 1 via executeDelegatedWithSignature in the SAME tx.
        uint64 sigDeadline = nowTs + 30 minutes;
        bytes32 nonce1 = keccak256("sec.del.lock.n1");
        bytes32 d1 = reg.delegatedExecutionDigest(
            address(acc), mId, address(smartOwner), keccak256(invokeCall), sigDeadline, nonce1
        );
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(delegatePk, d1);
        bytes memory sig1 = abi.encodePacked(r1, s1, v1);

        smartOwner.configure(2, mId);
        vm.prank(RELAYER);
        vm.expectRevert(abi.encodeWithSelector(AdversarialDelegatedAccountTarget.TargetHookAborted.selector));
        acc.executeDelegatedWithSignature(mId, address(smartOwner), invokeCall, sigDeadline, nonce1, sig1);

        smartOwner.configure(1, mId);
        vm.prank(RELAYER);
        acc.executeDelegatedWithSignature(mId, address(smartOwner), invokeCall, sigDeadline, nonce1, sig1);
        require(
            smartOwner.execDelegatedBlocked() && smartOwner.execSignedBlocked() && smartOwner.ownerExecuteBlocked()
                && smartOwner.ownerRevokeBlocked() && smartOwner.ownerBumpBlocked(),
            "executeDelegatedWithSignature lock assertions failed"
        );

        // Post-call owner action in the same tx proves DELEGATED_LOCK_SLOT cleared cleanly.
        require(smartOwner.bumpFromOwner() == 1, "owner epoch bump must succeed after lock clears");
    }

    function testRuleGovernanceTransientSlotsIsolateAndCleanUpAfterInnerRevert() public {
        bytes32 govApp = keccak256("sec.adv.rulegov.app.v1");
        bytes32 govWf = keccak256("sec.adv.rulegov.wf.v1");
        bytes32 propObjType = keccak256("ava.rule-revision.proposal.v1");

        bytes32 rgSrcSubj = keccak256("sec.adv.rulegov.subj.src");
        bytes32 rgVerSubj = keccak256("sec.adv.rulegov.subj.ver");
        bytes32 rgAlcSubj = keccak256("sec.adv.rulegov.subj.alc");
        bytes32 rgPkgSubj = keccak256("sec.adv.rulegov.subj.pkg");

        applicationRegistry.registerApplication(
            govApp, keccak256("sec.rg.app"), keccak256("sec.rg.auth"), address(this), "sec:rulegov"
        );
        identityRegistry.assignSubject(SOURCE_ACTOR, govApp, ROLE_SOURCE, rgSrcSubj, "sec:rg:src");
        identityRegistry.assignSubject(VERIFIER_ACTOR, govApp, ROLE_VERIFIER, rgVerSubj, "sec:rg:ver");
        identityRegistry.assignSubject(ALLOCATOR_ACTOR, govApp, ROLE_ALLOCATOR, rgAlcSubj, "sec:rg:alc");
        identityRegistry.assignSubject(address(this), govApp, ROLE_PACKAGE, rgPkgSubj, "sec:rg:pkg");

        authorityMatrix.setPermission(govApp, ROLE_PACKAGE, AVACoreTypes.ACTION_REGISTER_RULE_PACKAGE, true);
        authorityMatrix.setPermission(govApp, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_DISCLOSURE_POLICY, true);
        authorityMatrix.setPermission(govApp, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_EVIDENCE, true);
        authorityMatrix.setPermission(govApp, ROLE_SOURCE, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        authorityMatrix.setPermission(govApp, ROLE_VERIFIER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(govApp, ROLE_VERIFIER, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(govApp, ROLE_VERIFIER, AVACoreTypes.ACTION_VEST_RECOGNISED_STATE, true);

        vm.prank(SOURCE_ACTOR);
        uint256 discId = disclosureRegistry.registerPolicy(
            govApp, ROLE_SOURCE, rgSrcSubj, keccak256("sec.rg.disc"), "SecRG", "sec:rg:disc"
        );
        PermissiveApplicationModule govAppMod = new PermissiveApplicationModule(govApp);

        bytes32[] memory electorate = new bytes32[](1);
        electorate[0] = rgAlcSubj;
        AVALocalRuleRevisionPolicy revPolicy =
            new AVALocalRuleRevisionPolicy(identityRegistry, govApp, govWf, 0, false, false, electorate);
        AVACoreRulePackageRegistry.ModuleBinding[] memory base = _coreBindings(govAppMod);
        AVACoreRulePackageRegistry.ModuleBinding[] memory initBindings =
            new AVACoreRulePackageRegistry.ModuleBinding[](base.length + 1);
        for (uint256 i; i < base.length; ++i) {
            initBindings[i] = base[i];
        }
        initBindings[base.length] = _coreBinding(AVACapabilityKeys.RULE_REVISION, address(revPolicy));

        uint256 govPkgId = packageRegistry.registerRulePackage(
            _corePackageInput(govApp, govWf, ROLE_PACKAGE, rgPkgSubj, 1, keccak256("sec.rg.compat"), "sec:rg:v1"),
            initBindings
        );
        AVARecognisedRuleGovernance governor = new AVARecognisedRuleGovernance(kernel, govWf);
        AVAChallengeExtension chal =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        kernel.bindSourceBoundTransitionRequester(govPkgId, address(chal));
        kernel.bindTransitionGuard(govPkgId, address(chal));
        packageRegistry.sealGovernance(govApp, govWf, govPkgId, governor);

        authorityMatrix.setPermission(govApp, ROLE_SOURCE, governor.ACTION_PROPOSE_RULE_REVISION(), true);
        authorityMatrix.setPermission(govApp, ROLE_ALLOCATOR, governor.ACTION_REVISE_RULE(), true);

        // Build v2 replacement package including an adversarial binding module whose moduleIdentityHash() runs
        // INSIDE supersedeRulePackage AFTER all 3 transient slots (LOCK, COMMITMENT, PROPOSAL) are tstored.
        AdversarialRuleGovernanceProbeModule probeMod = new AdversarialRuleGovernanceProbeModule(governor);
        AVACoreRulePackageRegistry.ModuleBinding[] memory nextBindings =
            new AVACoreRulePackageRegistry.ModuleBinding[](initBindings.length);
        for (uint256 i; i < initBindings.length; ++i) {
            nextBindings[i] = initBindings[i];
        }
        nextBindings[9] = _coreBinding(AVACapabilityKeys.ALLOCATION, address(probeMod));
        AVACoreRulePackageRegistry.PackageRegistrationInput memory nextPkg = _corePackageInput(
            govApp, govWf, ROLE_PACKAGE, rgPkgSubj, 2, keccak256("sec.rg.compat"), "sec:rg:v2"
        );
        bytes32 revCommit = packageRegistry.revisionCommitment(nextPkg, govPkgId, nextBindings);

        vm.prank(SOURCE_ACTOR);
        uint256 evId = evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: govApp,
                workflowKey: govWf,
                packageId: govPkgId,
                roleKey: ROLE_SOURCE,
                subjectId: rgSrcSubj,
                commitment: keccak256("sec.rg.prop.ev"),
                evidenceTypeHash: EVIDENCE_TYPE,
                disclosurePolicyId: discId,
                authorityId: rgSrcSubj,
                uri: "sec:rg:ev"
            })
        );
        vm.prank(SOURCE_ACTOR);
        uint256 objId = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: govApp,
                workflowKey: govWf,
                packageId: govPkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: propObjType,
                objectCommitment: revCommit,
                parentObjectId: 0,
                subjectId: rgSrcSubj,
                evidenceReceiptId: evId,
                disclosurePolicyId: discId,
                metadataHash: revCommit,
                authorityId: rgSrcSubj,
                uri: "sec:rg:obj"
            })
        );
        vm.startPrank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: rgVerSubj,
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("sec.rg.form"),
                reasonURI: ""
            })
        );
        kernel.transitionRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: rgVerSubj,
                toStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
                reasonHash: keccak256("sec.rg.chal"),
                reasonURI: ""
            })
        );
        kernel.vestRecognisedState(
            AVAGovernanceKernel.RecognisedStateTransitionInput({
                recognisedStateId: stateId,
                roleKey: ROLE_VERIFIER,
                authorityId: rgVerSubj,
                toStatus: AVACoreTypes.RecognisedStateStatus.Vested,
                reasonHash: keccak256("sec.rg.vest"),
                reasonURI: ""
            })
        );
        vm.stopPrank();
        uint256 stateTr = kernel.getRecognisedStateReference(stateId).lastTransitionId;

        vm.prank(SOURCE_ACTOR);
        uint256 propId = governor.registerProposal(
            AVARecognisedRuleGovernance.ProposalInput({
                sourceStateId: stateId,
                expectedSourceTransitionId: stateTr,
                expectedTargetPackageId: govPkgId,
                correctionOfAppliedProposal: 0
            }),
            nextPkg,
            nextBindings,
            ROLE_SOURCE,
            rgSrcSubj
        );

        // Mode 2: probeMod reverts mid-supersedeRulePackage AFTER all 3 transient slots are tstored.
        probeMod.configure(2, revCommit, propId);
        vm.prank(ALLOCATOR_ACTOR);
        vm.expectRevert(abi.encodeWithSelector(AdversarialRuleGovernanceProbeModule.BindingIdentityAborted.selector));
        governor.executeProposal(propId, nextPkg, nextBindings, ROLE_ALLOCATOR, rgAlcSubj);

        // Verify transient slots rolled back: validateRuleRevision from registry MUST reject because slots are 0.
        bytes32 reviseAction = governor.ACTION_REVISE_RULE();
        vm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, address(packageRegistry), reviseAction)
        );
        vm.prank(address(packageRegistry));
        governor.validateRuleRevision(revCommit);

        // Mode 1 in the SAME tx: live slots isolate external callers, executeProposal succeeds, and slots clear to 0.
        probeMod.configure(1, revCommit, propId);
        vm.prank(ALLOCATOR_ACTOR);
        uint256 replacementPkgId =
            governor.executeProposal(propId, nextPkg, nextBindings, ROLE_ALLOCATOR, rgAlcSubj);
        require(packageRegistry.getActivePackageId(govApp, govWf) == replacementPkgId, "replacement package active");

        vm.expectRevert(
            abi.encodeWithSelector(AVACoreTypes.NotAuthorised.selector, address(packageRegistry), reviseAction)
        );
        vm.prank(address(packageRegistry));
        governor.validateRuleRevision(revCommit);
    }

    function testChallengeExtensionTransientLockBlocksReentrantHookAndCleansUpAfterInnerRevert() public {
        uint256 chalPkgId = _supersedeWithBindings(2, _coreBindings(appMod));
        AVAChallengeExtension chal =
            new AVAChallengeExtension(kernel, authorityMatrix, identityRegistry, packageRegistry, evidenceRegistry);
        AdversarialChallengeLifecycleHook hook = new AdversarialChallengeLifecycleHook(chal);
        kernel.bindSourceBoundTransitionRequester(chalPkgId, address(chal));
        kernel.bindTransitionGuard(chalPkgId, address(chal));
        kernel.bindPostTransitionHook(chalPkgId, address(hook));

        authorityMatrix.setPermission(APP, ROLE_CHALLENGER, AVACoreTypes.ACTION_REGISTER_GOVERNED_OBJECT, true);
        authorityMatrix.setPermission(APP, ROLE_CHALLENGER, AVACoreTypes.ACTION_FORM_RECOGNISED_STATE, true);
        authorityMatrix.setPermission(APP, ROLE_CHALLENGER, AVACoreTypes.ACTION_FILE_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_SCREEN_CHALLENGE, true);
        authorityMatrix.setPermission(APP, ROLE_VERIFIER, AVACoreTypes.ACTION_CLOSE_CHALLENGE, true);

        uint256 targetEv = _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, chalPkgId, keccak256("sec.cl.tgt.ev"));
        uint256 targetObj = _registerObjectForPackage(chalPkgId, targetEv, keccak256("sec.cl.tgt.obj"));
        uint256 targetState = _vestObject(targetObj);

        uint256 chalEv =
            _registerEvidenceForPackage(CHALLENGER_ACTOR, ROLE_CHALLENGER, chalPkgId, keccak256("sec.cl.fil.ev"));
        vm.prank(CHALLENGER_ACTOR);
        uint256 chalObj = kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: chalPkgId,
                roleKey: ROLE_CHALLENGER,
                objectTypeKey: keccak256("sec.cl.concern"),
                objectCommitment: keccak256("sec.cl.fil.obj"),
                parentObjectId: targetObj,
                subjectId: _authority(ROLE_CHALLENGER),
                evidenceReceiptId: chalEv,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256("sec.cl.fil.obj"),
                authorityId: _authority(ROLE_CHALLENGER),
                uri: "sec:cl:concern"
            })
        );
        vm.prank(CHALLENGER_ACTOR);
        uint256 chalState = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: chalObj,
                roleKey: ROLE_CHALLENGER,
                authorityId: _authority(ROLE_CHALLENGER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Registered,
                reasonHash: keccak256("sec.cl.form"),
                reasonURI: ""
            })
        );

        AVAChallengeExtension.ChallengeFilingInput memory fileIn = AVAChallengeExtension.ChallengeFilingInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: chalPkgId,
            challengeRecognisedStateId: chalState,
            challengedRecognisedStateId: targetState,
            roleKey: ROLE_CHALLENGER,
            reasonHash: keccak256("sec.cl.reason"),
            reasonURI: ""
        });

        // Mode 2: hook blocks reentrant screen/close/file with InvalidState(0) during fileChallenge, then reverts.
        hook.configure(2, 1, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        vm.prank(CHALLENGER_ACTOR);
        vm.expectRevert(abi.encodeWithSelector(AdversarialChallengeLifecycleHook.ChallengeHookAborted.selector));
        chal.fileChallenge(fileIn);

        // Mode 1 in the SAME tx: LIFECYCLE_LOCK_SLOT cleaned up after inner revert and blocks all 3 reentry vectors.
        hook.configure(1, 1, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        vm.prank(CHALLENGER_ACTOR);
        uint256 cid = chal.fileChallenge(fileIn);
        require(cid == 1, "challengeId mismatch");
        require(
            hook.screenReentryBlocked() && hook.closeReentryBlocked() && hook.fileReentryBlocked(),
            "LIFECYCLE_LOCK_SLOT reentry assertions failed"
        );

        // Follow-up screenChallenge in the same tx verifies LIFECYCLE_LOCK_SLOT cleared cleanly.
        hook.configure(0, cid, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        vm.prank(VERIFIER_ACTOR);
        chal.screenChallenge(cid, ROLE_VERIFIER, _authority(ROLE_VERIFIER));
        require(
            chal.getChallenge(cid).status == AVAChallengeExtension.ChallengeStatus.AdmissibilityScreening,
            "follow-up screenChallenge must succeed after lock clears"
        );
    }

    function testKeeperGatewayTransientLockBlocksReentrantHookAndCleansUpAfterInnerRevert() public {
        AVALivenessGuard guard = new AVALivenessGuard(kernel, address(0), address(0), address(0), address(0));
        AVAKeeperGateway gw = new AVAKeeperGateway(kernel, guard);
        AdversarialKeeperGatewayHook hook = new AdversarialKeeperGatewayHook(gw);

        bytes32 gwRole = keccak256("sec.adv.keeper.lock.role");
        bytes32 gwSubj = keccak256("sec.adv.keeper.lock.subj");
        identityRegistry.assignSubject(address(gw), APP, gwRole, gwSubj, "sec:keeper-lock-gw");
        authorityMatrix.setPermission(APP, gwRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        gw.configureAppGateway(APP, gwRole, gwSubj, false);
        guard.setKeeperGateway(APP, address(gw), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory bindings = _coreBindings(appMod);
        bindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(guard));
        uint256 pkgId = _supersedeWithBindings(2, bindings);
        kernel.bindTransitionGuard(pkgId, address(guard));
        kernel.bindPostTransitionHook(pkgId, address(hook));

        uint64 deadline = uint64(block.timestamp + 1 hours);
        uint256 st1 = _createChallengeableStateForPackage(pkgId, keccak256("sec.kl.st1"));
        uint256 st2 = _createChallengeableStateForPackage(pkgId, keccak256("sec.kl.st2"));
        guard.setDeadline(st1, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0));
        guard.setDeadline(st2, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0));
        vm.warp(deadline + 1);

        bytes32 c1 = gw.computeTransitionCommitment(st1);
        bytes32 c2 = gw.computeTransitionCommitment(st2);

        // Mode 2: hook attempts reentrant triggerTimeoutTransition and batch (both InvalidState(0)), then reverts.
        hook.configure(2, st2, c2);
        vm.prank(KEEPER);
        vm.expectRevert(abi.encodeWithSelector(AdversarialKeeperGatewayHook.KeeperHookAborted.selector));
        gw.triggerTimeoutTransition(st1, c1, keccak256("sec.kl.r1"));

        // Mode 1 in the SAME tx: EXECUTION_LOCK_SLOT cleaned up on inner revert and blocks both reentry vectors.
        hook.configure(1, st2, c2);
        vm.prank(KEEPER);
        uint256 tr1 = gw.triggerTimeoutTransition(st1, c1, keccak256("sec.kl.r1"));
        require(tr1 != 0 && hook.singleReentryBlocked() && hook.batchReentryBlocked(), "EXECUTION_LOCK_SLOT check failed");

        // Clean follow-up timeout trigger on st2 in the same tx proves EXECUTION_LOCK_SLOT cleared cleanly.
        hook.configure(0, st2, c2);
        vm.prank(KEEPER);
        uint256 tr2 = gw.triggerTimeoutTransition(st2, c2, keccak256("sec.kl.r2"));
        require(tr2 != 0, "follow-up keeper trigger must succeed after lock clears");
    }

    // =========================================================================
    // ERC-1271 Signature Verification Across All 6 EIP-712 Contracts
    // =========================================================================

    function testEvidenceRegistryAdversarialErc1271Wallet() public {
        AdversarialERC1271Wallet wallet = new AdversarialERC1271Wallet();
        bytes32 walletSubj = keccak256("sec.erc1271.ev.subj");
        identityRegistry.assignSubject(address(wallet), APP, ROLE_WALLET, walletSubj, "sec:ev-wallet");

        AVAEvidenceRegistry.EvidenceRegistrationInput memory evIn =
            _sampleEvidenceInput(walletSubj, keccak256("sec.erc1271.ev.commit"), "sec:erc1271:ev");
        uint64 deadline = uint64(block.timestamp + 1 hours);
        bytes32 nonce = keccak256("sec.erc1271.ev.nonce");
        bytes32 digest = evidenceRegistry.signedEvidenceDigest(evIn, address(wallet), deadline, nonce);
        wallet.approve(digest);
        wallet.setReentry(
            address(evidenceRegistry),
            abi.encodeCall(AVAEvidenceRegistry.cancelSignedEvidenceNonce, (nonce))
        );

        _assertBadErc1271ModesRevert(
            wallet,
            address(evidenceRegistry),
            abi.encodeCall(
                AVAEvidenceRegistry.registerSignedEvidence, (evIn, address(wallet), deadline, nonce, hex"01")
            ),
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, address(wallet), AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );
        require(!evidenceRegistry.usedSignedEvidenceNonces(address(wallet), nonce), "nonce must stay unused");

        wallet.setMode(wallet.MODE_VALID());
        vm.prank(RELAYER);
        uint256 evId = evidenceRegistry.registerSignedEvidence(evIn, address(wallet), deadline, nonce, hex"01");
        require(evId != 0, "valid ERC-1271 evidence signature must succeed");

        // Prove the reentry calldata itself succeeds when executed outside staticcall on a fresh nonce.
        bytes32 freshNonce = keccak256("sec.erc1271.ev.nonce.fresh");
        wallet.setReentry(
            address(evidenceRegistry),
            abi.encodeCall(AVAEvidenceRegistry.cancelSignedEvidenceNonce, (freshNonce))
        );
        require(wallet.executeConfiguredReentry(), "configured reentry call must succeed outside staticcall");
        require(evidenceRegistry.usedSignedEvidenceNonces(address(wallet), freshNonce), "nonce cancelled outside staticcall");
    }

    function testBatchCommitmentAdversarialErc1271Wallet() public {
        AdversarialERC1271Wallet wallet = new AdversarialERC1271Wallet();
        bytes32 walletSubj = keccak256("sec.erc1271.batch.subj");
        identityRegistry.assignSubject(address(wallet), APP, ROLE_WALLET, walletSubj, "sec:batch-wallet");

        AVADispatchTrackGuard guard = new AVADispatchTrackGuard(authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);
        AVABatchCommitmentExtension batchExt = new AVABatchCommitmentExtension(
            kernel,
            guard,
            AVANoticeObligationExtension(address(0)),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        guard.setTrackContract(address(batchExt), guard.TRACK_BATCH_COMMITMENT());
        batchExt.bindCoreConfig(requestPackageId, requestPolicyId);
        batchExt.setActiveRule(
            AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false
        );

        bytes memory daPayload = _encodeSingleAvabPayload(
            keccak256("sec.erc1271.batch.ob"),
            address(wallet),
            walletSubj,
            uint40(block.timestamp),
            uint40(block.timestamp + 1 hours)
        );
        uint64[] memory epochs = new uint64[](1);
        AVABatchCommitmentExtension.BatchAuth memory auth = AVABatchCommitmentExtension.BatchAuth({
            authoriser: address(wallet),
            authoriserRoleKey: ROLE_WALLET,
            authoriserAuthorityId: walletSubj,
            authDeadline: uint64(block.timestamp + 1 hours)
        });
        (bytes32 formRoot, uint16 itemCount, bytes32 daHash) = batchExt.computeFormationRoot(1, daPayload);
        bytes32 digest =
            batchExt.batchFormationAuthDigest(1, formRoot, itemCount, daHash, keccak256(abi.encode(epochs)), auth);
        wallet.approve(digest);
        wallet.setReentry(
            address(batchExt),
            abi.encodeCall(AVABatchCommitmentExtension.settleBatch, (1, daPayload, epochs, auth, hex"01"))
        );

        _assertBadErc1271ModesRevert(
            wallet,
            address(batchExt),
            abi.encodeCall(AVABatchCommitmentExtension.settleBatch, (1, daPayload, epochs, auth, hex"01")),
            abi.encodeWithSelector(AVABatchCommitmentExtension.InvalidAuthoriserSignature.selector, address(wallet))
        );

        wallet.setMode(wallet.MODE_VALID());
        vm.prank(RELAYER);
        batchExt.settleBatch(1, daPayload, epochs, auth, hex"01");
        (,,,,,,,,,,, uint64 settledAt,,,) = batchExt.batches(1);
        require(settledAt != 0, "valid ERC-1271 batch settlement must succeed");
    }

    function testCrossKernelAnchorAdversarialErc1271Wallet() public {
        AdversarialERC1271Wallet wallet = new AdversarialERC1271Wallet();
        AVACrossKernelAnchor ck = new AVACrossKernelAnchor(kernel);
        uint256 foreignChain = 998877;
        address foreignKernel = address(0xF123);
        bytes32 finalityRule = keccak256("sec.ck.finality.v1");

        ck.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP,
                sourceChainId: foreignChain,
                sourceKernel: foreignKernel,
                finalityRuleHash: finalityRule,
                maxFreshnessWindowSeconds: 3_600,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 1
            })
        );
        ck.setAnchorer(APP, foreignChain, foreignKernel, address(wallet), true);

        AVACrossKernelAnchor.AnchorInput memory anchorIn = AVACrossKernelAnchor.AnchorInput({
            localAppId: APP,
            sourceChainId: foreignChain,
            sourceKernel: foreignKernel,
            sourceBlockNumber: 42,
            sourceBlockHash: keccak256("sec.ck.blk42"),
            stateRoot: keccak256("sec.ck.root42"),
            finalityRuleHash: finalityRule,
            sourceTimestamp: uint64(block.timestamp - 5),
            anchorSequence: 1
        });
        bytes32 digest = ck.anchorDigest(anchorIn);
        wallet.approve(digest);

        address[] memory signers = new address[](1);
        signers[0] = address(wallet);
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = hex"01";

        wallet.setReentry(
            address(ck), abi.encodeCall(AVACrossKernelAnchor.submitAnchor, (anchorIn, signers, sigs))
        );

        _assertBadErc1271ModesRevert(
            wallet,
            address(ck),
            abi.encodeCall(AVACrossKernelAnchor.submitAnchor, (anchorIn, signers, sigs)),
            abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorerSignature.selector, address(wallet))
        );

        wallet.setMode(wallet.MODE_VALID());
        vm.prank(RELAYER);
        uint256 anchorId = ck.submitAnchor(anchorIn, signers, sigs);
        require(anchorId == 1, "valid ERC-1271 cross-kernel anchor must succeed");

        // Multi-signer quorum partial-OOG: signer 0 valid + signer 1 OOG must revert cleanly with InvalidAnchorerSignature(signer1).
        AdversarialERC1271Wallet wallet2 = new AdversarialERC1271Wallet();
        uint256 foreignChain2 = 998878;
        ck.configureSource(
            AVACrossKernelAnchor.SourceConfigInput({
                localAppId: APP,
                sourceChainId: foreignChain2,
                sourceKernel: foreignKernel,
                finalityRuleHash: finalityRule,
                maxFreshnessWindowSeconds: 3_600,
                requireSyncConfirmation: false,
                syncConfirmationWindowSeconds: 0,
                anchorQuorum: 2
            })
        );
        ck.setAnchorer(APP, foreignChain2, foreignKernel, address(wallet), true);
        ck.setAnchorer(APP, foreignChain2, foreignKernel, address(wallet2), true);

        AVACrossKernelAnchor.AnchorInput memory qAnchorIn = anchorIn;
        qAnchorIn.sourceChainId = foreignChain2;
        bytes32 qDigest = ck.anchorDigest(qAnchorIn);
        wallet.approve(qDigest);
        wallet2.approve(qDigest);

        address[] memory qSigners = new address[](2);
        qSigners[0] = address(wallet);
        qSigners[1] = address(wallet2);
        bytes[] memory qSigs = new bytes[](2);
        qSigs[0] = hex"01";
        qSigs[1] = hex"01";

        wallet2.setMode(wallet2.MODE_OOG());
        vm.prank(RELAYER);
        vm.expectRevert(
            abi.encodeWithSelector(AVACrossKernelAnchor.InvalidAnchorerSignature.selector, address(wallet2))
        );
        ck.submitAnchor{gas: 1_000_000}(qAnchorIn, qSigners, qSigs);

        wallet2.setMode(wallet2.MODE_VALID());
        vm.prank(RELAYER);
        require(ck.submitAnchor(qAnchorIn, qSigners, qSigs) == 2, "valid 2-of-2 ERC-1271 anchor must succeed");
    }

    function testDelegationRegistryAdversarialErc1271Wallet() public {
        AdversarialERC1271Wallet delegateWallet = new AdversarialERC1271Wallet();
        AVADelegationRegistry reg = new AVADelegationRegistry(kernel);
        AVADelegatedAccount acc = new AVADelegatedAccount(address(this), reg);

        bytes32 accSubj = keccak256("sec.erc1271.delv1.subj");
        identityRegistry.assignSubject(address(acc), APP, ROLE_WALLET, accSubj, "sec:delv1");

        reg.configureDelegatableAction(
            AVADelegationRegistry.DelegatableActionInput({
                appId: APP,
                roleKey: ROLE_WALLET,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 1 days,
                maxUsesCap: 5,
                enabled: true
            })
        );

        uint64 nowTs = uint64(block.timestamp);
        uint256 mandateId = acc.grantMandate(
            AVADelegationRegistry.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_WALLET,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: accSubj,
                delegate: address(delegateWallet),
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                scopeHash: bytes32(0),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 2,
                allowOffchainReceipts: false
            })
        );

        bytes memory callData = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence,
            (_sampleEvidenceInput(accSubj, keccak256("sec.erc1271.delv1.ev"), "sec:delv1:ev"))
        );
        uint64 deadline = nowTs + 1 hours;
        bytes32 nonce = keccak256("sec.erc1271.delv1.nonce");
        bytes32 digest = reg.delegatedExecutionDigest(
            address(acc), mandateId, address(evidenceRegistry), keccak256(callData), deadline, nonce
        );
        delegateWallet.approve(digest);
        bytes memory execCall = abi.encodeCall(
            acc.executeDelegatedWithSignature, (mandateId, address(evidenceRegistry), callData, deadline, nonce, hex"01")
        );
        delegateWallet.setReentry(address(acc), execCall);

        _assertBadErc1271ModesRevert(
            delegateWallet,
            address(acc),
            execCall,
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, address(delegateWallet), AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );

        delegateWallet.setMode(delegateWallet.MODE_VALID());
        vm.prank(RELAYER);
        uint256 evId = abi.decode(
            acc.executeDelegatedWithSignature(mandateId, address(evidenceRegistry), callData, deadline, nonce, hex"01"),
            (uint256)
        );
        require(evId != 0, "valid ERC-1271 single-hop delegation execution must succeed");
    }

    function testHierarchicalDelegationAdversarialErc1271Wallet() public {
        AdversarialERC1271Wallet delegateWallet = new AdversarialERC1271Wallet();
        AVAHierarchicalDelegation reg = new AVAHierarchicalDelegation(kernel, address(0), address(0));
        AVAHierarchicalDelegatedAccount acc = new AVAHierarchicalDelegatedAccount(address(this), reg);

        bytes32 accSubj = keccak256("sec.erc1271.delv2.subj");
        identityRegistry.assignSubject(address(acc), APP, ROLE_WALLET, accSubj, "sec:delv2");

        reg.configureHierarchicalAction(
            AVAHierarchicalDelegation.HierarchicalActionInput({
                appId: APP,
                roleKey: ROLE_WALLET,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                allowL1: false,
                allowL2: true,
                maxDuration: 1 days,
                maxUsesCap: 5,
                maxDepthCap: 2,
                enabled: true
            })
        );

        uint64 nowTs = uint64(block.timestamp);
        uint256 mandateId = acc.grantRootMandate(
            AVAHierarchicalDelegation.MandateInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                roleKey: ROLE_WALLET,
                actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
                principalSubjectId: accSubj,
                delegate: address(delegateWallet),
                target: address(evidenceRegistry),
                selector: AVAEvidenceRegistry.registerEvidence.selector,
                scopeHash: bytes32(0),
                exactCallHash: bytes32(0),
                policyModule: address(0),
                validAfter: nowTs,
                validUntil: nowTs + 2 hours,
                maxUses: 2,
                allowOffchainReceipts: false,
                allowSubDelegation: false,
                maxSubDelegationDepth: 0
            })
        );

        bytes memory callData = abi.encodeCall(
            AVAEvidenceRegistry.registerEvidence,
            (_sampleEvidenceInput(accSubj, keccak256("sec.erc1271.delv2.ev"), "sec:delv2:ev"))
        );
        uint64 deadline = nowTs + 1 hours;
        bytes32 nonce = keccak256("sec.erc1271.delv2.nonce");
        bytes32 digest = reg.hierarchicalExecutionDigest(
            address(acc), mandateId, 0, address(evidenceRegistry), keccak256(callData), deadline, nonce
        );
        delegateWallet.approve(digest);
        bytes memory execCall = abi.encodeCall(
            acc.executeDelegatedWithSignature, (mandateId, address(evidenceRegistry), callData, deadline, nonce, hex"01")
        );
        delegateWallet.setReentry(address(acc), execCall);

        _assertBadErc1271ModesRevert(
            delegateWallet,
            address(acc),
            execCall,
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, address(delegateWallet), AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );

        delegateWallet.setMode(delegateWallet.MODE_VALID());
        vm.prank(RELAYER);
        uint256 evId = abi.decode(
            acc.executeDelegatedWithSignature(mandateId, address(evidenceRegistry), callData, deadline, nonce, hex"01"),
            (uint256)
        );
        require(evId != 0, "valid ERC-1271 hierarchical delegation execution must succeed");
    }

    function testOffchainAnchorAdversarialErc1271Wallet() public {
        AdversarialERC1271Wallet wallet = new AdversarialERC1271Wallet();
        bytes32 walletSubj = keccak256("sec.erc1271.offchain.subj");
        identityRegistry.assignSubject(address(wallet), APP, ROLE_WALLET, walletSubj, "sec:offchain-wallet");

        AVAOffchainAnchorExtension offchain = new AVAOffchainAnchorExtension(kernel);
        authorityMatrix.setPermission(APP, ROLE_ANCHOR, offchain.ACTION_ANCHOR_OFFCHAIN_BATCH(), true);

        AVAOffchainAnchorExtension.OffchainReceiptData memory receipt = AVAOffchainAnchorExtension.OffchainReceiptData({
            kind: AVAOffchainAnchorExtension.ReceiptKind.Attestation,
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_WALLET,
            actionKey: AVACoreTypes.ACTION_REGISTER_EVIDENCE,
            authorityId: walletSubj,
            signer: address(wallet),
            subjectId: walletSubj,
            commitment: keccak256("sec.erc1271.offchain.commit"),
            scopeHash: bytes32(0),
            parentReceiptHash: bytes32(0),
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp + 2 hours),
            nonce: keccak256("sec.erc1271.offchain.nonce"),
            uri: "sec:offchain:1"
        });
        bytes32 digest = offchain.receiptDigest(receipt);
        wallet.approve(digest);

        bytes32 singleLeafRoot = keccak256(abi.encodePacked(bytes1(0x01), digest));
        vm.prank(ANCHOR_ACTOR);
        uint256 batchId = offchain.anchorBatch(
            AVAOffchainAnchorExtension.AnchorBatchInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_ANCHOR,
                authorityId: _authority(ROLE_ANCHOR),
                batchRoot: singleLeafRoot,
                leafCount: 1,
                windowStart: uint64(block.timestamp),
                windowEnd: uint64(block.timestamp + 1 hours),
                batchURI: "sec:offchain:batch"
            })
        );

        bytes32[] memory emptyProof = new bytes32[](0);
        bytes memory materializeCall = abi.encodeCall(
            AVAOffchainAnchorExtension.materializeAnchoredReceipt, (batchId, receipt, emptyProof, hex"01")
        );
        wallet.setReentry(address(offchain), materializeCall);

        _assertBadErc1271ModesRevert(
            wallet,
            address(offchain),
            materializeCall,
            abi.encodeWithSelector(
                AVACoreTypes.NotAuthorised.selector, address(wallet), AVACoreTypes.ACTION_REGISTER_EVIDENCE
            )
        );

        wallet.setMode(wallet.MODE_VALID());
        vm.prank(RELAYER);
        uint256 matId = offchain.materializeAnchoredReceipt(batchId, receipt, emptyProof, hex"01");
        require(matId == 1, "valid ERC-1271 offchain receipt must succeed");
    }

    // =========================================================================
    // Packed Storage & Integer Bit-Width Boundary Tests
    // =========================================================================

    function testAuthorityMatrixHighEpochPackingBoundariesWithoutClobberingAllowed() public {
        bytes32 testRole = keccak256("sec.pack.role");
        bytes32 testAction = keccak256("sec.pack.action");
        bytes32 testSubj = keccak256("sec.pack.subj");
        address actor = address(0xB901);
        identityRegistry.assignSubject(actor, APP, testRole, testSubj, "sec:pack-actor");

        bytes32 permKey = keccak256(abi.encodePacked(APP, testRole, testAction));
        bytes32 slot = keccak256(abi.encode(permKey, uint256(0)));

        // Boundary epochs: uint32.max, int64.max (sign-bit transition), and uint64.max - 1.
        uint64[3] memory boundaryEpochs = [uint64(type(uint32).max), uint64(0x7fffffffffffffff), type(uint64).max - 1];
        for (uint256 i; i < boundaryEpochs.length; ++i) {
            uint64 startEpoch = boundaryEpochs[i];
            // Seed (allowed = false, epoch = startEpoch).
            vm.store(address(authorityMatrix), slot, bytes32(uint256(startEpoch) << 8));
            (bool a0, uint64 e0) = authorityMatrix.permissionState(APP, testRole, testAction);
            require(!a0 && e0 == startEpoch, "seeded state mismatch");
            require(!authorityMatrix.isAuthorised(actor, APP, testRole, testAction), "should not be authorised");

            // false -> true must preserve exact startEpoch, set bit 0, and keep reserved bits zero.
            authorityMatrix.setPermission(APP, testRole, testAction, true);
            uint256 rawGranted = uint256(vm.load(address(authorityMatrix), slot));
            require((rawGranted & 1) == 1, "allowed bit must be 1");
            require((rawGranted & 0xfe) == 0 && (rawGranted >> 72) == 0, "reserved bits clobbered on grant");
            require(uint64(rawGranted >> 8) == startEpoch, "epoch clobbered on grant");
            require(authorityMatrix.isAuthorisedSubject(actor, APP, testRole, testAction, testSubj), "must be authorised");

            // true -> false must increment epoch to startEpoch + 1, clear bit 0, and keep reserved bits zero.
            authorityMatrix.setPermission(APP, testRole, testAction, false);
            uint256 rawRevoked = uint256(vm.load(address(authorityMatrix), slot));
            require((rawRevoked & 1) == 0, "allowed bit must be 0");
            require((rawRevoked & 0xfe) == 0 && (rawRevoked >> 72) == 0, "reserved bits clobbered on revoke");
            require(uint64(rawRevoked >> 8) == startEpoch + 1, "epoch increment mismatch");
            require(!authorityMatrix.isAuthorised(actor, APP, testRole, testAction), "must be revoked");
        }
    }

    function testBatchCommitmentUint40TemporalMaxBounds() public {
        AdversarialERC1271Wallet wallet = new AdversarialERC1271Wallet();
        wallet.setMode(wallet.MODE_VALID());
        bytes32 walletSubj = keccak256("sec.u40.subj");
        identityRegistry.assignSubject(address(wallet), APP, ROLE_WALLET, walletSubj, "sec:u40-wallet");

        AVADispatchTrackGuard guard = new AVADispatchTrackGuard(authorityMatrix, APP, ROLE_RESOLVER, ACTION_STAY);
        AVABatchCommitmentExtension batchExt = new AVABatchCommitmentExtension(
            kernel,
            guard,
            AVANoticeObligationExtension(address(0)),
            APP,
            REQUEST_WORKFLOW,
            ROLE_BRIDGE,
            ROLE_RESOLVER,
            ACTION_STAY,
            ACTION_AUTHORISE_BATCH
        );
        guard.setTrackContract(address(batchExt), guard.TRACK_BATCH_COMMITMENT());
        batchExt.bindCoreConfig(requestPackageId, requestPolicyId);
        batchExt.setActiveRule(
            AVACommitmentRuleLib.RULE_STANDING, AVACommitmentRuleLib.ASSESSMENT_AT_SELECTION, false
        );

        uint40 maxU40 = type(uint40).max; // 1_099_511_627_775
        uint64[] memory epochs = new uint64[](1);
        AVABatchCommitmentExtension.BatchAuth memory auth = AVABatchCommitmentExtension.BatchAuth({
            authoriser: address(wallet),
            authoriserRoleKey: ROLE_WALLET,
            authoriserAuthorityId: walletSubj,
            authDeadline: type(uint64).max
        });

        // Case 1: selectedAt == dueTick == uint40.max, now == uint40.max - 1 -> PREMATURE (code 4).
        bytes memory maxPayload =
            _encodeSingleAvabPayload(keccak256("sec.u40.ob.max"), address(wallet), walletSubj, maxU40, maxU40);
        (bytes32 r1, uint16 c1, bytes32 h1) = batchExt.computeFormationRoot(1, maxPayload);
        wallet.approve(batchExt.batchFormationAuthDigest(1, r1, c1, h1, keccak256(abi.encode(epochs)), auth));

        vm.warp(uint256(maxU40) - 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.PREMATURE)
            )
        );
        batchExt.settleBatch(1, maxPayload, epochs, auth, hex"01");

        // Case 2: now == uint40.max + 1 -> EXPIRED (code 5), proving nowTs does NOT truncate/wrap uint40!
        vm.warp(uint256(maxU40) + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.EXPIRED)
            )
        );
        batchExt.settleBatch(1, maxPayload, epochs, auth, hex"01");

        // Case 3: now == uint40.max -> exact inclusive boundary succeeds and stores minDueTick == uint40.max!
        vm.warp(uint256(maxU40));
        batchExt.settleBatch(1, maxPayload, epochs, auth, hex"01");
        (,,,,,,,,,, uint40 minDueTick, uint64 settledAt,,,) = batchExt.batches(1);
        require(minDueTick == maxU40 && settledAt == uint64(maxU40), "uint40.max boundary settlement mismatch");

        // Case 4: selectedAt == 0, dueTick == uint40.max -> INVALID_FORMATION (code 12).
        bytes memory zeroStartPayload =
            _encodeSingleAvabPayload(keccak256("sec.u40.ob.zero"), address(wallet), walletSubj, 0, maxU40);
        (bytes32 r2, uint16 c2, bytes32 h2) = batchExt.computeFormationRoot(2, zeroStartPayload);
        wallet.approve(batchExt.batchFormationAuthDigest(2, r2, c2, h2, keccak256(abi.encode(epochs)), auth));
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.INVALID_FORMATION)
            )
        );
        batchExt.settleBatch(2, zeroStartPayload, epochs, auth, hex"01");

        // Case 5: inverted bounds selectedAt == uint40.max, dueTick == uint40.max - 1 at now == uint40.max -> EXPIRED (priority 5 > 12).
        bytes memory invertedPayload =
            _encodeSingleAvabPayload(keccak256("sec.u40.ob.inv"), address(wallet), walletSubj, maxU40, maxU40 - 1);
        (bytes32 r3, uint16 c3, bytes32 h3) = batchExt.computeFormationRoot(3, invertedPayload);
        wallet.approve(batchExt.batchFormationAuthDigest(3, r3, c3, h3, keccak256(abi.encode(epochs)), auth));
        vm.expectRevert(
            abi.encodeWithSelector(
                AVABatchCommitmentExtension.RuleViolation.selector,
                uint16(0),
                uint8(AVACommitmentRuleLib.RefusalCode.EXPIRED)
            )
        );
        batchExt.settleBatch(3, invertedPayload, epochs, auth, hex"01");
    }

    function testRecognitionDependenciesSingleDepPackingBoundaries() public {
        AVARecognitionDependencies depsContract = kernel.DEPENDENCIES();

        // Create a real Vested source state and a dependent governed object with 1 dependency.
        uint256 srcStateId = _createStateForCommitment(keccak256("sec.dep.src.commit"));
        uint256 srcTxId = kernel.getRecognisedStateReference(srcStateId).lastTransitionId;

        uint256 childEv = _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, requestPackageId, keccak256("sec.dep.child.ev"));
        AVACoreTypes.SourceOccurrence[] memory deps = new AVACoreTypes.SourceOccurrence[](1);
        deps[0] = AVACoreTypes.SourceOccurrence(srcStateId, srcTxId);

        vm.prank(SOURCE_ACTOR);
        uint256 childObjId = kernel.registerGovernedObjectWithDependencies(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: keccak256("sec.dep.child.obj"),
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: childEv,
                disclosurePolicyId: requestPolicyId,
                metadataHash: keccak256("sec.dep.child.obj"),
                authorityId: _authority(ROLE_SOURCE),
                uri: "sec:dep:child"
            }),
            deps
        );

        // Inspect raw singleDep[childObjId] slot (mapping slot 0 in AVARecognitionDependencies).
        bytes32 childSlot = keccak256(abi.encode(childObjId, uint256(0)));
        uint256 packed = uint256(vm.load(address(depsContract), childSlot));
        uint256 expectedPacked = (requestPackageId << 128) | (srcStateId << 64) | srcTxId;
        require(packed == expectedPacked, "singleDep packed layout mismatch");
        require(packed >= (uint256(1) << 64) && packed != 1, "singleDep must never collide with MULTI_DEP_SENTINEL");
        require((packed >> 192) == 0, "upper 64 bits must remain zero");

        // Boundary readback: store (uint64.max, uint64.max, uint64.max) into singleDep[childObjId] and verify lossless unpack.
        uint256 maxSingleDep = (uint256(type(uint64).max) << 128) | (uint256(type(uint64).max) << 64)
            | uint256(type(uint64).max);
        vm.store(address(depsContract), childSlot, bytes32(maxSingleDep));
        AVACoreTypes.SourceOccurrence[] memory got = depsContract.getDependencies(childObjId);
        require(got.length == 1, "maxSingleDep must not be misclassified as multiDep");
        require(
            got[0].recognisedStateId == type(uint64).max && got[0].transitionId == type(uint64).max,
            "maxSingleDep unpack truncated"
        );

        // Restore real slot and verify _bind rejects uint64 overflow & zero bounds when called by kernel.
        vm.store(address(depsContract), childSlot, bytes32(packed));
        uint256 freshObjId = 999_999;

        AVACoreTypes.SourceOccurrence[] memory overflowState = new AVACoreTypes.SourceOccurrence[](1);
        overflowState[0] = AVACoreTypes.SourceOccurrence(uint256(type(uint64).max) + 1, 1);
        vm.prank(address(kernel));
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(type(uint64).max) + 1));
        depsContract.bind(freshObjId, overflowState);

        AVACoreTypes.SourceOccurrence[] memory overflowTx = new AVACoreTypes.SourceOccurrence[](1);
        overflowTx[0] = AVACoreTypes.SourceOccurrence(1, uint256(type(uint64).max) + 1);
        vm.prank(address(kernel));
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(1)));
        depsContract.bind(freshObjId, overflowTx);

        AVACoreTypes.SourceOccurrence[] memory zeroTx = new AVACoreTypes.SourceOccurrence[](1);
        zeroTx[0] = AVACoreTypes.SourceOccurrence(1, 0);
        vm.prank(address(kernel));
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, uint256(1)));
        depsContract.bind(freshObjId, zeroTx);
    }

    // =========================================================================
    // Liveness Challenge Probes (Empty Revert & OOG Fail-Closed Behavior)
    // =========================================================================

    function testLivenessGuardUnpinnedVsPinnedUnderEmptyRevertAndOogProbe() public {
        AdversarialChallengeProbe probe = new AdversarialChallengeProbe();

        // 1. Unpinned guard (CHALLENGE_EXTENSION == address(0), probe bound as INNER_TRANSITION_RULE).
        AVALivenessGuard unpinnedGuard =
            new AVALivenessGuard(kernel, address(0), address(probe), address(0), address(0));
        AVAKeeperGateway unpinnedGw = new AVAKeeperGateway(kernel, unpinnedGuard);
        bytes32 unpinnedRole = keccak256("sec.live.role.unpinned");
        bytes32 unpinnedSubj = keccak256("sec.live.subj.unpinned");
        identityRegistry.assignSubject(address(unpinnedGw), APP, unpinnedRole, unpinnedSubj, "sec:unpinned-gw");
        authorityMatrix.setPermission(APP, unpinnedRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        unpinnedGw.configureAppGateway(APP, unpinnedRole, unpinnedSubj, false);
        unpinnedGuard.setKeeperGateway(APP, address(unpinnedGw), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory unpinnedBindings = _coreBindings(appMod);
        unpinnedBindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(unpinnedGuard));
        uint256 unpinnedPkgId = _supersedeWithBindings(2, unpinnedBindings);
        kernel.bindTransitionGuard(unpinnedPkgId, address(unpinnedGuard));

        // Create unpinned state while unpinnedPkgId is active.
        uint64 deadline = uint64(block.timestamp + 1 hours);
        uint256 unpinnedState = _createChallengeableStateForPackage(unpinnedPkgId, keccak256("sec.live.unpinned.st"));
        unpinnedGuard.setDeadline(
            unpinnedState, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );

        // 2. Pinned guard (CHALLENGE_EXTENSION == address(probe)).
        AVALivenessGuard pinnedGuard =
            new AVALivenessGuard(kernel, address(0), address(0), address(0), address(probe));
        AVAKeeperGateway pinnedGw = new AVAKeeperGateway(kernel, pinnedGuard);
        bytes32 pinnedRole = keccak256("sec.live.role.pinned");
        bytes32 pinnedSubj = keccak256("sec.live.subj.pinned");
        identityRegistry.assignSubject(address(pinnedGw), APP, pinnedRole, pinnedSubj, "sec:pinned-gw");
        authorityMatrix.setPermission(APP, pinnedRole, AVACoreTypes.ACTION_TRANSITION_RECOGNISED_STATE, true);
        pinnedGw.configureAppGateway(APP, pinnedRole, pinnedSubj, false);
        pinnedGuard.setKeeperGateway(APP, address(pinnedGw), true);

        AVACoreRulePackageRegistry.ModuleBinding[] memory pinnedBindings = _coreBindings(appMod);
        pinnedBindings[3] = _coreBinding(AVACapabilityKeys.TRANSITION_RULE, address(pinnedGuard));
        uint256 pinnedPkgId = _supersedeWithBindings(3, pinnedBindings);
        kernel.bindTransitionGuard(pinnedPkgId, address(pinnedGuard));

        uint256 pinnedState = _createChallengeableStateForPackage(pinnedPkgId, keccak256("sec.live.pinned.st"));
        pinnedGuard.setDeadline(
            pinnedState, deadline, AVALivenessGuard.TimeoutOutcome.DefaultFreezeOnExpiry, bytes32(0), bytes32(0)
        );
        vm.warp(deadline + 1);

        // Baseline: MODE_OPEN and MODE_CUSTOM_REVERT fail closed on BOTH constructor-known inner rule and pinned guards.
        probe.setMode(probe.MODE_OPEN());
        require(unpinnedGuard.hasOpenChallenge(unpinnedState), "inner rule guard must detect open challenge");
        require(pinnedGuard.hasOpenChallenge(pinnedState), "pinned must detect open challenge");

        probe.setMode(probe.MODE_CUSTOM_REVERT());
        vm.expectRevert(abi.encodeWithSelector(AdversarialChallengeProbe.ProbeFailed.selector, unpinnedState));
        unpinnedGuard.hasOpenChallenge(unpinnedState);
        vm.expectRevert(abi.encodeWithSelector(AdversarialChallengeProbe.ProbeFailed.selector, pinnedState));
        pinnedGuard.hasOpenChallenge(pinnedState);

        // Constructor-known inner challenge modules MUST fail closed on BOTH empty revert and OOG,
        // matching pinned CHALLENGE_EXTENSION behavior even when CHALLENGE_EXTENSION == address(0).
        probe.setMode(probe.MODE_EMPTY_REVERT());
        vm.expectRevert(bytes(""));
        unpinnedGuard.hasOpenChallenge(unpinnedState);
        vm.expectRevert(bytes(""));
        pinnedGuard.hasOpenChallenge(pinnedState);

        // Real OOG subcall (invalid() consumes all 63/64 forwarded gas, leaving 1/64 in outer frame).
        // Pass explicit gas cap so the outer call cleanly retains gas to finish and observe the exact behavior.
        probe.setMode(probe.MODE_OOG());
        (bool unpinnedOk, bytes memory unpinnedRet) = address(unpinnedGuard).staticcall{gas: 200_000}(
            abi.encodeCall(AVALivenessGuard.hasOpenChallenge, (unpinnedState))
        );
        require(!unpinnedOk && unpinnedRet.length == 0, "inner challenge rule MUST fail closed with empty OOG revert");

        (bool pinnedOk, bytes memory pinnedRet) = address(pinnedGuard).staticcall{gas: 200_000}(
            abi.encodeCall(AVALivenessGuard.hasOpenChallenge, (pinnedState))
        );
        require(!pinnedOk && pinnedRet.length == 0, "pinned guard MUST fail closed with empty OOG revert");

        // Verify BOTH unpinned (constructor-known inner rule) and pinned gateway timeout triggers are strictly blocked
        // under MODE_EMPTY_REVERT and MODE_OOG.
        bytes32 unpinnedCommit = unpinnedGw.computeTransitionCommitment(unpinnedState);
        probe.setMode(probe.MODE_EMPTY_REVERT());
        vm.prank(KEEPER);
        vm.expectRevert(bytes(""));
        unpinnedGw.triggerTimeoutTransition(unpinnedState, unpinnedCommit, keccak256("sec.live.inner.empty"));

        probe.setMode(probe.MODE_OOG());
        vm.prank(KEEPER);
        (bool uGwOk, bytes memory uGwRet) = address(unpinnedGw).call{gas: 300_000}(
            abi.encodeCall(
                AVAKeeperGateway.triggerTimeoutTransition, (unpinnedState, unpinnedCommit, keccak256("sec.live.inner.oog"))
            )
        );
        require(!uGwOk && uGwRet.length == 0, "inner challenge rule gateway MUST fail closed with empty OOG revert");
        require(
            kernel.getRecognisedStateReference(unpinnedState).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "inner challenge rule state must stay Challengeable under OOG probe"
        );

        bytes32 pinnedCommit = pinnedGw.computeTransitionCommitment(pinnedState);
        probe.setMode(probe.MODE_EMPTY_REVERT());
        vm.prank(KEEPER);
        vm.expectRevert(bytes(""));
        pinnedGw.triggerTimeoutTransition(pinnedState, pinnedCommit, keccak256("sec.live.pin.empty"));

        probe.setMode(probe.MODE_OOG());
        vm.prank(KEEPER);
        (bool gwOk, bytes memory gwRet) = address(pinnedGw).call{gas: 300_000}(
            abi.encodeCall(AVAKeeperGateway.triggerTimeoutTransition, (pinnedState, pinnedCommit, keccak256("sec.live.pin.oog")))
        );
        require(!gwOk && gwRet.length == 0, "pinned gateway MUST fail closed with empty OOG revert");
        require(
            kernel.getRecognisedStateReference(pinnedState).status == AVACoreTypes.RecognisedStateStatus.Challengeable,
            "pinned state must stay Challengeable under OOG probe"
        );

        // 3. Inner challenge module rejecting stateId == 0 with error data at construction time must
        // still be detected and fail closed on open challenges and empty reverts at runtime.
        probe.setMode(probe.MODE_CUSTOM_REVERT());
        AVALivenessGuard zeroRejectGuard =
            new AVALivenessGuard(kernel, address(0), address(probe), address(0), address(0));
        probe.setMode(probe.MODE_OPEN());
        require(zeroRejectGuard.hasOpenChallenge(pinnedState), "inner rule rejecting id == 0 must detect open challenge");
        probe.setMode(probe.MODE_EMPTY_REVERT());
        vm.expectRevert(bytes(""));
        zeroRejectGuard.hasOpenChallenge(pinnedState);

        probe.setMode(probe.MODE_CUSTOM_REVERT());
        AVALivenessGuard zeroRejectInnerGuard =
            new AVALivenessGuard(kernel, address(probe), address(0), address(0), address(0));
        probe.setMode(probe.MODE_OPEN());
        require(
            zeroRejectInnerGuard.hasOpenChallenge(pinnedState),
            "inner guard rejecting id == 0 must detect open challenge"
        );
        probe.setMode(probe.MODE_EMPTY_REVERT());
        vm.expectRevert(bytes(""));
        zeroRejectInnerGuard.hasOpenChallenge(pinnedState);
    }

    function testHooklessFormChallengeableStateChecksFormationBeforeWriteAndGuardBeforePolicy() public {
        HooklessFormOrderApp spyApp = new HooklessFormOrderApp(APP, kernel);
        HooklessFormOrderGuard spyGuard = new HooklessFormOrderGuard();
        uint64 nextVersion =
            uint64(packageRegistry.getVerifiedPackageContext(packageRegistry.getActivePackageId(APP, REQUEST_WORKFLOW)).version + 1);
        uint256 pkgId = _supersedeWithBindings(nextVersion, _coreBindings(spyApp));
        kernel.bindTransitionGuard(pkgId, address(spyGuard));

        uint256 evId = _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, pkgId, keccak256("hookless.ev"));
        uint256 objId = _registerObjectForPackage(pkgId, evId, keccak256("hookless.obj"));
        uint256 preStateId = kernel.nextRecognisedStateId();
        uint256 preTrId = kernel.nextTransitionId();

        AVAGovernanceKernel.RecognisedStateFormationInput memory formInput =
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256("hookless.form"),
                reasonURI: ""
            });

        // Formation policy must run first and observe unformed storage before guard or transition policy.
        spyApp.configure(preStateId, preTrId, true, true);
        spyGuard.setFailGuard(true);
        vm.prank(VERIFIER_ACTOR);
        vm.expectRevert(abi.encodeWithSelector(HooklessFormOrderApp.FormationPolicyFailed.selector));
        kernel.formChallengeableState(formInput, keccak256("hookless.chal"), "");

        // Transition guard must run before router transition policy on hookless formChallengeableState.
        spyApp.configure(preStateId, preTrId, false, true);
        spyGuard.setFailGuard(true);
        vm.prank(VERIFIER_ACTOR);
        vm.expectRevert(abi.encodeWithSelector(HooklessFormOrderGuard.TransitionGuardFailed.selector));
        kernel.formChallengeableState(formInput, keccak256("hookless.chal"), "");

        // When guard passes, transition policy revert still blocks the combined transition.
        spyGuard.setFailGuard(false);
        vm.prank(VERIFIER_ACTOR);
        vm.expectRevert(abi.encodeWithSelector(HooklessFormOrderApp.TransitionPolicyFailed.selector));
        kernel.formChallengeableState(formInput, keccak256("hookless.chal"), "");

        // Happy path: formation policy sees unformed storage and transition policy sees Provisional + initial transition.
        spyApp.configure(preStateId, preTrId, false, false);
        spyGuard.setFailGuard(false);
        vm.prank(VERIFIER_ACTOR);
        uint256 stateId = kernel.formChallengeableState(formInput, keccak256("hookless.chal"), "");
        AVAGovernanceKernel.RecognisedStateReference memory stateRef = kernel.getRecognisedStateReference(stateId);
        require(stateId == preStateId, "unexpected state id");
        require(stateRef.status == AVACoreTypes.RecognisedStateStatus.Challengeable, "state not Challengeable");
        require(stateRef.lastTransitionId == preTrId + 1, "expected two transitions");
    }

    function testZeroEvidencePolicyRevertsInsteadOfFailingOpen() public {
        uint256 evId = _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, requestPackageId, keccak256("zero.pol.ev"));
        bytes32 subjectId = _authority(ROLE_SOURCE);
        IAVAApplicationModule.GovernedObjectContext memory ctx = IAVAApplicationModule.GovernedObjectContext({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_SOURCE,
            objectTypeKey: OBJECT_TYPE,
            objectCommitment: keccak256("zero.pol.obj"),
            parentObjectId: 0,
            parentObjectTypeKey: bytes32(0),
            parentWorkflowKey: bytes32(0),
            parentPackageId: 0,
            parentSubjectId: bytes32(0),
            subjectId: subjectId,
            evidenceReceiptId: evId,
            disclosurePolicyId: requestPolicyId,
            metadataHash: keccak256("zero.pol.meta"),
            authorityId: subjectId,
            actor: SOURCE_ACTOR
        });
        bytes32[] memory keys = new bytes32[](2);
        keys[0] = AVACapabilityKeys.ATTRIBUTION;
        keys[1] = AVACapabilityKeys.EVIDENCE_POLICY;
        (, address[] memory mods) = packageRegistry.getVerifiedModulesCompact(requestPackageId, keys);
        IAVAAttributionModule attributionMod = IAVAAttributionModule(mods[0]);
        IAVAEvidencePolicyModule evidencePolicyMod = IAVAEvidencePolicyModule(mods[1]);

        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, requestPackageId));
        AVAGovernedObjectValidation.validate(
            evidenceRegistry,
            IAVAEvidencePolicyModule(address(0)),
            appMod,
            attributionMod,
            IAVAFieldPolicyModule(address(0)),
            IAVAAntiAbusePolicyModule(address(0)),
            ctx
        );

        AVAGovernedObjectValidation.validate(
            evidenceRegistry,
            evidencePolicyMod,
            appMod,
            attributionMod,
            IAVAFieldPolicyModule(address(0)),
            IAVAAntiAbusePolicyModule(address(0)),
            ctx
        );

        EvidencePolicyUseHarness harness = new EvidencePolicyUseHarness();
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.UnknownReference.selector, requestPackageId));
        harness.checkAvailable(
            address(0),
            APP,
            REQUEST_WORKFLOW,
            requestPackageId,
            subjectId,
            evId,
            EVIDENCE_TYPE,
            requestPolicyId
        );

        require(
            harness.checkAvailable(
                address(evidencePolicyMod),
                APP,
                REQUEST_WORKFLOW,
                requestPackageId,
                subjectId,
                evId,
                EVIDENCE_TYPE,
                requestPolicyId
            ),
            "valid evidence policy must report available"
        );
    }

    function testValidateChallengePoliciesDisclosureRejectsInactiveAndReviewEvidence() public {
        AVAWorkflowPolicyRouter workflowPolicyRouter = kernel.POLICY_ROUTER();
        uint64 deadline = uint64(block.timestamp + 1 days);
        uint256 stateId = _createRequestState(address(this), RESPONSE, PARAMS, BURDEN, deadline);
        uint256 reqId = _createRequest(
            AVARequestAllocation.RequestInput(stateId, address(this), RESPONSE, PARAMS, BURDEN, deadline)
        );
        _approveRequest(reqId);

        // 1. Control: active ordinary evidence passes direct validateChallengePolicies with validateDisclosure = true.
        uint256 activeEvId =
            _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, requestPackageId, keccak256("disc.direct.active"));
        AVAWorkflowPolicyRouter.ChallengePolicyInput memory input = AVAWorkflowPolicyRouter.ChallengePolicyInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            actionKey: AVACoreTypes.ACTION_FILE_CHALLENGE,
            roleKey: ROLE_SOURCE,
            stage: AVACoreTypes.Stage.Verification,
            objectTypeKey: OBJECT_TYPE,
            challengeId: 0,
            recognisedStateId: stateId,
            actorSubjectId: _authority(ROLE_SOURCE),
            targetSubjectId: _authority(ROLE_SOURCE),
            outcomeKey: bytes32(0),
            targetStatus: AVACoreTypes.RecognisedStateStatus.Challengeable,
            evidenceId: activeEvId,
            disclosurePolicyId: requestPolicyId,
            authorityId: _authority(ROLE_SOURCE),
            decisionHash: bytes32(0),
            actor: SOURCE_ACTOR,
            validateDisclosure: true,
            validateAuthority: false
        });
        workflowPolicyRouter.validateChallengePolicies(input);

        // 2. Revoked ordinary evidence must revert InvalidState(revokedEvId).
        uint256 revokedEvId =
            _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, requestPackageId, keccak256("disc.direct.revoked"));
        vm.prank(SOURCE_ACTOR);
        evidenceRegistry.recordEvidenceLifecycle(
            revokedEvId,
            ROLE_SOURCE,
            _authority(ROLE_SOURCE),
            AVACoreTypes.EvidenceLifecycleKind.Revoke,
            0,
            keccak256("disc.direct.revoke.reason"),
            "sec:revoke"
        );
        input.evidenceId = revokedEvId;
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, revokedEvId));
        workflowPolicyRouter.validateChallengePolicies(input);

        // 3. Core review evidence (isReview == true) must revert InvalidState(reviewEvId).
        uint256 filingEvId = _registerEvidenceForPackage(
            CHALLENGER_ACTOR, ROLE_CHALLENGER, requestPackageId, keccak256("disc.direct.filing")
        );
        vm.prank(CHALLENGER_ACTOR);
        uint256 challengeId = requestAllocation.fileRequestChallenge(
            reqId,
            AVARequestAllocation.ChallengeTarget.Allocation,
            filingEvId,
            ROLE_CHALLENGER,
            _authority(ROLE_CHALLENGER),
            keccak256("disc.direct.challenge")
        );
        uint256 caseId = requestAllocation.correctionReviewCaseIdByChallenge(challengeId);
        IAVACorrectionReview corrections = kernel.CORRECTIONS();
        vm.prank(REVIEWER_ACTOR);
        uint256 reviewEvId = evidenceRegistry.registerReviewEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: requestPackageId,
                roleKey: ROLE_REVIEWER,
                subjectId: _authority(ROLE_REVIEWER),
                commitment: keccak256("disc.direct.review"),
                evidenceTypeHash: EVIDENCE_TYPE,
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(ROLE_REVIEWER),
                uri: "sec:review"
            }),
            corrections,
            caseId
        );
        input.roleKey = ROLE_REVIEWER;
        input.actorSubjectId = _authority(ROLE_REVIEWER);
        input.authorityId = _authority(ROLE_REVIEWER);
        input.actor = REVIEWER_ACTOR;
        input.evidenceId = reviewEvId;
        vm.expectRevert(abi.encodeWithSelector(AVACoreTypes.InvalidState.selector, reviewEvId));
        workflowPolicyRouter.validateChallengePolicies(input);
    }

    // =========================================================================
    // Internal Deterministic Helpers
    // =========================================================================

    function _assertBadErc1271ModesRevert(
        AdversarialERC1271Wallet wallet,
        address target,
        bytes memory callData,
        bytes memory expectedErr
    ) private {
        uint8[7] memory badModes = [
            wallet.MODE_EMPTY_REVERT(),
            wallet.MODE_OOG(),
            wallet.MODE_WRONG_MAGIC(),
            wallet.MODE_SHORT_RETURN(),
            wallet.MODE_OVERSIZED_WRONG_MAGIC(),
            wallet.MODE_REENTRANT_CALL(),
            wallet.MODE_REENTRANT_SSTORE()
        ];
        bytes32 expectedHash = keccak256(expectedErr);
        for (uint256 i; i < badModes.length; ++i) {
            wallet.setMode(badModes[i]);
            vm.prank(RELAYER);
            (bool ok, bytes memory ret) = target.call{gas: 1_000_000}(callData);
            require(!ok && keccak256(ret) == expectedHash, "ERC-1271 bad mode did not revert with expected error");
        }
    }

    function _sampleEvidenceInput(bytes32 subjectId, bytes32 commitment, string memory uri)
        private
        view
        returns (AVAEvidenceRegistry.EvidenceRegistrationInput memory)
    {
        return AVAEvidenceRegistry.EvidenceRegistrationInput({
            appId: APP,
            workflowKey: REQUEST_WORKFLOW,
            packageId: requestPackageId,
            roleKey: ROLE_WALLET,
            subjectId: subjectId,
            commitment: commitment,
            evidenceTypeHash: EVIDENCE_TYPE,
            disclosurePolicyId: requestPolicyId,
            authorityId: subjectId,
            uri: uri
        });
    }

    function _supersedeWithBindings(uint64 version, AVACoreRulePackageRegistry.ModuleBinding[] memory bindings)
        private
        returns (uint256)
    {
        return packageRegistry.supersedeRulePackage(
            _corePackageInput(
                APP,
                REQUEST_WORKFLOW,
                ROLE_PACKAGE,
                _authority(ROLE_PACKAGE),
                version,
                keccak256("request.compatibility"),
                "sec:rules"
            ),
            packageRegistry.getActivePackageId(APP, REQUEST_WORKFLOW),
            bindings
        );
    }

    function _registerEvidenceForPackage(address actor, bytes32 roleKey, uint256 pkgId, bytes32 commit)
        private
        returns (uint256)
    {
        vm.prank(actor);
        return evidenceRegistry.registerEvidence(
            AVAEvidenceRegistry.EvidenceRegistrationInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: pkgId,
                roleKey: roleKey,
                subjectId: _authority(roleKey),
                commitment: commit,
                evidenceTypeHash: EVIDENCE_TYPE,
                disclosurePolicyId: requestPolicyId,
                authorityId: _authority(roleKey),
                uri: "sec:ev"
            })
        );
    }

    function _registerObjectForPackage(uint256 pkgId, uint256 evId, bytes32 commit) private returns (uint256) {
        return _registerObjectForPackageWithMeta(pkgId, evId, commit, commit);
    }

    function _registerObjectForPackageWithMeta(uint256 pkgId, uint256 evId, bytes32 commit, bytes32 metaHash)
        private
        returns (uint256)
    {
        vm.prank(SOURCE_ACTOR);
        return kernel.registerGovernedObject(
            AVAGovernanceKernel.GovernedObjectInput({
                appId: APP,
                workflowKey: REQUEST_WORKFLOW,
                packageId: pkgId,
                roleKey: ROLE_SOURCE,
                objectTypeKey: OBJECT_TYPE,
                objectCommitment: commit,
                parentObjectId: 0,
                subjectId: _authority(ROLE_SOURCE),
                evidenceReceiptId: evId,
                disclosurePolicyId: requestPolicyId,
                metadataHash: metaHash,
                authorityId: _authority(ROLE_SOURCE),
                uri: "sec:obj"
            })
        );
    }

    function _vestObject(uint256 objectId) private returns (uint256 stateId) {
        vm.startPrank(VERIFIER_ACTOR);
        stateId = kernel.formRecognisedState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objectId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode("sec.form", objectId)),
                reasonURI: ""
            })
        );
        kernel.transitionRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Challengeable));
        kernel.vestRecognisedState(_transitionInput(stateId, AVACoreTypes.RecognisedStateStatus.Vested));
        vm.stopPrank();
    }

    function _createChallengeableStateForPackage(uint256 pkgId, bytes32 salt) private returns (uint256 stateId) {
        uint256 evId = _registerEvidenceForPackage(SOURCE_ACTOR, ROLE_SOURCE, pkgId, keccak256(abi.encode("ev", salt)));
        uint256 objId = _registerObjectForPackage(pkgId, evId, keccak256(abi.encode("obj", salt)));
        vm.prank(VERIFIER_ACTOR);
        stateId = kernel.formChallengeableState(
            AVAGovernanceKernel.RecognisedStateFormationInput({
                governedObjectId: objId,
                roleKey: ROLE_VERIFIER,
                authorityId: _authority(ROLE_VERIFIER),
                stage: AVACoreTypes.Stage.Verification,
                status: AVACoreTypes.RecognisedStateStatus.Provisional,
                reasonHash: keccak256(abi.encode("form", salt)),
                reasonURI: ""
            }),
            keccak256(abi.encode("chal", salt)),
            ""
        );
    }

    function _encodeSingleAvabPayload(
        bytes32 obligationId,
        address actor,
        bytes32 expectedSubjectId,
        uint40 selectedAt,
        uint40 dueTick
    ) private pure returns (bytes memory) {
        bytes memory headAndIds = abi.encodePacked(
            uint48(0x415641420101),
            uint16(1),
            obligationId,
            keccak256(abi.encode("terms", obligationId)),
            keccak256(abi.encode("effect", obligationId)),
            bytes32(0),
            bytes32(0)
        );
        bytes memory actorAndMeta = abi.encodePacked(
            actor,
            ROLE_WALLET,
            ACTION_AUTHORISE_BATCH,
            expectedSubjectId,
            uint64(1),
            uint64(1),
            uint64(0),
            selectedAt,
            dueTick,
            uint8(1),
            uint8(0x0f)
        );
        return abi.encodePacked(headAndIds, actorAndMeta);
    }
}
