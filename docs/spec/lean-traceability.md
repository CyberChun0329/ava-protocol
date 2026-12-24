# AVA Protocol — Lean 4 Model-to-Contract Traceability Manifest

The machine-checked results below apply to four abstract state machines in [`formal/lean/`](../../formal/lean/README.md). The tables link model definitions and theorems to clauses of the [AVA Protocol Specification](protocol-spec.md) and to the corresponding Solidity symbols. The [Protocol Traceability Matrix](traceability-matrix.md) maps clauses to implementation tests. [Section 5](#5-abstraction--audit-assumptions-boundary) documents the assumptions and where the model and contracts differ.

[`AxiomAudit.lean`](../../formal/lean/AVAFormal/AxiomAudit.lean) checks the exact axiom list of all 57 exported theorems under Lean `4.36.0`. The build checks those lists through `#guard_msgs in #print axioms`, and CI verifies the separate `#print axioms` output. Each theorem uses only standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound`) or is axiom-free.

## Reading the manifest

Select a model, check its predicates, then read the theorem and its assumptions together.

[Dependencies](#1-axiom-4--recognised-state--causal-dependency-dag) · [Execution](#2-axiom-5--decision-allocation--fenced-execution-separation) · [Correction](#3-axiom-6--corrigible-persistence--non-rewriting-history) · [Delegation](#4-hierarchical-delegation--bounded-sub-delegation-invariants) · [Assumptions](#5-abstraction--audit-assumptions-boundary)

**Example.** In [the execution model](#22-theorems--non-vacuity-witnesses), `consume_impossible_at_or_after_expiry` covers the time condition in [AX5.2](protocol-spec.md#36-axiom-5--decision-allocation--fenced-execution-separation). To check the other conditions and the actual Solidity implementation, follow [the corresponding code and tests](traceability-matrix.md#axiom-5--decision-allocation--fenced-execution-separation).

---

## 1. Axiom 4 — Recognised-State & Causal Dependency DAG

**Lean Module**: [`Axiom4Dependencies.lean`](../../formal/lean/AVAFormal/Axiom4Dependencies.lean)

### 1.1 Types, Constants & Predicates

| Lean Symbol | Spec Clauses | Corresponding Solidity Files & Symbols |
| --- | --- | --- |
| `MAX_DEPENDENCIES` (`16`), `MAX_TRAVERSAL` (`64`) | `AX4.2` | [`AVARecognitionDependencies.sol`](../../src/core/AVARecognitionDependencies.sol) (`MAX_DEPENDENCIES`, `MAX_TRAVERSAL`) |
| `Stage` (`none`, `attribution`, `verification`, `allocation`) | `SM-VERIFY`, `AX4.1` | [`AVACoreTypes.sol`](../../src/core/AVACoreTypes.sol) (`Stage`, `Attribution`, `Verification`, `Allocation`) |
| `RecognisedStateStatus` (`none`, `draft`, `registered`, `provisional`, `challengeable`, `vested`, `frozen`, `downgraded`, `voided`, `restored`) | `SM-VERIFY`, `AX4.1`, `AX4.3` | [`AVACoreTypes.sol`](../../src/core/AVACoreTypes.sol) (`RecognisedStateStatus`, `Draft`, `Registered`, `Provisional`, `Challengeable`, `Vested`, `Frozen`, `Downgraded`, `Voided`, `Restored`) |
| `TransitionKind` (`none`, `initialFormation`, `generic`, `vesting`, `challengeCorrection`, `restoration`, `authorisedRepair`) | `SM-VERIFY`, `AX4.1` | [`AVACoreTypes.sol`](../../src/core/AVACoreTypes.sol) (`TransitionKind`, `InitialFormation`, `Generic`, `Vesting`, `ChallengeCorrection`, `Restoration`, `AuthorisedRepair`) |
| `isInitialStatus`, `isGenericTransition`, `isVestingSource`, `isChallengeTarget`, `isSourceBoundTransition` | `SM-VERIFY` | [`AVACoreTransitionRules.sol`](../../src/core/AVACoreTransitionRules.sol) (`isInitialStatus`, `isGenericTransition`, `isVestingSource`, `isChallengeTarget`, `isSourceBoundTransition`) |
| `isAuthorisedRepairTransition` | `SM-VERIFY`, `AX6.4` | [`AVAGovernanceKernel.sol`](../../src/core/AVAGovernanceKernel.sol) (`applyAuthorisedCorrection`, `InvalidState`) |
| `SourceOccurrence`, `GovernedObject`, `RecognisedState`, `TransitionRecord` | `SM-ATTRIB`, `AX4.1`, `AX4.2` | [`AVACoreTypes.sol`](../../src/core/AVACoreTypes.sol) (`SourceOccurrence`, `GovernedObjectRecord`, `RecognisedStateRecord`, `RecognisedStateTransitionRecord`) |
| `isLiveEligibleStatus`, `edgeLocallyCurrent`, `checkWorklist`, `dependenciesCurrent` | `AX4.2`, `AX4.3` | [`AVARecognitionDependencies.sol`](../../src/core/AVARecognitionDependencies.sol) (`bind`, `bindForVerifiedObject`, `dependenciesCurrent`, `requireCurrent`, `dependenciesCurrentBatch`, `requireAllCurrent`, `InvalidState`), [`AVAEvidenceRegistry.sol`](../../src/core/AVAEvidenceRegistry.sol) (`isEvidenceAvailableForPackage`) |
| `KernelStep` (`registerObject`, `formState`, `transitionState`, `revokeEvidence`) | `SM-ATTRIB`, `SM-VERIFY`, `AX4.1`, `AX4.2`, `AX4.3` | [`AVAGovernanceKernel.sol`](../../src/core/AVAGovernanceKernel.sol) (`registerGovernedObjectWithDependencies`, `formRecognisedState`, `transitionRecognisedState`, `vestRecognisedState`, `requestSourceBoundTransition`, `applyAuthorisedCorrection`, `governedObjects`, `recognisedStates`, `transitions`), [`AVAEvidenceRegistry.sol`](../../src/core/AVAEvidenceRegistry.sol) (`recordEvidenceLifecycle`) |

### 1.2 Proved Theorems & Non-Vacuity Witnesses

| Lean Theorem | Spec Clauses | Property Proved |
| --- | --- | --- |
| `checkWorklist_mem_valid`, `dependsOn_in_passing_worklist`, `transitive_upstream_loss_forces_not_current` | `AX4.3`, `SM-VERIFY` | Every entry in a passing worklist is locally current with ancestor dependencies in a passing worklist at strictly smaller fuel, and any transitive `DependsOn` occurrence of a current object sits in a passing worklist with fuel `≤ MAX_TRAVERSAL`. Consequently, `dependenciesCurrent = false` if the pinned state is missing, is outside `{Vested, Restored}`, has a mismatched `lastTransitionId`, is outside `Verification`, or relies on unavailable evidence. |
| `chain_consumes_fuel`, `traversal_bound_overflow_fails_closed` | `AX4.2`, `AX4.3` | A length-`n` dependency chain starting from an edge in a passing worklist consumes at least `n + 1` units of fuel; consequently, a modelled dependency chain with at least 65 edges returns `dependenciesCurrent = false`. The Solidity traversal budget reverts with `AVACoreTypes.InvalidState` when exceeded. See [§5](#5-abstraction--audit-assumptions-boundary) for how the model and contract count shared ancestors. |
| `live_reliance_blocked_when_not_current` | `AX4.3`, `SM-VERIFY` | Whenever `dependenciesCurrent st objId = false`, no `formState` or live-dependent transition (`Generic`, `Vesting`, `Restoration`) can execute for `objId`. |
| `upstream_transition_never_mutates_descendants` | `AX4.3` | A modelled state transition preserves every governed object and every recognised-state record distinct from the record it transitions. |
| `checkWorklist_frame`, `fresh_reverification_restores_live_reliance` | `AX4.3` | A passing worklist still passes if the new state preserves every existing object and state entry and every evidence-availability value. The re-verification trace needs an eligible verification source whose dependencies satisfy `MAX_DEPENDENCIES` and pass with `MAX_TRAVERSAL - 1` units of fuel. The next object and state IDs must be unused, and the new object ID must exceed the source object ID. The trace pins the new object to that source, forms and vests its verification state, and establishes current dependencies. It preserves the earlier log prefix and the existing state identified by `badStateId`, which may be an invalidated state. |
| `witness_valid_chain_is_current`, `witness_voiding_root_breaks_leaf_without_mutating_history`, `witnessDeepChain_has_chain`, `witness_65_hop_chain_fails_closed` | `AX4.2`, `AX4.3` | Concrete traces show a two-edge chain passing, voiding the root invalidating the leaf while preserving the log prefix, constructing an arbitrary-length chain in `witnessDeepChain`, and a 65-edge chain failing the budget check. |

#### Model structural lemmas

| Lean Lemma | Spec Clauses | Structural Check |
| --- | --- | --- |
| `kernelStep_preserves_history_prefix`, `kernelTrace_preserves_history_prefix` | `AX4.1`, `SM-VERIFY` | The prior transition log remains a prefix of the log after any modelled step or trace (`oldLog <+: newLog`). See [§5.3](#5-abstraction--audit-assumptions-boundary). |

---

## 2. Axiom 5 — Decision, Allocation & Fenced-Execution Separation

**Lean Module**: [`Axiom5ExecutionSeparation.lean`](../../formal/lean/AVAFormal/Axiom5ExecutionSeparation.lean)

### 2.1 Types, Constants & Predicates

| Lean Symbol | Spec Clauses | Corresponding Solidity Files & Symbols |
| --- | --- | --- |
| `OptionKind` (`substantive`, `withhold`, `pause`, `seekEvidence`, `escalate`, `resume`, `close`) | `SM-ALLOC`, `AX5.1` | [`IAVADecisionPolicy.sol`](../../src/core/interfaces/IAVADecisionPolicy.sol) (`Kind`, `Substantive`, `Withhold`, `Pause`, `SeekEvidence`, `Escalate`, `Resume`, `Close`) |
| `DecisionRecord`, `ExecStep.chooseProcedural`, `ExecStep.chooseSubstantiveAndApprove` | `SM-ALLOC`, `AX5.1` | [`AVADecisionRegistry.sol`](../../src/extensions/decisions/AVADecisionRegistry.sol) (`DecisionRecord`, `choose`, `getAdmissibleDecisions`) |
| `AllocationRequest`, `MeaningKey`, `isActiveRequestState` (strict `st.now < req.validUntil`), `isOpenRequest` | `SM-ALLOC`, `AX5.1`, `AX5.2` | [`AVARequestAllocation.sol`](../../src/extensions/requests/AVARequestAllocation.sol) (`RequestRecord`, `StoredRequestRecord`, `approve`, `approveFromDecision`, `validateCurrentSupport`, `validateExecution`, `consume`, `consumeSplit`, `complete`, `completeAttempt`, `consumedRequestIdByMeaning`, `InvalidState`) |
| `ReportKind` (`none`, `failedNoEffect`, `partialEffect`, `outcomeUnknown`, `contradictoryEffect`) | `SM-SPLIT`, `AX5.3` | [`AVAExecutionLifecycle.sol`](../../src/extensions/requests/AVAExecutionLifecycle.sol) (`ReportKind`, `FailedNoEffect`, `PartialEffect`, `OutcomeUnknown`, `ContradictoryEffect`) |
| `SplitDeclaration`, `AttemptRecord`, `AttemptReport`, `RecoveryRecord`, `applyAttemptReport` | `SM-SPLIT`, `AX5.3` | [`AVAExecutionLifecycle.sol`](../../src/extensions/requests/AVAExecutionLifecycle.sol) (`Declaration`, `Attempt`, `AttemptReport`, `Recovery`, `declareSplit`, `begin`, `report`, `authorise`, `recover`, `complete`), [`AVARequestAllocation.sol`](../../src/extensions/requests/AVARequestAllocation.sol) (`declareSplitMode`, `reportAttempt`, `authoriseRecovery`, `consumeRecovery`) |

### 2.2 Theorems & Non-Vacuity Witnesses

| Lean Theorem | Spec Clauses | Property Proved |
| --- | --- | --- |
| `decision_cannot_consume_or_complete` | `AX5.1`, `SM-ALLOC` | Procedural or substantive option choice leaves `consumed`, `completed`, and `effectHash` unchanged on every existing allocation request. |
| `consumption_requires_approval_live_support_window_and_binding` | `AX5.1`, `AX5.2` | Both `consumeStandard` and `consumeSplit` require an allocator, live support, and `st.now < req.validUntil`. They require an open, unconsumed request and an unused meaning key. Open requests are neither cancelled, withdrawn, superseded nor completed. The call must match the request’s `responseClass`, `parametersHash` and executor. |
| `consume_impossible_at_or_after_expiry` | `AX5.2` | Once `req.validUntil ≤ st.now` (including exact equality `st.now = req.validUntil`), consumption is impossible in both standard and split modes (matching `block.timestamp >= record.validUntil` revert). |
| `consumed_preserved_step`, `consumed_preserved_star`, `no_double_consumption`, `consumed_meaning_preserved_star` | `AX5.1`, `AX5.2` | Across modelled `ExecStar` traces, a consumed request stays consumed and its recorded `consumedMeaning` entry remains set. A request or meaning key already consumed cannot be consumed again. |
| `split_retry_admissible_iff_failed_no_effect` | `AX5.3`, `SM-SPLIT` | Given an allocated request and an unfrozen, incomplete split declaration with no live attempt, the model permits recovery authorisation exactly for `FailedNoEffect`, subject to the remaining conditions. The report must be latest, match the request and its latest attempt, and have no prior recovery. The reviewer must be authorised and distinct from the allocator and executor. The next recovery ID must be nonzero. Solidity also checks decision evidence and policy. See [§5](#5-abstraction--audit-assumptions-boundary). |
| `freezing_report_sets_frozen`, `freezing_report_retires_distinct_live_attempt`, `frozen_preserved_step`, `frozen_preserved_star`, `uncertain_report_permanently_blocks_retry_and_completion` | `AX5.3`, `SM-SPLIT` | A modelled `PartialEffect`, `OutcomeUnknown`, or `ContradictoryEffect` report freezes the declaration, clears `liveAttemptId`, and retires any distinct live attempt. The freeze persists across all `ExecStar` traces. The frozen declaration blocks `authoriseRecovery`, `consumeRecovery`, and `completeAttempt` throughout those traces. |
| `witness_failed_no_effect_recovery_reaches_completion`, `witness_exact_expiry_blocks_consume` | `AX5.2`, `AX5.3` | One concrete `FailedNoEffect` retry trace reaches completion with `effectHash = some 777`. A separate witness shows that exact expiry at `now = validUntil` blocks consumption. |

---

## 3. Axiom 6 — Corrigible Persistence & Non-Rewriting History

**Lean Module**: [`Axiom6CorrectionPersistence.lean`](../../formal/lean/AVAFormal/Axiom6CorrectionPersistence.lean)

### 3.1 Types, Constants & Predicates

| Lean Symbol | Spec Clauses | Corresponding Solidity Files & Symbols |
| --- | --- | --- |
| `TargetKind` (`source`, `allocation`, `effect`, `procedure`), `ReviewOutcome` (`none`, `affirmed`, `withdrawn`, `residual`, `compensate`, `evidenceUnavailable`, `targetChanged`) | `SM-CORR`, `AX6.1`, `AX6.2`, `AX6.3`, `AX6.4` | [`IAVACorrectionReview.sol`](../../src/core/interfaces/IAVACorrectionReview.sol) (`TargetKind`, `Outcome`, `Affirmed`, `Withdrawn`, `Residual`, `Compensate`, `EvidenceUnavailable`, `TargetChanged`) |
| `RecognisedFinding`, `CorrectionCase`, `ReviewRecord`, `isNonConflictedReviewer`, `currentTargetVersion`, `outcomePreconditionsHold` | `SM-CORR`, `AX6.1`, `AX6.4` | [`AVACorrectionRegistry.sol`](../../src/core/AVACorrectionRegistry.sol) (`StoredCaseRecord`, `StoredReviewRecord`, `StoredRecognisedFinding`, `registerCase`, `recordFinding`, `review`, `sourceRepair`, `supersededByFindingId`), [`AVACoreTypes.sol`](../../src/core/AVACoreTypes.sol) (`ACTION_REVIEW_CORRECTION`, `ACTION_AUTHORISE_REQUEST_REMEDY`, `NotAuthorised`), [`AVAChallengeExtension.sol`](../../src/extensions/challenge/AVAChallengeExtension.sol) (`correctionTargetVersion`), [`AVARequestSupport.sol`](../../src/extensions/requests/AVARequestSupport.sol) (`validateCoreReviewTerms`) |
| `ChallengeStatus`, `CorrStep.screenChallenge` | `SM-CORR`, `AX6.2` | [`AVAChallengeExtension.sol`](../../src/extensions/challenge/AVAChallengeExtension.sol) (`ChallengeStatus`, `screenChallenge`, `_validateStoredChallengePolicies`, `_registerCorrectionCase`, `resolveChallengeWithEvidence`, `applyCorrectionReview`) |
| `DomainHooks`, `obstructiveDomainHooks`, `CorrStep.registerReviewEvidence`, `CorrStep.independentReview` | `AX6.4`, `SM-CORR` | [`AVAEvidenceRegistry.sol`](../../src/core/AVAEvidenceRegistry.sol) (`registerReviewEvidence`, `registerCorrectionEvidence`), [`AVACorrectionRegistry.sol`](../../src/core/AVACorrectionRegistry.sol) (`canRegisterEvidence`, `review`, `sourceRepair`), [`AVAGovernanceKernel.sol`](../../src/core/AVAGovernanceKernel.sol) (`applyAuthorisedCorrection`) |
| `CompensationRecord`, `CorrStep.fundCompensation`, `CorrStep.claimCompensation` | `AX6.3`, `SM-CORR` | [`AVARequestAllocation.sol`](../../src/extensions/requests/AVARequestAllocation.sol) (`CompensationRecord`, `applyCorrectionReview`, `resolveRequestChallenge`, `fundCompensation`, `claimCompensation`, `getCompensation`, `ACTION_AUTHORISE_REMEDY`) |

### 3.2 Proved Theorems & Non-Vacuity Witnesses

| Lean Theorem | Clauses and property proved |
| --- | --- |
| `corrStep_preserves_existing_records`, `corrTrace_preserves_existing_records` | `AX6.1`<br>Under fresh-slot and single-supersession preconditions ([§5.3](#5-abstraction--audit-assumptions-boundary)), no `CorrStep` or `CorrTrace` overwrites or deletes existing entries in `reviews`, `findings`, `supersededByFinding`, or `reviewEvidenceCase`. |
| `obstructive_domain_blocks_ordinary_transitions` | `AX6.4`<br>Under `obstructiveDomainHooks` (modeled ordinary-path domain policy, transition guard, post-transition hook, and ordinary evidence policy all returning `false`), no ordinary transition can fire. |
| `affirmed_and_targetChanged_mutually_exclusive_non_procedure` | `SM-CORR`, `AX6.1`<br>Under the Lean model's `outcomePreconditionsHold` predicate, on any non-`Procedure` case (`Source`, `Allocation`, `Effect`), `Affirmed` (current and original target versions match) and `TargetChanged` (the versions differ) are mutually exclusive in every modelled state. See [§5](#5-abstraction--audit-assumptions-boundary) for the additional Solidity post-withdrawal same-version `Allocation` closure branch covered by Foundry tests. |
| `independent_source_repair_reachable_under_total_obstruction`, `independent_non_compensate_review_reachable_under_obstruction` | `AX6.4`, `SM-CORR`<br>Independent review remains reachable under the conditions [below](#review-when-ordinary-checks-block-progress). |
| `conflicted_actor_excluded_from_independent_review` | `AX6.4`<br>Any actor equal to `originalActor`, `challenger`, or `affectedActor` is excluded from both `registerReviewEvidence` and `independentReview`. |
| `compensation_authority_and_settlement_barrier` | `AX6.3`<br>A modelled `Compensate` review requires the separate `ACTION_AUTHORISE_REQUEST_REMEDY` permission and a completed `Effect` target. The review creates an authorised record with `funded = false` and `paid = false`. Funding and payout have separate steps. Other review outcomes leave all compensation records unchanged. |
| `screening_and_neutral_outcomes_record_no_merits_finding` | `AX6.2`<br>Screening creates a case with `findingId = none`. An `EvidenceUnavailable` or `TargetChanged` review creates a review record with `findingId = none` and leaves the existing `findings` map unchanged. |
| `witness_independent_repair_beats_captured_domain`, `witness_compensation_barrier_and_separate_settlement` | `AX6.3`, `AX6.4`<br>Under `obstructiveDomainHooks`, ordinary resolution is blocked, conflicted actor `1` is excluded, and independent reviewer `4` reaches `Voided`. A separate witness shows reviewer `4` denied compensation authority and reviewer `5` authorising compensation, followed by funding and claim settlement. |

#### Review when ordinary checks block progress

The two reachability theorems assume a pending registered case, unused slots, and a reviewer with fixed authority and no conflict. Source cases must already be in `AdmissibilityScreening`. Each trace preserves the history prefix. When the ordinary hooks block transitions, the available path depends on the outcome and its preconditions.

- **Source repair** registers review evidence and voids an eligible target at its original version.
- **Affirmed and Residual** register review evidence before review.
- **EvidenceUnavailable and TargetChanged** take one review step with zero evidence ID and no finding.

See [the model assumptions](#5-abstraction--audit-assumptions-boundary).

#### Model structural lemmas

| Lean Lemma | Spec Clauses | Structural Check |
| --- | --- | --- |
| `corrStep_preserves_history_prefix`, `corrTrace_preserves_history_prefix` | `AX6.1` | The prior history log remains a prefix of the log after any modelled step or trace (`oldHistory <+: newHistory`). See [§5.3](#5-abstraction--audit-assumptions-boundary). |
| `realised_effect_never_erased` | `AX6.1`, `AX6.3` | The model fixes `effectCompleted` and `effectHash` as read-only fields across correction steps, so they remain unchanged on a `CorrTrace`. See [§5.3](#5-abstraction--audit-assumptions-boundary) for how to assess storage behaviour. |

---

## 4. Hierarchical Delegation — Bounded Sub-Delegation Invariants

**Lean Module**: [`HierarchicalDelegation.lean`](../../formal/lean/AVAFormal/HierarchicalDelegation.lean)

### 4.1 Types, Constants & Predicates

| Lean Symbol | Spec Clauses | Corresponding Solidity Files & Symbols |
| --- | --- | --- |
| `MAX_DELEGATION_DEPTH` (`4`) | `AX7.2`, `BND-3` | [`AVAHierarchicalDelegation.sol`](../../src/extensions/delegation/AVAHierarchicalDelegation.sol) (`MAX_DELEGATION_DEPTH`) |
| `MandateInput`, `Mandate`, `DelegationState` | `AX7.2`, `BND-3` | [`AVAHierarchicalDelegation.sol`](../../src/extensions/delegation/AVAHierarchicalDelegation.sol) (`MandateInput`, `Mandate`, `StoredMandate`, `mandates`, `principalEpoch`, `nextMandateId`) |
| `chainIds`, `checkChainActive`, `isChainActive`, `delegateUnusedOnChain` | `AX7.2`, `BND-3` | [`AVAHierarchicalDelegation.sol`](../../src/extensions/delegation/AVAHierarchicalDelegation.sol) (`getMandateChain`, `isMandateActive`, `_isChainActive`) |
| `bumpChainUsedCount`, `subtreeExecutionCount` | `AX7.2`, `BND-3` | [`AVAHierarchicalDelegation.sol`](../../src/extensions/delegation/AVAHierarchicalDelegation.sol) (`_finalizeL2Consumption`, `usedCount`, `maxUses`) |
| `DelegStep` (`createRootMandate`, `subDelegate`, `executeDelegated`, `revokeMandate`, `freezeMandate`, `bumpPrincipalEpoch`, `advanceTime`) | `AX7.2`, `BND-3` | [`AVAHierarchicalDelegation.sol`](../../src/extensions/delegation/AVAHierarchicalDelegation.sol) (`grantRootMandate`, `grantSubMandate`, `_grantMandate`, `consumeExecution`, `consumeSignedExecution`, `_validateL2Preconditions`, `_finalizeL2Consumption`, `revokeMandate`, `renounceMandate`, `freezeMandate`, `bumpPrincipalEpoch`) |

### 4.2 Proved Theorems & Non-Vacuity Witnesses

| Lean Theorem | Spec Clauses | Property Proved |
| --- | --- | --- |
| `delegStep_preserves_wellFormed`, `delegTrace_preserves_wellFormed` | `AX7.2`, `BND-3` | Inductive state invariant `WellFormed` (bounded depth, strict parent ordering, L1/L2 quota discipline, exact subtree execution-log accounting, epoch monotonicity) holds in `emptyState` and is preserved across every `DelegStep` and arbitrary multi-step `DelegTrace`. |
| `depth_bounded_and_chain_terminates`, `strict_parent_order_and_dag_acyclicity` | `AX7.2`, `BND-3` | In a well-formed model state, every mandate has depth at most four. Its `chainIds` list contains `depth + 1` strictly decreasing IDs and ends at the root. Each non-root mandate has `parentMandateId < id`. For a proper ancestor `a` of `d`, `a < d` and `ma.depth < md.depth`, while `md.maxSubDelegationDepth < ma.maxSubDelegationDepth`. Distinct mandates cannot form a cycle. |
| `ancestor_monotonic_narrowing` | `AX7.2`, `BND-3` | In a well-formed model state, the descendant retains the ancestor’s root lineage (`rootMandateId`, `rootPrincipalAccount`, `principalSubjectId`, `principalEpoch`, `appId`) and any nonzero `workflowKey`, `scopeHash`, or `exactCallHash`. It can only narrow the validity window and sub-delegation depth, and its `maxUses` stays within the quota of an L2 ancestor. It cannot re-enable `allowOffchainReceipts` if an ancestor disabled it. |
| `ancestor_iff_mem_chainIds`, `subtree_quota_conservation`, `exhausted_ancestor_blocks_descendant_execution` | `AX7.2`, `BND-3` | `AncestorOf st a d` holds exactly when `a ∈ chainIds st d`, including `d` itself. On traces from `emptyState`, total executions through an L2 mandate’s subtree equal its `usedCount` and stay within its `maxUses`. Once an L2 ancestor exhausts its quota, the chain is inactive for execution and further sub-delegation. |
| `invalidation_persists_trace`, `revoked_or_frozen_ancestor_permanently_blocks_subtree`, `epoch_bump_permanently_blocks_subtree` | `AX7.2`, `BND-3` | On traces from a well-formed state, revocation and freeze persist, lineage pointers stay fixed, and principal epochs never decrease. If an ancestor is revoked or frozen, or if the current root principal epoch exceeds the recorded epoch, the affected mandates stay inactive for execution and sub-delegation. |
| `witness_multi_hop_narrowing_and_quota_conservation`, `witness_revoke_freeze_and_epoch_bump_block_descendant` | `AX7.2`, `BND-3` | A root with `maxUses = 2` has two children with combined `maxUses = 4` and a grandchild at depth two. Two executions exhaust the root and block both branches despite unused local quota. A second witness shows that revoking the intermediate mandate, freezing the root, or advancing the root principal’s epoch each blocks that depth-two descendant. |

---

## 5. Abstraction & Audit Assumptions Boundary

Lean proves properties of the abstract state machines imported by [`formal/lean/AVAFormal/`](../../formal/lean/AVAFormal.lean). Contract and integration tests exercise the implementation, including interactions across contracts. The items below identify where the proof assumptions meet those checks and where deployment conditions apply.

1. **Case screening.** The independent review theorems start with a pending registered case. A source challenge must already be in `AdmissibilityScreening`. On-chain, initial policy checks can prevent registration. [`AVAChallengeExtension.screenChallenge`](../../src/extensions/challenge/AVAChallengeExtension.sol#L396-L459) runs `_validateStoredChallengePolicies` before `_registerCorrectionCase`.

2. **Reviewer authority.** Lean holds `CorrState.hasReviewAuth` fixed. An on-chain review needs current [`ACTION_REVIEW_CORRECTION`](../../src/core/AVACoreTypes.sol) permission. Application and root administrators can revoke it through `setPermission` or `setPermissions` in [`AVAAuthorityMatrix.sol`](../../src/core/AVAAuthorityMatrix.sol). Custody of `applicationAdmin`, including use of a multisig or timelock, is a deployment control. [Network profiles](../trust-tiers.md) describes administration and custody. [`CoreCorrectionReview.t.sol`](../../test/CoreCorrectionReview.t.sol) covers revoked reviewer permission and neutral closure without review evidence.

3. **History and record preservation.** The Lean correction steps require unused slots for new review, finding and review-evidence records. A finding can be superseded once. [`AVACorrectionRegistry.sol`](../../src/core/AVACorrectionRegistry.sol) allocates review and finding IDs with `nextReviewId` and `nextFindingId` and checks `supersededByFindingId[previous] == 0`.

   The history lemmas follow from the model’s append-only lists, and `realised_effect_never_erased` follows from its read-only effect fields. In Solidity, `recognisedStates`, `requests` and `challenges` update in place. Contract review and Foundry tests cover how historical records are preserved alongside those updates.

4. **Composition and recovery checks.** `KernelStep`, `ExecStep`, `CorrStep`, and `DelegStep` have separate state spaces. The execution model represents dependency and execution-support checks through `AllocationRequest.supportLive`. The correction model takes completion and the effect hash as inputs. The delegation model abstracts the authority matrix, action configuration and external delegation policies.

   Solidity checks the recovery reason, scoped decision evidence and policy, including restoration policy, at authorisation. Recovery consumption and completion of a recovered attempt recheck the decision and relevant live authority and support. [`ExecutionRecovery.t.sol`](../../test/ExecutionRecovery.t.sol) covers stale reports, revoked permission, unavailable decision evidence, expiry and restoration-policy rejection.

5. **Delegated signatures and execution quotas.** The model’s depth, ordering, narrowing and invalidation properties cover L1 and L2. L1 mandates allow off-chain receipts and have `allowOffchainReceipts = true` and `maxUses = 0`. [`AVAHierarchicalDelegation.sol`](../../src/extensions/delegation/AVAHierarchicalDelegation.sol) checks their ERC-1271 signatures through the read-only `isValidHierarchicalL1Signature` path. The L2 paths `consumeExecution` and `consumeSignedExecution` update quotas through `_finalizeL2Consumption`. Foundry tests cover `_isDisallowedRootGranter`, `usedExecutionNonces` and the implementation’s integer bounds.

6. **Shared-ancestor traversal.** Lean’s `checkWorklist` charges every edge visit. Solidity’s `AVARecognitionDependencies._traverseDag` uses a call-local `expanded` array and expands each ancestor object once. A simple chain costs one unit per edge in both. A shared graph can exhaust Lean’s `MAX_TRAVERSAL = 64` budget sooner because the model can revisit edges below a shared ancestor. The theorem applies to the model’s traversal. [`RecognitionDependencies.t.sol`](../../test/RecognitionDependencies.t.sol) checks exact pins and ancestor loss on a diamond and rejects the first over-budget chain.

7. **Gas and resource limits.** Lean bounds logical fan-out (`16`), traversal count (`64`) and delegation depth (`4`). EVM gas, cold and warm storage access, block gas limits and call depth depend on the implementation. [`AdversarialDependencyCost.t.sol`](../../test/AdversarialDependencyCost.t.sol) measures the cost of checks over several graph shapes.

8. **Atomicity and reentrancy.** Lean treats each step as atomic. Solidity review covers protection across calls through `nonReentrantTransition`, `nonReentrantEscrow`, `nonReentrantLifecycle`, `ACTIVE_REVIEW_ID_SLOT`, `EXECUTING_LOCK_SLOT`, and `ACTIVE_CHOOSE_PROOF_SLOT`, including the use of EIP-1153 transient storage.

9. **Assembly, storage and ABI encoding.** Lean works with algebraic structures and `Nat` identifiers. Foundry tests address representation details such as packed `uint40`, `uint48` and `uint64` fields, the `singleDep` 128/64-bit encoding, visited-node deduplication, custom return data and bit-width overflow checks.

10. **Cryptography and signatures.** Lean represents identities and commitments with opaque identifiers, and authorisation with authority and policy predicates. The implementation relies on hash collision resistance, domain-separated commitments, EIP-712 digest binding, ECDSA recovery and ERC-1271 checks.

11. **Tokens and adapters.** Lean models funding, claiming and completion as state transitions. On-chain, `AVARequestCompensation.fund` and `claim` check exact token balance changes. `AVAExecutionLifecycle.complete` checks the `IAVAFencedSplitExecutor` code and configuration against the values recorded in the declaration.

12. **External mediation and liveness.** Deployments must ensure that external systems reject out-of-band execution and prevent duplicate effects (`AX5.4`). [External effects](external-effects.md) details those controls. Progress depends on funded reviewers retaining permission and submitting transactions under the authority and timing constraints (`AX1.3`, `BND-1`). [Network profiles](../trust-tiers.md) covers operational roles and custody.

13. **Post-withdrawal same-version allocation closure.** Lean's `outcomePreconditionsHold` allows same-version `TargetChanged` only for `Procedure` cases where `procedureTargetCurrent` is `false`, so `affirmed_and_targetChanged_mutually_exclusive_non_procedure` proves mutual exclusion from version equality versus inequality in the abstract model. On-chain, [`AVACorrectionRegistry.sol`](../../src/core/AVACorrectionRegistry.sol#L413-L437) (`review`, `TargetKind`, `Outcome`, `TargetChanged`, `withdrawalResolutionIdByRequest`) also allows an already-withdrawn `Allocation` to close neutrally under same-version `TargetChanged` with zero finding, while [`AVARequestSupport.sol`](../../src/extensions/requests/AVARequestSupport.sol#L239-L267) (`validateCoreReviewTerms`, `withdrawalId`) rejects `Affirmed` on any already-withdrawn `Allocation` to preserve mutual exclusion. [`RequestCorrections.t.sol`](../../test/RequestCorrections.t.sol#L1292-L1475) (`testCoreReviewCannotAffirmAlreadyWithdrawnAllocation`, `testCoreReviewTargetChangedClosesPostWithdrawalAllocationNeutrally`) verifies both branches against the live contracts.

14. **Permission revocation epochs.** Lean models authority checks abstractly without tracking a per-permission revocation counter. On-chain, [`AVAAuthorityMatrix.sol`](../../src/core/AVAAuthorityMatrix.sol) packs a monotonic `uint64 revocationEpoch` alongside the `allowed` flag for each `(appId, roleKey, actionKey)` slot (incrementing only on `true -> false` revocation, never on restore or no-op writes) and exposes `permissionState` and `revocationEpochOf`. [`AuthorityPermissionEpoch.t.sol`](../../test/AuthorityPermissionEpoch.t.sol) and [`CommitmentExtensions.t.sol`](../../test/CommitmentExtensions.t.sol) verify epoch monotonicity, slot packing, and uninterrupted-authority checks.

15. **Cross-workflow decision-package compatibility.** Lean's [`Axiom4Dependencies.lean`](../../formal/lean/AVAFormal/Axiom4Dependencies.lean) abstracts package compatibility across decision workflows. On-chain, [`AVARecognitionDependencies.sol`](../../src/core/AVARecognitionDependencies.sol) (`_sourceBaseCurrent` and `_validateWaveStates`) still requires the source state's own `packageId` to match `(sourceAppId, sourceWorkflowKey)`, while allowing the pinned transition's `decisionPackageId` (for example, a cross-workflow challenge restoration) to belong to a sibling workflow when `decisionAppId == sourceAppId` and `decisionCompat == rulesCompat`. [`ChallengeLifecycle.t.sol`](../../test/ChallengeLifecycle.t.sol#L1296-L1348) (`testCrossWorkflowRestoredStateCanBePinnedAsDependency`) covers single and batch dependency pinning of a cross-workflow restored state.

16. **Per-state transition chain link.** Lean's [`Axiom4Dependencies.lean`](../../formal/lean/AVAFormal/Axiom4Dependencies.lean) models transition history as a global append-only prefix list (`kernelStep_preserves_history_prefix`). On-chain, [`AVAGovernanceKernel.sol`](../../src/core/AVAGovernanceKernel.sol) additionally packs a `uint40 previousStateTransitionId` back-pointer into free bits of `StoredTransition` slot 5 on every transition write and exposes `getRecognisedStateTransitionLink(uint256)`. This additive read-only metadata preserves the global append-only history prefix while letting [`AVANoticeObligationExtension.sol`](../../src/extensions/commitment/AVANoticeObligationExtension.sol) traverse one recognised state's own transition history within a bounded 64-hop budget without interference from unrelated states or applications. [`CommitmentExtensions.t.sol`](../../test/CommitmentExtensions.t.sol) verifies per-state chain integrity and [`RuntimeSizeAndStoragePacking.t.sol`](../../test/RuntimeSizeAndStoragePacking.t.sol) verifies `AVAGovernanceKernel` and commitment-extension bytecode headroom.
