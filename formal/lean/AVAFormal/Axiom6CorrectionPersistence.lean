import AVAFormal.Axiom4Dependencies

/-!
# Axiom 6 — Corrigible Persistence & Non-Rewriting History

Machine-checked Lean 4 formalization of AVA Protocol Axiom 6 (`AX6.1`, `AX6.2`, `AX6.3`, `AX6.4`,
`SM-CORR`), modeling:

- `src/core/interfaces/IAVACorrectionReview.sol` (`TargetKind`, `Outcome`, `RecognisedFinding`)
- `src/core/AVACorrectionRegistry.sol` (`registerCase`, `recordFinding`, `review`, `sourceRepair`,
  `_requireReviewer` conflict exclusion, `ACTION_REVIEW_CORRECTION`,
  `ACTION_AUTHORISE_REQUEST_REMEDY`)
- `src/core/AVAGovernanceKernel.sol` (`applyAuthorisedCorrection` bypassing domain policy,
  transition guard, and post-transition hook)
- `src/core/AVAEvidenceRegistry.sol` (`registerReviewEvidence` bypassing domain evidence policy)
- `src/extensions/challenge/AVAChallengeExtension.sol` (`ChallengeStatus`, `screenChallenge`,
  `correctionTargetVersion`, `resolveChallengeWithEvidence`, `applyCorrectionReview`)
- `src/extensions/requests/AVARequestAllocation.sol` & `AVARequestSupport.sol`
  (`fileRequestChallenge`, `resolveRequestChallenge`, `applyCorrectionReview`,
  `validateCoreReviewTerms`, `fundCompensation`, `claimCompensation`, `CompensationRecord`)

Lean checks the model theorems. `AVAFormal/AxiomAudit.lean` records their axiom dependencies.

## Model assumptions

1. The independent review theorems start from a registered pending case. For source cases,
   the challenge must already be in `AdmissibilityScreening`. On-chain,
   `AVAChallengeExtension.screenChallenge` runs `_validateStoredChallengePolicies` before
   `_registerCorrectionCase`, so initial screening policy can prevent case registration.
2. The model fixes `hasReviewAuth` through each trace. On-chain, application and root
   administrators can revoke `ACTION_REVIEW_CORRECTION` through `AVAAuthorityMatrix.setPermission`
   and `setPermissions`. Completing a pending review depends on the reviewer retaining authority.
3. The model assumes unused slots for each new review, finding and review-evidence record.
   Superseding a finding also requires an unused supersession entry for that finding.
   `AVACorrectionRegistry.sol` uses `nextReviewId` and `nextFindingId` for new IDs and checks
   `supersededByFindingId[previous] == 0`. The preservation theorems use the model's step
   conditions. Its history-prefix and effect-preservation results follow from an append-only
   log and read-only effect fields. The contract implementations update live
   `recognisedStates`, `requests` and `challenges` mappings in place.
-/

namespace AVAFormal.Axiom6

open AVAFormal.Axiom4 (RecognisedStateStatus TransitionKind isChallengeTarget isGenericTransition)

/-- Corresponds to `IAVACorrectionReview.TargetKind`. -/
inductive TargetKind where
  | source
  | allocation
  | effect
  | procedure
  deriving DecidableEq, Repr

/-- Corresponds to `IAVACorrectionReview.Outcome`. -/
inductive ReviewOutcome where
  | none
  | affirmed
  | withdrawn
  | residual
  | compensate
  | evidenceUnavailable
  | targetChanged
  deriving DecidableEq, Repr

/-- Outcomes for which the model requires evidence linked to the case and a finding.
    `AVACorrectionRegistry.review` can record or reference a recognised finding. -/
def isSubstantiveOutcome (o : ReviewOutcome) : Bool :=
  match o with
  | .affirmed | .withdrawn | .residual | .compensate => true
  | .none | .evidenceUnavailable | .targetChanged => false

/-- Neutral outcomes that close a case without recording a merits finding (`AX6.2`). -/
def isNeutralOutcome (o : ReviewOutcome) : Bool :=
  match o with
  | .evidenceUnavailable | .targetChanged => true
  | _ => false

/-- Corresponds to `AVAChallengeExtension.ChallengeStatus`. -/
inductive ChallengeStatus where
  | none
  | concernFiled
  | admissibilityScreening
  | resolved
  | restorationAvailable
  | closed
  deriving DecidableEq, Repr

/-- Policy, guard, post-transition and evidence predicates for ordinary transitions.
    On-chain, `AVAChallengeExtension.screenChallenge` applies separate policy checks before
    registering a correction case. -/
structure DomainHooks where
  domainPolicyAllows : Nat → Bool
  transitionGuardAllows : Nat → Bool
  postHookAllows : Nat → Bool
  ordinaryEvidencePolicyAllows : Nat → Bool

/-- Reject every ordinary transition policy, guard, post-transition and evidence check. -/
def obstructiveDomainHooks : DomainHooks :=
  { domainPolicyAllows := fun _ => false
    transitionGuardAllows := fun _ => false
    postHookAllows := fun _ => false
    ordinaryEvidencePolicyAllows := fun _ => false }

/-- Finding tied to a case, claim, scope of use, burden and supporting evidence. -/
structure RecognisedFinding where
  id : Nat
  caseId : Nat
  claimHash : Nat
  useScopeHash : Nat
  burdenHash : Nat
  evidenceId : Nat
  supersedesFindingId : Option Nat
  independentReview : Bool
  deriving DecidableEq, Repr

/-- Finding submission payload (`IAVACorrectionReview.FindingInput`). -/
structure FindingSubmission where
  claimHash : Nat
  useScopeHash : Nat
  burdenHash : Nat
  supersedesFindingId : Option Nat
  deriving DecidableEq, Repr

/-- Accepted correction case (`AVACorrectionRegistry.StoredCaseRecord`). -/
structure CorrectionCase where
  id : Nat
  originCaseId : Nat
  kind : TargetKind
  targetId : Nat
  originalTargetVersion : Nat
  originalActor : Nat
  challenger : Nat
  affectedActor : Nat
  reviewId : Option Nat
  findingId : Option Nat
  deriving DecidableEq, Repr

/-- Independent correction review record (`AVACorrectionRegistry.StoredReviewRecord`). -/
structure ReviewRecord where
  id : Nat
  caseId : Nat
  outcome : ReviewOutcome
  actor : Nat
  evidenceId : Nat
  findingId : Option Nat
  deriving DecidableEq, Repr

/-- Separate compensation escrow record (`AVARequestAllocation.CompensationRecord`). -/
structure CompensationRecord where
  caseId : Nat
  asset : Nat
  recipient : Nat
  amount : Nat
  authorised : Bool
  funded : Bool
  paid : Bool
  deriving DecidableEq, Repr

/-- Unified append-only protocol audit log entry (`AX6.1`). -/
inductive HistoryEntry where
  | stateTransition (stateId : Nat) (fromStatus toStatus : RecognisedStateStatus)
      (kind : TransitionKind) (transitionId : Nat)
  | challengeScreened (challengeId caseId : Nat)
  | challengeReviewClosed (challengeId caseId : Nat) (outcome : ReviewOutcome)
  | reviewEvidenceRegistered (evidenceId caseId actor : Nat)
  | findingRecorded (findingId caseId : Nat) (supersedes : Option Nat) (independent : Bool)
  | reviewRecorded (reviewId caseId : Nat) (outcome : ReviewOutcome) (actor : Nat)
  | compensationAuthorised (caseId asset recipient amount : Nat)
  | compensationFunded (caseId funder : Nat)
  | compensationClaimed (caseId recipient : Nat)
  deriving DecidableEq, Repr

/-- Combined state for Axiom 6 correction, challenge, kernel repair, and compensation escrow. -/
structure CorrState where
  hooks : DomainHooks
  stateStatus : Nat → RecognisedStateStatus
  stateLastTransitionId : Nat → Nat
  requestLastResolutionId : Nat → Nat
  requestConsumed : Nat → Bool
  requestWithdrawn : Nat → Bool
  procedureVersion : Nat → Nat
  procedureTargetCurrent : Nat → Bool
  challengerActive : Nat → Bool
  filingEvidenceAvailable : Nat → Bool
  effectCompleted : Nat → Bool
  effectHash : Nat → Option Nat
  challengeStatus : Nat → ChallengeStatus
  cases : Nat → Option CorrectionCase
  reviews : Nat → Option ReviewRecord
  findings : Nat → Option RecognisedFinding
  supersededByFinding : Nat → Option Nat
  compensations : Nat → Option CompensationRecord
  reviewEvidenceCase : Nat → Option Nat
  history : List HistoryEntry
  hasReviewAuth : Nat → Bool       -- `AVACoreTypes.ACTION_REVIEW_CORRECTION`
  hasRemedyAuth : Nat → Bool       -- `AVACoreTypes.ACTION_AUTHORISE_REQUEST_REMEDY`
  hasOrdinaryAuth : Nat → Bool     -- ordinary transition / challenge resolution authority
  nextTransitionId : Nat
  nextCaseId : Nat
  nextReviewId : Nat
  nextFindingId : Nat
  nextEvidenceId : Nat

/-- Update a functional map at a single `Nat` key. -/
def natUpdate {α : Type} (f : Nat → α) (k : Nat) (v : α) : Nat → α :=
  fun x => if x = k then v else f x

/-- Exclude the original actor, challenger and affected actor from independent review.
    `AVACorrectionRegistry._requireReviewer` checks conflicts on-chain. -/
def isNonConflictedReviewer (c : CorrectionCase) (actor : Nat) : Prop :=
  actor ≠ c.originalActor ∧ actor ≠ c.challenger ∧ actor ≠ c.affectedActor

/-- Current version of a case target (`IAVACorrectionReviewOrigin.correctionTargetVersion`). -/
def currentTargetVersion (st : CorrState) (c : CorrectionCase) : Nat :=
  match c.kind with
  | .source => st.stateLastTransitionId c.targetId
  | .allocation | .effect => st.requestLastResolutionId c.targetId
  | .procedure => st.procedureVersion c.targetId

/-- Modelled eligibility conditions for each outcome. See
    `AVACorrectionRegistry.review`, `AVAChallengeExtension.applyCorrectionReview`, and
    `AVARequestSupport.validateCoreReviewTerms` for the corresponding contract checks. -/
def outcomePreconditionsHold (st : CorrState) (c : CorrectionCase) (outcome : ReviewOutcome) : Prop :=
  match outcome with
  | .none => False
  | .affirmed => currentTargetVersion st c = c.originalTargetVersion
  | .withdrawn =>
      currentTargetVersion st c = c.originalTargetVersion ∧
      c.kind ≠ .effect ∧
      (c.kind = .source → isChallengeTarget (st.stateStatus c.targetId) = true) ∧
      (c.kind = .allocation →
        st.requestConsumed c.targetId = false ∧ st.requestWithdrawn c.targetId = false)
  | .residual => True
  | .compensate =>
      c.kind = .effect ∧ st.effectCompleted c.targetId = true
  | .evidenceUnavailable =>
      ¬ (st.challengerActive c.id = true ∧ st.filingEvidenceAvailable c.id = true)
  | .targetChanged =>
      currentTargetVersion st c ≠ c.originalTargetVersion ∨
      (c.kind = .procedure ∧ st.procedureTargetCurrent c.originCaseId = false)

/-- Protocol actions for Axiom 6. -/
inductive CorrAction where
  | ordinaryTransition (stateId : Nat) (toStatus : RecognisedStateStatus)
      (kind : TransitionKind) (evidenceId actor : Nat)
  | screenChallenge (challengeId : Nat) (kind : TargetKind)
      (targetId originalActor challenger affectedActor actor : Nat)
  | registerReviewEvidence (caseId actor : Nat)
  | independentReview (caseId : Nat) (outcome : ReviewOutcome) (evidenceId actor : Nat)
      (finding : Option FindingSubmission) (remedy : Option (Nat × Nat × Nat))
  | fundCompensation (caseId funder : Nat)
  | claimCompensation (caseId caller : Nat)
  deriving DecidableEq, Repr

/-- Apply the review and update the target state or compensation record when the outcome
    calls for it. The corresponding Solidity path starts in `AVACorrectionRegistry.review`
    and calls the origin's `applyCorrectionReview`. Source repair then uses
    `AVAGovernanceKernel.applyAuthorisedCorrection`. -/
def applyIndependentReview
    (st : CorrState) (c : CorrectionCase) (outcome : ReviewOutcome)
    (evidenceId actor : Nat) (finding : Option FindingSubmission)
    (remedy : Option (Nat × Nat × Nat)) : CorrState :=
  let revId := st.nextReviewId
  let fIdOpt : Option Nat := if isSubstantiveOutcome outcome then some st.nextFindingId else none
  let findings' :=
    match isSubstantiveOutcome outcome, finding with
    | true, some f =>
        natUpdate st.findings st.nextFindingId
          (some { id := st.nextFindingId
                  caseId := c.id
                  claimHash := f.claimHash
                  useScopeHash := f.useScopeHash
                  burdenHash := f.burdenHash
                  evidenceId := evidenceId
                  supersedesFindingId := f.supersedesFindingId
                  independentReview := true })
    | _, _ => st.findings
  let superseded' :=
    match isSubstantiveOutcome outcome, finding with
    | true, some f =>
        match f.supersedesFindingId with
        | some prevId => natUpdate st.supersededByFinding prevId (some st.nextFindingId)
        | none => st.supersededByFinding
    | _, _ => st.supersededByFinding
  let nextFId := if isSubstantiveOutcome outcome then st.nextFindingId + 1 else st.nextFindingId
  let isSourceRepair := c.kind == .source && outcome == .withdrawn
  let isAllocWithdraw := c.kind == .allocation && outcome == .withdrawn
  let isRequestTarget := c.kind == .allocation || c.kind == .effect
  let oldStatus := st.stateStatus c.targetId
  let status' :=
    if isSourceRepair then natUpdate st.stateStatus c.targetId .voided else st.stateStatus
  let lastTr' :=
    if isSourceRepair then natUpdate st.stateLastTransitionId c.targetId st.nextTransitionId
    else st.stateLastTransitionId
  let nextTrId := if isSourceRepair then st.nextTransitionId + 1 else st.nextTransitionId
  let reqRes' :=
    if isRequestTarget then natUpdate st.requestLastResolutionId c.targetId revId
    else st.requestLastResolutionId
  let reqWdr' :=
    if isAllocWithdraw then natUpdate st.requestWithdrawn c.targetId true else st.requestWithdrawn
  let chStatus' :=
    if c.kind == .source then natUpdate st.challengeStatus c.originCaseId .closed
    else st.challengeStatus
  let comps' :=
    match outcome, remedy with
    | .compensate, some (asset, recipient, amount) =>
        natUpdate st.compensations c.id
          (some { caseId := c.id
                  asset := asset
                  recipient := recipient
                  amount := amount
                  authorised := true
                  funded := false
                  paid := false })
    | _, _ => st.compensations
  let findingLog : List HistoryEntry :=
    match isSubstantiveOutcome outcome, finding with
    | true, some f => [.findingRecorded st.nextFindingId c.id f.supersedesFindingId true]
    | _, _ => []
  let repairLog : List HistoryEntry :=
    if isSourceRepair then
      [.stateTransition c.targetId oldStatus .voided .authorisedRepair st.nextTransitionId]
    else []
  let challengeLog : List HistoryEntry :=
    if c.kind == .source then [.challengeReviewClosed c.originCaseId c.id outcome] else []
  let compLog : List HistoryEntry :=
    match outcome, remedy with
    | .compensate, some (asset, recipient, amount) =>
        [.compensationAuthorised c.id asset recipient amount]
    | _, _ => []
  let reviewLog : List HistoryEntry := [.reviewRecorded revId c.id outcome actor]
  { st with
    stateStatus := status'
    stateLastTransitionId := lastTr'
    requestLastResolutionId := reqRes'
    requestWithdrawn := reqWdr'
    challengeStatus := chStatus'
    cases := natUpdate st.cases c.id (some { c with reviewId := some revId, findingId := fIdOpt })
    reviews := natUpdate st.reviews revId
      (some { id := revId
              caseId := c.id
              outcome := outcome
              actor := actor
              evidenceId := evidenceId
              findingId := fIdOpt })
    findings := findings'
    supersededByFinding := superseded'
    compensations := comps'
    history := st.history ++ findingLog ++ repairLog ++ challengeLog ++ compLog ++ reviewLog
    nextTransitionId := nextTrId
    nextReviewId := revId + 1
    nextFindingId := nextFId }

/-- Single-step transition relation for Axiom 6 (`AX6.1`, `AX6.2`, `AX6.3`, `AX6.4`, `SM-CORR`). -/
inductive CorrStep : CorrState → CorrAction → CorrState → Prop where
  | ordinaryTransition {st : CorrState} {stateId evidenceId actor : Nat}
      {toStatus : RecognisedStateStatus} {kind : TransitionKind} :
      st.hasOrdinaryAuth actor = true →
      kind ≠ .authorisedRepair →
      (isGenericTransition (st.stateStatus stateId) toStatus = true ∨
       (kind = .challengeCorrection ∧ isChallengeTarget (st.stateStatus stateId) = true ∧
        (toStatus = .downgraded ∨ toStatus = .voided))) →
      st.hooks.domainPolicyAllows stateId = true →
      st.hooks.transitionGuardAllows stateId = true →
      st.hooks.postHookAllows stateId = true →
      st.hooks.ordinaryEvidencePolicyAllows evidenceId = true →
      CorrStep st (.ordinaryTransition stateId toStatus kind evidenceId actor)
        { st with
          stateStatus := natUpdate st.stateStatus stateId toStatus
          stateLastTransitionId := natUpdate st.stateLastTransitionId stateId st.nextTransitionId
          history := st.history ++
            [.stateTransition stateId (st.stateStatus stateId) toStatus kind st.nextTransitionId]
          nextTransitionId := st.nextTransitionId + 1 }
  | screenChallenge {st : CorrState} {challengeId targetId originalActor challenger
      affectedActor actor : Nat} {kind : TargetKind} :
      st.challengeStatus challengeId = .concernFiled →
      st.hasOrdinaryAuth actor = true →
      st.cases st.nextCaseId = none →
      CorrStep st
        (.screenChallenge challengeId kind targetId originalActor challenger affectedActor actor)
        { st with
          challengeStatus := natUpdate st.challengeStatus challengeId .admissibilityScreening
          cases := natUpdate st.cases st.nextCaseId
            (some { id := st.nextCaseId
                    originCaseId := challengeId
                    kind := kind
                    targetId := targetId
                    originalTargetVersion := st.stateLastTransitionId targetId
                    originalActor := originalActor
                    challenger := challenger
                    affectedActor := affectedActor
                    reviewId := none
                    findingId := none })
          history := st.history ++ [.challengeScreened challengeId st.nextCaseId]
          nextCaseId := st.nextCaseId + 1 }
  | registerReviewEvidence {st : CorrState} {caseId actor : Nat} {c : CorrectionCase} :
      st.cases caseId = some c →
      c.reviewId = none →
      (c.kind = .source → st.challengeStatus c.originCaseId = .admissibilityScreening) →
      st.hasReviewAuth actor = true →
      isNonConflictedReviewer c actor →
      st.reviewEvidenceCase st.nextEvidenceId = none →
      CorrStep st (.registerReviewEvidence caseId actor)
        { st with
          reviewEvidenceCase := natUpdate st.reviewEvidenceCase st.nextEvidenceId (some caseId)
          history := st.history ++ [.reviewEvidenceRegistered st.nextEvidenceId caseId actor]
          nextEvidenceId := st.nextEvidenceId + 1 }
  | independentReview {st : CorrState} {caseId evidenceId actor : Nat}
      {outcome : ReviewOutcome} {finding : Option FindingSubmission}
      {remedy : Option (Nat × Nat × Nat)} {c : CorrectionCase} :
      st.cases caseId = some c →
      c.reviewId = none →
      (c.kind = .source → st.challengeStatus c.originCaseId = .admissibilityScreening) →
      st.hasReviewAuth actor = true →
      isNonConflictedReviewer c actor →
      outcomePreconditionsHold st c outcome →
      st.reviews st.nextReviewId = none →
      (isSubstantiveOutcome outcome = true →
        st.findings st.nextFindingId = none ∧
        ∀ f, finding = some f → ∀ oldId, f.supersedesFindingId = some oldId →
          st.supersededByFinding oldId = none) →
      (isSubstantiveOutcome outcome = true →
        st.reviewEvidenceCase evidenceId = some caseId ∧
        ∃ f, finding = some f ∧ f.claimHash ≠ 0 ∧ f.useScopeHash ≠ 0 ∧ f.burdenHash ≠ 0) →
      (isNeutralOutcome outcome = true → evidenceId = 0 ∧ finding = none) →
      (outcome = .compensate →
        st.hasRemedyAuth actor = true ∧
        ∃ asset recipient amount, remedy = some (asset, recipient, amount) ∧
          asset ≠ 0 ∧ recipient ≠ 0 ∧ amount > 0) →
      (outcome ≠ .compensate → remedy = none) →
      CorrStep st (.independentReview caseId outcome evidenceId actor finding remedy)
        (applyIndependentReview st c outcome evidenceId actor finding remedy)
  | fundCompensation {st : CorrState} {caseId funder : Nat} {comp : CompensationRecord} :
      st.compensations caseId = some comp →
      comp.authorised = true →
      comp.funded = false →
      CorrStep st (.fundCompensation caseId funder)
        { st with
          compensations := natUpdate st.compensations caseId (some { comp with funded := true })
          history := st.history ++ [.compensationFunded caseId funder] }
  | claimCompensation {st : CorrState} {caseId caller : Nat} {comp : CompensationRecord} :
      st.compensations caseId = some comp →
      comp.authorised = true →
      comp.funded = true →
      comp.paid = false →
      caller = comp.recipient →
      CorrStep st (.claimCompensation caseId caller)
        { st with
          compensations := natUpdate st.compensations caseId (some { comp with paid := true })
          history := st.history ++ [.compensationClaimed caseId caller] }

/-- Reflexive-transitive closure of `CorrStep`. -/
inductive CorrTrace : CorrState → CorrState → Prop where
  | refl (st : CorrState) : CorrTrace st st
  | tail {st₁ st₂ st₃ : CorrState} {act : CorrAction} :
      CorrTrace st₁ st₂ → CorrStep st₂ act st₃ → CorrTrace st₁ st₃

/-! ### Main Axiom 6 Theorems -/

/-- **Axiom 6a. History prefix (`AX6.1`).**
    Each model step appends to `history`, so `st.history <+: st'.history`. -/
theorem corrStep_preserves_history_prefix
    {st st' : CorrState} {act : CorrAction}
    (hstep : CorrStep st act st') :
    st.history <+: st'.history := by
  cases hstep with
  | independentReview =>
      simp only [applyIndependentReview, List.append_assoc]
      exact List.prefix_append _ _
  | _ => exact List.prefix_append _ _

/-- The initial history remains a prefix after a `CorrTrace` (`AX6.1`). -/
theorem corrTrace_preserves_history_prefix
    {st₁ st₂ : CorrState} (htrace : CorrTrace st₁ st₂) :
    st₁.history <+: st₂.history := by
  induction htrace with
  | refl => exact List.prefix_refl _
  | tail _ hstep ih => exact ih.trans (corrStep_preserves_history_prefix hstep)

/-- **Axiom 6a'. Recorded effect (`AX6.1`, `AX6.3`).**
    `effectCompleted` and `effectHash` are read-only in each model step and keep their initial
    values along any `CorrTrace`. -/
theorem realised_effect_never_erased
    {st₁ st₂ : CorrState} (htrace : CorrTrace st₁ st₂) {reqId : Nat} :
    st₂.effectCompleted reqId = st₁.effectCompleted reqId ∧
    st₂.effectHash reqId = st₁.effectHash reqId := by
  induction htrace with
  | refl => exact ⟨rfl, rfl⟩
  | tail _ hstep ih =>
      cases hstep <;> exact ih

private theorem natUpdate_self {α : Type} (f : Nat → α) (k : Nat) (v : α) :
    natUpdate f k v k = v := by
  unfold natUpdate; split <;> first | rfl | contradiction

private theorem natUpdate_preserves_some_of_none {α : Type}
    {f : Nat → Option α} {k : Nat} {v : Option α} (hfresh : f k = none) :
    ∀ id x, f id = some x → natUpdate f k v id = some x := by
  intro id x hx
  unfold natUpdate
  split
  · next heq => subst heq; rw [hfresh] at hx; cases hx
  · exact hx

/-- **Axiom 6a. Existing records (`AX6.1`).**
    Each model step preserves every existing entry in `reviews`, `findings`,
    `supersededByFinding` and `reviewEvidenceCase`. The constructors that write these maps
    require unused destination slots. -/
theorem corrStep_preserves_existing_records
    {st st' : CorrState} {act : CorrAction}
    (hstep : CorrStep st act st') :
    (∀ rid r, st.reviews rid = some r → st'.reviews rid = some r) ∧
    (∀ fid f, st.findings fid = some f → st'.findings fid = some f) ∧
    (∀ oldId supId, st.supersededByFinding oldId = some supId →
      st'.supersededByFinding oldId = some supId) ∧
    (∀ eid cid, st.reviewEvidenceCase eid = some cid →
      st'.reviewEvidenceCase eid = some cid) := by
  cases hstep with
  | registerReviewEvidence _ _ _ _ _ hfreshEv =>
      exact ⟨fun _ _ h => h, fun _ _ h => h, fun _ _ h => h, natUpdate_preserves_some_of_none hfreshEv⟩
  | @independentReview _ _ _ outcome finding _ _ _ _ _ _ _ _ hfreshRev hfreshSub _ _ _ _ =>
      refine ⟨natUpdate_preserves_some_of_none hfreshRev, ?_, ?_, fun _ _ h => h⟩
      · intro fid rec hf
        simp only [applyIndependentReview]
        cases hsub : isSubstantiveOutcome outcome with
        | false => exact hf
        | true =>
            cases hfind : finding with
            | none => exact hf
            | some _ => exact natUpdate_preserves_some_of_none (hfreshSub hsub).1 fid rec hf
      · intro oldId supId hsup
        simp only [applyIndependentReview]
        cases hsub : isSubstantiveOutcome outcome with
        | false => exact hsup
        | true =>
            cases hfind : finding with
            | none => exact hsup
            | some sub =>
                dsimp only
                cases hprev : sub.supersedesFindingId with
                | none => exact hsup
                | some prevId =>
                    exact natUpdate_preserves_some_of_none
                      ((hfreshSub hsub).2 sub hfind prevId hprev) oldId supId hsup
  | _ => exact ⟨fun _ _ h => h, fun _ _ h => h, fun _ _ h => h, fun _ _ h => h⟩

/-- Existing entries in the review, finding, supersession and review-evidence maps
    keep their initial values along any `CorrTrace` (`AX6.1`). -/
theorem corrTrace_preserves_existing_records
    {st₁ st₂ : CorrState} (htrace : CorrTrace st₁ st₂) :
    (∀ rid r, st₁.reviews rid = some r → st₂.reviews rid = some r) ∧
    (∀ fid f, st₁.findings fid = some f → st₂.findings fid = some f) ∧
    (∀ oldId supId, st₁.supersededByFinding oldId = some supId →
      st₂.supersededByFinding oldId = some supId) ∧
    (∀ eid cid, st₁.reviewEvidenceCase eid = some cid →
      st₂.reviewEvidenceCase eid = some cid) := by
  induction htrace with
  | refl =>
      exact ⟨fun _ _ h => h, fun _ _ h => h, fun _ _ h => h, fun _ _ h => h⟩
  | tail _ hstep ih =>
      have hs := corrStep_preserves_existing_records hstep
      exact ⟨fun rid r h => hs.1 rid r (ih.1 rid r h),
             fun fid f h => hs.2.1 fid f (ih.2.1 fid f h),
             fun oldId supId h => hs.2.2.1 oldId supId (ih.2.2.1 oldId supId h),
             fun eid cid h => hs.2.2.2 eid cid (ih.2.2.2 eid cid h)⟩

/-- `obstructiveDomainHooks` blocks every ordinary transition in the model. -/
theorem obstructive_domain_blocks_ordinary_transitions
    {st st' : CorrState} {stateId evidenceId actor : Nat}
    {toStatus : RecognisedStateStatus} {kind : TransitionKind}
    (hobs : st.hooks = obstructiveDomainHooks) :
    ¬ CorrStep st (.ordinaryTransition stateId toStatus kind evidenceId actor) st' := by
  intro hstep
  cases hstep with
  | ordinaryTransition _ _ _ hpol _ _ _ =>
      rw [hobs] at hpol
      cases hpol

/-- For `Source`, `Allocation` and `Effect` cases, `Affirmed` requires the original target
    version and `TargetChanged` requires a different version. See `AVACorrectionRegistry.review`. -/
theorem affirmed_and_targetChanged_mutually_exclusive_non_procedure
    {st : CorrState} {c : CorrectionCase}
    (hnonProc : c.kind ≠ .procedure) :
    ¬ (outcomePreconditionsHold st c .affirmed ∧ outcomePreconditionsHold st c .targetChanged) := by
  rintro ⟨haff, htc⟩
  rcases htc with hne | ⟨hproc, _⟩
  · exact hne haff
  · exact hnonProc hproc

private def registerReviewEvState (st : CorrState) (caseId actor : Nat) : CorrState :=
  { st with
    reviewEvidenceCase := natUpdate st.reviewEvidenceCase st.nextEvidenceId (some caseId)
    history := st.history ++ [.reviewEvidenceRegistered st.nextEvidenceId caseId actor]
    nextEvidenceId := st.nextEvidenceId + 1 }

private def unitFinding : FindingSubmission :=
  { claimHash := 1, useScopeHash := 1, burdenHash := 1, supersedesFindingId := none }

private theorem two_step_substantive_non_compensate_trace
    {st : CorrState} {caseId actor : Nat} {c : CorrectionCase} {outcome : ReviewOutcome}
    (hcase : st.cases caseId = some c)
    (hscreened : c.kind = .source → st.challengeStatus c.originCaseId = .admissibilityScreening)
    (hpending : c.reviewId = none)
    (hauth : st.hasReviewAuth actor = true)
    (hnonConf : isNonConflictedReviewer c actor)
    (hfreshEv : st.reviewEvidenceCase st.nextEvidenceId = none)
    (hfreshRev : st.reviews st.nextReviewId = none)
    (hfreshFind : st.findings st.nextFindingId = none)
    (hnotNeut : isNeutralOutcome outcome = false)
    (hnotComp : outcome ≠ .compensate)
    (hpre : outcomePreconditionsHold (registerReviewEvState st caseId actor) c outcome) :
    CorrTrace st
      (applyIndependentReview (registerReviewEvState st caseId actor)
        c outcome st.nextEvidenceId actor (some unitFinding) none) := by
  let st₁ := registerReviewEvState st caseId actor
  have hstep₁ : CorrStep st (.registerReviewEvidence caseId actor) st₁ :=
    CorrStep.registerReviewEvidence hcase hpending hscreened hauth hnonConf hfreshEv
  have hstep₂ :
      CorrStep st₁ (.independentReview caseId outcome st.nextEvidenceId actor (some unitFinding) none)
        (applyIndependentReview st₁ c outcome st.nextEvidenceId actor (some unitFinding) none) :=
    CorrStep.independentReview (st := st₁) (c := c) hcase hpending hscreened hauth hnonConf hpre
      hfreshRev
      (fun _ => ⟨hfreshFind, by rintro f' hfeq oldId hsup; cases hfeq; cases hsup⟩)
      (fun _ => ⟨natUpdate_self .., unitFinding, rfl, by decide, by decide, by decide⟩)
      (fun h => by rw [hnotNeut] at h; cases h)
      (fun h => absurd h hnotComp)
      (fun _ => rfl)
  exact .tail (.tail (.refl st) hstep₁) hstep₂

private theorem one_step_neutral_review_trace
    {st : CorrState} {caseId actor : Nat} {c : CorrectionCase} {outcome : ReviewOutcome}
    (hcase : st.cases caseId = some c)
    (hscreened : c.kind = .source → st.challengeStatus c.originCaseId = .admissibilityScreening)
    (hpending : c.reviewId = none)
    (hauth : st.hasReviewAuth actor = true)
    (hnonConf : isNonConflictedReviewer c actor)
    (hfreshRev : st.reviews st.nextReviewId = none)
    (hnotSub : isSubstantiveOutcome outcome = false)
    (hnotComp : outcome ≠ .compensate)
    (hpre : outcomePreconditionsHold st c outcome) :
    CorrTrace st (applyIndependentReview st c outcome 0 actor none none) :=
  .tail (.refl st) <|
    CorrStep.independentReview (st := st) (c := c) hcase hpending hscreened hauth hnonConf hpre
      hfreshRev (fun h => by rw [hnotSub] at h; cases h) (fun h => by rw [hnotSub] at h; cases h)
      (fun _ => ⟨rfl, rfl⟩) (fun h => absurd h hnotComp) (fun _ => rfl)

/-- **Axiom 6b. Independent source repair (`AX6.4`).**
    Starting with a pending source case in `AdmissibilityScreening` and a target in
    `{Challengeable, Vested, Restored}` at its original version, an authorised reviewer with
    no conflict can register review evidence and void the target by authorised repair.
    The trace assumes unused evidence, review and finding slots and fixed review permission.
    It closes the challenge and preserves the history prefix even when
    `obstructiveDomainHooks` blocks ordinary transitions. -/
theorem independent_source_repair_reachable_under_total_obstruction
    {st : CorrState} {caseId actor : Nat} {c : CorrectionCase}
    (hobs : st.hooks = obstructiveDomainHooks)
    (hcase : st.cases caseId = some c)
    (hcid : c.id = caseId)
    (hkind : c.kind = .source)
    (hscreened : st.challengeStatus c.originCaseId = .admissibilityScreening)
    (hpending : c.reviewId = none)
    (hauth : st.hasReviewAuth actor = true)
    (hnonConf : isNonConflictedReviewer c actor)
    (hfreshEv : st.reviewEvidenceCase st.nextEvidenceId = none)
    (hfreshRev : st.reviews st.nextReviewId = none)
    (hfreshFind : st.findings st.nextFindingId = none)
    (htargetEligible : isChallengeTarget (st.stateStatus c.targetId) = true)
    (hversionMatch : st.stateLastTransitionId c.targetId = c.originalTargetVersion) :
    (∀ st'' toStatus kind evId act',
      ¬ CorrStep st (.ordinaryTransition c.targetId toStatus kind evId act') st'') ∧
    ∃ st',
      CorrTrace st st' ∧
      st'.stateStatus c.targetId = .voided ∧
      st'.challengeStatus c.originCaseId = .closed ∧
      (∃ c', st'.cases caseId = some c' ∧ c'.reviewId = some st.nextReviewId) ∧
      st.history <+: st'.history := by
  refine ⟨fun _ _ _ _ _ => obstructive_domain_blocks_ordinary_transitions hobs, ?_⟩
  have hpre : outcomePreconditionsHold (registerReviewEvState st caseId actor) c .withdrawn :=
    ⟨by dsimp only [currentTargetVersion, registerReviewEvState]; rw [hkind]; exact hversionMatch,
     by rw [hkind]; decide, fun _ => htargetEligible, fun h => by rw [hkind] at h; cases h⟩
  have htrace := two_step_substantive_non_compensate_trace hcase (fun _ => hscreened)
    hpending hauth hnonConf hfreshEv hfreshRev hfreshFind rfl (by decide) hpre
  exact ⟨_, htrace,
    by dsimp only [applyIndependentReview]; rw [hkind]; exact natUpdate_self ..,
    by dsimp only [applyIndependentReview]; rw [hkind]; exact natUpdate_self ..,
    ⟨{ c with reviewId := some st.nextReviewId, findingId := some st.nextFindingId },
      by dsimp only [applyIndependentReview, registerReviewEvState, isSubstantiveOutcome]; rw [hcid]; exact natUpdate_self .., rfl⟩,
    corrTrace_preserves_history_prefix htrace⟩

/-- **Axiom 6b'. Independent review after registration (`AX6.4`).**
    From a registered pending case with `obstructiveDomainHooks`, an authorised reviewer with
    no conflict can reach `Affirmed`, `Residual`, `EvidenceUnavailable` or `TargetChanged` when
    the outcome's preconditions hold. Source cases must already be in `AdmissibilityScreening`.
    The theorem assumes unused evidence, review and finding slots and fixed review permission.
    `Affirmed` and `Residual` register review evidence first. The two neutral outcomes take one
    review step with zero evidence ID and no finding. Each trace preserves the history prefix. -/
theorem independent_non_compensate_review_reachable_under_obstruction
    {st : CorrState} {caseId actor : Nat} {c : CorrectionCase} {outcome : ReviewOutcome}
    (hobs : st.hooks = obstructiveDomainHooks)
    (hcase : st.cases caseId = some c)
    (hcid : c.id = caseId)
    (hscreened : c.kind = .source → st.challengeStatus c.originCaseId = .admissibilityScreening)
    (hpending : c.reviewId = none)
    (hauth : st.hasReviewAuth actor = true)
    (hnonConf : isNonConflictedReviewer c actor)
    (hfreshEv : st.reviewEvidenceCase st.nextEvidenceId = none)
    (hfreshRev : st.reviews st.nextReviewId = none)
    (hfreshFind : st.findings st.nextFindingId = none)
    (hout : outcome = .affirmed ∨ outcome = .residual ∨
            outcome = .evidenceUnavailable ∨ outcome = .targetChanged)
    (hpre : outcomePreconditionsHold st c outcome) :
    (∀ st'' toStatus kind evId act',
      ¬ CorrStep st (.ordinaryTransition c.targetId toStatus kind evId act') st'') ∧
    ∃ st',
      CorrTrace st st' ∧
      (∃ c', st'.cases caseId = some c' ∧ c'.reviewId = some st.nextReviewId) ∧
      st.history <+: st'.history := by
  refine ⟨fun _ _ _ _ _ => obstructive_domain_blocks_ordinary_transitions hobs, ?_⟩
  rcases hout with rfl | rfl | rfl | rfl
  · have hpre₁ : outcomePreconditionsHold (registerReviewEvState st caseId actor) c .affirmed := by
      simpa [outcomePreconditionsHold, currentTargetVersion, registerReviewEvState] using hpre
    have htrace := two_step_substantive_non_compensate_trace hcase hscreened hpending hauth
      hnonConf hfreshEv hfreshRev hfreshFind rfl (by decide) hpre₁
    exact ⟨_, htrace,
      ⟨_, by simp only [applyIndependentReview, registerReviewEvState, hcid, natUpdate, ↓reduceIte]; rfl, rfl⟩,
      corrTrace_preserves_history_prefix htrace⟩
  · have htrace := two_step_substantive_non_compensate_trace (outcome := .residual) hcase hscreened
      hpending hauth hnonConf hfreshEv hfreshRev hfreshFind rfl (by decide) trivial
    exact ⟨_, htrace,
      ⟨_, by simp only [applyIndependentReview, registerReviewEvState, hcid, natUpdate, ↓reduceIte]; rfl, rfl⟩,
      corrTrace_preserves_history_prefix htrace⟩
  · have htrace := one_step_neutral_review_trace hcase hscreened hpending hauth hnonConf
      hfreshRev rfl (by decide) hpre
    exact ⟨_, htrace,
      ⟨_, by simp only [applyIndependentReview, hcid, natUpdate, ↓reduceIte]; rfl, rfl⟩,
      corrTrace_preserves_history_prefix htrace⟩
  · have htrace := one_step_neutral_review_trace hcase hscreened hpending hauth hnonConf
      hfreshRev rfl (by decide) hpre
    exact ⟨_, htrace,
      ⟨_, by simp only [applyIndependentReview, hcid, natUpdate, ↓reduceIte]; rfl, rfl⟩,
      corrTrace_preserves_history_prefix htrace⟩

/-- **Axiom 6c. Reviewer conflicts (`AX6.4`).**
    The original actor, challenger and affected actor cannot register review evidence or
    independently review the case. -/
theorem conflicted_actor_excluded_from_independent_review
    {st st' : CorrState} {caseId actor : Nat} {c : CorrectionCase}
    (hcase : st.cases caseId = some c)
    (hconf : actor = c.originalActor ∨ actor = c.challenger ∨ actor = c.affectedActor) :
    ¬ CorrStep st (.registerReviewEvidence caseId actor) st' ∧
    ∀ outcome evidenceId finding remedy,
      ¬ CorrStep st (.independentReview caseId outcome evidenceId actor finding remedy) st' := by
  have hcontra : ∀ {c' : CorrectionCase}, st.cases caseId = some c' → isNonConflictedReviewer c' actor → False := by
    intro c' hcase' hnon
    cases hcase.symm.trans hcase'
    rcases hconf with h | h | h
    · exact hnon.1 h
    · exact hnon.2.1 h
    · exact hnon.2.2 h
  refine ⟨fun hstep => ?_, fun _ _ _ _ hstep => ?_⟩
  · cases hstep with | registerReviewEvidence hcase' _ _ _ hnon _ => exact hcontra hcase' hnon
  · cases hstep with | independentReview hcase' _ _ _ hnon _ _ _ _ _ _ _ => exact hcontra hcase' hnon

/-- **Axiom 6c'. Compensation authority and settlement (`AX6.3`).**
    A `Compensate` review requires separate `ACTION_AUTHORISE_REQUEST_REMEDY` permission and a
    completed effect target. The new record is authorised, unfunded and unpaid. Funding and
    payout have separate steps. All other review outcomes preserve the compensation map. -/
theorem compensation_authority_and_settlement_barrier
    {st st' : CorrState} {caseId evidenceId actor : Nat}
    {outcome : ReviewOutcome} {finding : Option FindingSubmission}
    {remedy : Option (Nat × Nat × Nat)}
    (hstep : CorrStep st (.independentReview caseId outcome evidenceId actor finding remedy) st') :
    (outcome ≠ .compensate → ∀ cid, st'.compensations cid = st.compensations cid) ∧
    (outcome = .compensate →
      st.hasRemedyAuth actor = true ∧
      ∃ c comp,
        st.cases caseId = some c ∧
        c.kind = .effect ∧
        st.effectCompleted c.targetId = true ∧
        st'.compensations c.id = some comp ∧
        comp.authorised = true ∧
        comp.funded = false ∧
        comp.paid = false) := by
  cases hstep with
  | @independentReview _ _ _ _ _ _ c hcase _ _ _ _ hpre _ _ _ _ hcomp hnoncomp =>
      constructor
      · intro hne cid
        have hrem : remedy = none := hnoncomp hne
        subst hrem
        cases outcome with
        | compensate => exact absurd rfl hne
        | _ => rfl
      · intro heq
        subst heq
        rcases hpre with ⟨hkind, heff⟩
        rcases hcomp rfl with ⟨hremedyAuth, asset, recipient, amount, hrem, _, _, _⟩
        subst hrem
        exact ⟨hremedyAuth, c,
          { caseId := c.id, asset := asset, recipient := recipient, amount := amount,
            authorised := true, funded := false, paid := false },
          hcase, hkind, heff, natUpdate_self .., rfl, rfl, rfl⟩

/-- **Axiom 6d. Screening and neutral review (`AX6.2`).**
    Screening creates a case with `findingId = none`. An `EvidenceUnavailable` or
    `TargetChanged` review creates a review record with `findingId = none` while preserving
    the existing `findings` map. -/
theorem screening_and_neutral_outcomes_record_no_merits_finding :
    (∀ st st' challengeId kind targetId orig chal aff actor,
      CorrStep st (.screenChallenge challengeId kind targetId orig chal aff actor) st' →
      ∃ c', st'.cases st.nextCaseId = some c' ∧ c'.findingId = none) ∧
    (∀ st st' caseId outcome evidenceId actor finding remedy,
      isNeutralOutcome outcome = true →
      CorrStep st (.independentReview caseId outcome evidenceId actor finding remedy) st' →
      st'.findings = st.findings ∧
      ∃ r', st'.reviews st.nextReviewId = some r' ∧ r'.findingId = none) := by
  constructor
  · intro _ _ _ _ _ _ _ _ _ hstep
    cases hstep
    exact ⟨_, natUpdate_self .., rfl⟩
  · intro st _ _ outcome evidenceId actor _ _ hneut hstep
    cases hstep with
    | @independentReview _ _ _ _ _ _ c _ _ _ _ _ _ _ _ _ _ _ _ =>
        have hnotSub : isSubstantiveOutcome outcome = false := by
          cases outcome <;> first | rfl | cases hneut
        exact ⟨by dsimp only [applyIndependentReview]; rw [hnotSub],
          { id := st.nextReviewId, caseId := c.id, outcome := outcome, actor := actor,
            evidenceId := evidenceId, findingId := none },
          by dsimp only [applyIndependentReview]; rw [natUpdate_self, hnotSub]; rfl, rfl⟩

/-! ### Concrete correction examples -/

/-- Example with a screened source case `1` targeting vested state `10`, a completed
    effect case `2` targeting request `99` with effect hash `12345`, and authorised reviewers
    `4` and `5`. Ordinary transitions are blocked by `obstructiveDomainHooks`. -/
def witnessCapturedDomain : CorrState :=
  { hooks := obstructiveDomainHooks
    stateStatus := fun id => if id = 10 then .vested else .none
    stateLastTransitionId := fun id => if id = 10 then 5 else 0
    requestLastResolutionId := fun _ => 1
    requestConsumed := fun id => id == 99
    requestWithdrawn := fun _ => false
    procedureVersion := fun _ => 0
    procedureTargetCurrent := fun _ => true
    challengerActive := fun _ => true
    filingEvidenceAvailable := fun _ => true
    effectCompleted := fun id => id == 99
    effectHash := fun id => if id = 99 then some 12345 else none
    challengeStatus := fun id => if id = 1 then .admissibilityScreening else .none
    cases := fun id =>
      if id = 1 then
        some { id := 1, originCaseId := 1, kind := .source, targetId := 10,
               originalTargetVersion := 5, originalActor := 1, challenger := 2,
               affectedActor := 3, reviewId := none, findingId := none }
      else if id = 2 then
        some { id := 2, originCaseId := 2, kind := .effect, targetId := 99,
               originalTargetVersion := 1, originalActor := 1, challenger := 2,
               affectedActor := 3, reviewId := none, findingId := none }
      else none
    reviews := fun _ => none
    findings := fun _ => none
    supersededByFinding := fun _ => none
    compensations := fun _ => none
    reviewEvidenceCase := fun _ => none
    history := [.stateTransition 10 .challengeable .vested .vesting 5]
    hasReviewAuth := fun a => a == 4 || a == 5
    hasRemedyAuth := fun a => a == 5
    hasOrdinaryAuth := fun _ => true
    nextTransitionId := 6
    nextCaseId := 3
    nextReviewId := 1
    nextFindingId := 1
    nextEvidenceId := 1 }

/-- In the screened case `1`, the model excludes conflicted actor `1` and blocks ordinary
    transitions. Independent reviewer `4` registers evidence and voids state `10`, closing
    the challenge and preserving the history prefix. -/
theorem witness_independent_repair_beats_captured_domain :
    (∀ st' toStatus kind evId actor,
      ¬ CorrStep witnessCapturedDomain (.ordinaryTransition 10 toStatus kind evId actor) st') ∧
    (∀ st', ¬ CorrStep witnessCapturedDomain (.registerReviewEvidence 1 1) st') ∧
    (∃ st',
      CorrTrace witnessCapturedDomain st' ∧
      st'.stateStatus 10 = .voided ∧
      st'.challengeStatus 1 = .closed ∧
      witnessCapturedDomain.history <+: st'.history) := by
  let c1 : CorrectionCase :=
    { id := 1, originCaseId := 1, kind := .source, targetId := 10,
      originalTargetVersion := 5, originalActor := 1, challenger := 2,
      affectedActor := 3, reviewId := none, findingId := none }
  rcases independent_source_repair_reachable_under_total_obstruction
    (st := witnessCapturedDomain) (caseId := 1) (actor := 4) (c := c1)
    rfl rfl rfl rfl rfl rfl rfl ⟨by decide, by decide, by decide⟩ rfl rfl rfl rfl rfl with
    ⟨hblocked, st', htrace, hvoid, hclosed, _, hpref⟩
  refine ⟨hblocked, ?_, st', htrace, hvoid, hclosed, hpref⟩
  intro st'
  exact (conflicted_actor_excluded_from_independent_review
    (st := witnessCapturedDomain) (st' := st') (caseId := 1) (actor := 1) (c := c1)
    rfl (Or.inl rfl)).1

/-- Reviewer `4` lacks remedy authority and cannot authorise compensation in effect
    case `2`. Reviewer `5` has that authority. Authorisation followed by separate funding and
    claim steps sets `paid = true` and preserves the modelled effect hash `12345`. -/
theorem witness_compensation_barrier_and_separate_settlement :
    (∀ st' evId f rem,
      ¬ CorrStep witnessCapturedDomain (.independentReview 2 .compensate evId 4 f rem) st') ∧
    (∃ stFinal compFinal,
      CorrTrace witnessCapturedDomain stFinal ∧
      stFinal.compensations 2 = some compFinal ∧
      compFinal.paid = true ∧
      stFinal.effectCompleted 99 = true ∧
      stFinal.effectHash 99 = some 12345 ∧
      witnessCapturedDomain.history <+: stFinal.history) := by
  constructor
  · intro st' evId f rem hstep
    have h := (compensation_authority_and_settlement_barrier hstep).2 rfl
    have hrem : witnessCapturedDomain.hasRemedyAuth 4 = true := h.1
    cases hrem
  · let c2 : CorrectionCase :=
      { id := 2, originCaseId := 2, kind := .effect, targetId := 99,
        originalTargetVersion := 1, originalActor := 1, challenger := 2,
        affectedActor := 3, reviewId := none, findingId := none }
    let st₁ := registerReviewEvState witnessCapturedDomain 2 5
    have hs1 : CorrStep witnessCapturedDomain (.registerReviewEvidence 2 5) st₁ :=
      CorrStep.registerReviewEvidence (c := c2) rfl rfl (fun h => by cases h) rfl
        ⟨by decide, by decide, by decide⟩ rfl
    let f : FindingSubmission :=
      { claimHash := 7, useScopeHash := 8, burdenHash := 9, supersedesFindingId := none }
    let st₂ := applyIndependentReview st₁ c2 .compensate 1 5 (some f) (some (700, 800, 50))
    have hs2 : CorrStep st₁ (.independentReview 2 .compensate 1 5 (some f) (some (700, 800, 50))) st₂ :=
      CorrStep.independentReview (st := st₁) (c := c2)
        rfl rfl (fun h => by cases h) rfl ⟨by decide, by decide, by decide⟩ ⟨rfl, rfl⟩ rfl
        (fun _ => ⟨rfl, by rintro f' hfeq oldId hsup; cases hfeq; cases hsup⟩)
        (fun _ => ⟨rfl, f, rfl, by decide, by decide, by decide⟩)
        (fun h => by cases h)
        (fun _ => ⟨rfl, 700, 800, 50, rfl, by decide, by decide, by decide⟩)
        (fun h => absurd rfl h)
    let compAuth : CompensationRecord :=
      { caseId := 2, asset := 700, recipient := 800, amount := 50,
        authorised := true, funded := false, paid := false }
    let compFunded : CompensationRecord := { compAuth with funded := true }
    let compPaid : CompensationRecord := { compFunded with paid := true }
    let st₃ : CorrState :=
      { st₂ with
        compensations := natUpdate st₂.compensations 2 (some compFunded)
        history := st₂.history ++ [.compensationFunded 2 900] }
    have hs3 : CorrStep st₂ (.fundCompensation 2 900) st₃ :=
      CorrStep.fundCompensation (st := st₂) (comp := compAuth) rfl rfl rfl
    let st₄ : CorrState :=
      { st₃ with
        compensations := natUpdate st₃.compensations 2 (some compPaid)
        history := st₃.history ++ [.compensationClaimed 2 800] }
    have hs4 : CorrStep st₃ (.claimCompensation 2 800) st₄ :=
      CorrStep.claimCompensation (st := st₃) (comp := compFunded) rfl rfl rfl rfl rfl
    have htrace : CorrTrace witnessCapturedDomain st₄ :=
      .tail (.tail (.tail (.tail (.refl _) hs1) hs2) hs3) hs4
    have heff := realised_effect_never_erased htrace (reqId := 99)
    exact ⟨st₄, compPaid, htrace, rfl, rfl, heff.1, heff.2,
      corrTrace_preserves_history_prefix htrace⟩

end AVAFormal.Axiom6
