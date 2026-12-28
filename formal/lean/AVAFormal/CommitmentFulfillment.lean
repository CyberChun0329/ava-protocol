/-!
# Commitment Fulfillment Invariants
(`AVAAuthorityMatrix.sol`, `AVADispatchTrackGuard.sol`, `AVANoticeObligationExtension.sol`, `AVACommitmentRuleLib.sol`)

Machine-checked Lean 4 formalization of AVA Protocol's commitment-fulfillment mechanisms:

1. **Permission Revocation Epochs** (`src/core/AVAAuthorityMatrix.sol`):
   Monotonic `revocationEpoch` incrementing strictly on `true -> false` revocation (preserved
   across grants/restores and no-op writes), permanently blocking stale commitments under Rule U
   (`uninterrupted`) even after permission restoration.
2. **Dispatch Track Guard** (`src/extensions/commitment/AVADispatchTrackGuard.sol`):
   Cross-track single-dispatch and single-production exclusion, monotonic `handoffEpoch` bumped
   by formal exclusion (and claim release / void-and-reopen) preventing stale attempt replay,
   and append-only produced corrections preserving the original immutable produced record.
3. **Notice Obligation Three-State Derivation & Append-Only Voiding**
   (`src/extensions/commitment/AVANoticeObligationExtension.sol`):
   Mutually exclusive and exhaustive `NOT_TRIGGERED` / `TRIGGERED` / `UNKNOWN` derivation over
   the 64-hop per-state Core Kernel transition chain, fail-closed `UNKNOWN` on chains exceeding
   `MAX_STATE_TRANSITION_HOPS = 64` or non-narrowing transitions away from `Vested`, causal
   `transitionId` notice-window binding resolving equal timestamps deterministically, and
   append-only `voidNotice` preserving the original notice record while stopping delivery.
4. **Portable Rule v1 Evaluator** (`src/extensions/commitment/AVACommitmentRuleLib.sol`):
   Pure 4-bit refusal taxonomy (`0..15`) with strict `1..15` priority ordering, fail-closed
   `emptyFacts` evaluation, and monotonicity across approval rules (`S <= L <= U`) and
   assessment rules (`AtSelection <= AtExecution`).

Lean checks the model theorems. `AVAFormal/AxiomAudit.lean` records their axiom dependencies.
-/

namespace AVAFormal.CommitmentFulfillment

/-- Update a functional map at a single key with decidable equality. -/
def mapUpdate {α β : Type} [DecidableEq α] (f : α → β) (k : α) (v : β) : α → β :=
  fun x => if x = k then v else f x

/-! ## Part 4 Types & Evaluator (Defined Early for Rule U Coupling) -/

/-- Authority-configured approval rule (`AVACommitmentRuleLib.RULE_*`). -/
inductive ApprovalRule where
  | standing      -- 0 (S): Retained formation-time approval
  | live          -- 1 (L): Live authority required at execution
  | uninterrupted -- 2 (U): Live authority with zero revocations since selection
  deriving DecidableEq, Repr

/-- Numeric strictness rank for `ApprovalRule` (`S <= L <= U`). -/
def approvalRuleRank : ApprovalRule → Nat
  | .standing => 0
  | .live => 1
  | .uninterrupted => 2

/-- Authority-configured assessment rule (`AVACommitmentRuleLib.ASSESSMENT_*`). -/
inductive AssessmentRule where
  | atSelection -- 0
  | atExecution -- 1
  deriving DecidableEq, Repr

/-- Numeric strictness rank for `AssessmentRule` (`AtSelection <= AtExecution`). -/
def assessmentRuleRank : AssessmentRule → Nat
  | .atSelection => 0
  | .atExecution => 1

/-- Canonical 4-bit refusal taxonomy `0..15` (`AVACommitmentRuleLib.RefusalCode`). -/
inductive RefusalCode where
  | permitted            -- 0
  | noOrder              -- 1
  | consumed             -- 2
  | cancelled            -- 3
  | premature            -- 4
  | expired              -- 5
  | stayActive           -- 6
  | subjectMismatch      -- 7
  | subjectInactive      -- 8
  | authorityRevoked     -- 9
  | authorityInterrupted -- 10
  | assessmentInvalid    -- 11
  | invalidFormation     -- 12
  | effectUnknown        -- 13
  | insufficientInfo     -- 14
  | emptyBatch           -- 15
  deriving DecidableEq, Repr

/-- Priority rank `0..15` matching `AVACommitmentRuleLib.RefusalCode` enum discriminants. -/
def refusalRank : RefusalCode → Nat
  | .permitted => 0
  | .noOrder => 1
  | .consumed => 2
  | .cancelled => 3
  | .premature => 4
  | .expired => 5
  | .stayActive => 6
  | .subjectMismatch => 7
  | .subjectInactive => 8
  | .authorityRevoked => 9
  | .authorityInterrupted => 10
  | .assessmentInvalid => 11
  | .invalidFormation => 12
  | .effectUnknown => 13
  | .insufficientInfo => 14
  | .emptyBatch => 15

/-- Commitment rule v1 configuration (`AVACommitmentRuleLib.RuleConfig`). -/
structure RuleConfig where
  approvalRule : ApprovalRule
  assessmentRule : AssessmentRule
  requireActiveSubjectOnS : Bool
  deriving DecidableEq, Repr

/-- Commitment rule v1 evaluation facts (`AVACommitmentRuleLib.RuleFacts`). -/
structure RuleFacts where
  orderExists : Bool
  consumed : Bool
  cancelled : Bool
  premature : Bool
  expired : Bool
  stayBlocked : Bool
  subjectMismatch : Bool
  subjectInactive : Bool
  authCurrent : Bool
  authUnbroken : Bool
  assessmentCurrent : Bool
  formationValid : Bool
  effectUnknown : Bool
  insufficientInfo : Bool
  emptyBatch : Bool
  deriving DecidableEq, Repr

/-- All-false zero-initialized `RuleFacts`. -/
def emptyFacts : RuleFacts :=
  { orderExists := false
    consumed := false
    cancelled := false
    premature := false
    expired := false
    stayBlocked := false
    subjectMismatch := false
    subjectInactive := false
    authCurrent := false
    authUnbroken := false
    assessmentCurrent := false
    formationValid := false
    effectUnknown := false
    insufficientInfo := false
    emptyBatch := false }

/-- Pure canonical 4-bit refusal evaluator (`AVACommitmentRuleLib.evaluateRule`). -/
def evaluateRule (cfg : RuleConfig) (facts : RuleFacts) : RefusalCode :=
  if !facts.orderExists then .noOrder
  else if facts.consumed then .consumed
  else if facts.cancelled then .cancelled
  else if facts.premature then .premature
  else if facts.expired then .expired
  else if facts.stayBlocked then .stayActive
  else if (cfg.approvalRule != .standing || cfg.requireActiveSubjectOnS) && facts.subjectMismatch then
    .subjectMismatch
  else if (cfg.approvalRule != .standing || cfg.requireActiveSubjectOnS) && facts.subjectInactive then
    .subjectInactive
  else if cfg.approvalRule != .standing && !facts.authCurrent then
    .authorityRevoked
  else if cfg.approvalRule == .uninterrupted && !facts.authUnbroken then
    .authorityInterrupted
  else if cfg.assessmentRule == .atExecution && !facts.assessmentCurrent then
    .assessmentInvalid
  else if !facts.formationValid then .invalidFormation
  else if facts.effectUnknown then .effectUnknown
  else if facts.insufficientInfo then .insufficientInfo
  else if facts.emptyBatch then .emptyBatch
  else .permitted

/-- Whether refusal condition `c` (for `1 <= refusalRank c <= 15`) is triggered by `facts`
    under `cfg`. -/
def isFailureActive (cfg : RuleConfig) (facts : RuleFacts) : RefusalCode → Bool
  | .permitted => false
  | .noOrder => !facts.orderExists
  | .consumed => facts.consumed
  | .cancelled => facts.cancelled
  | .premature => facts.premature
  | .expired => facts.expired
  | .stayActive => facts.stayBlocked
  | .subjectMismatch =>
      (cfg.approvalRule != .standing || cfg.requireActiveSubjectOnS) && facts.subjectMismatch
  | .subjectInactive =>
      (cfg.approvalRule != .standing || cfg.requireActiveSubjectOnS) && facts.subjectInactive
  | .authorityRevoked => cfg.approvalRule != .standing && !facts.authCurrent
  | .authorityInterrupted => cfg.approvalRule == .uninterrupted && !facts.authUnbroken
  | .assessmentInvalid => cfg.assessmentRule == .atExecution && !facts.assessmentCurrent
  | .invalidFormation => !facts.formationValid
  | .effectUnknown => facts.effectUnknown
  | .insufficientInfo => facts.insufficientInfo
  | .emptyBatch => facts.emptyBatch

/-- Strictness partial order on `RuleConfig`: `S <= L <= U`, `AtSelection <= AtExecution`,
    and `requireActiveSubjectOnS : false <= true` when both configs use `standing`. -/
def ConfigLe (cfg₁ cfg₂ : RuleConfig) : Prop :=
  approvalRuleRank cfg₁.approvalRule ≤ approvalRuleRank cfg₂.approvalRule ∧
  assessmentRuleRank cfg₁.assessmentRule ≤ assessmentRuleRank cfg₂.assessmentRule ∧
  (cfg₁.approvalRule = .standing → cfg₂.approvalRule = .standing →
    cfg₁.requireActiveSubjectOnS = true → cfg₂.requireActiveSubjectOnS = true)

/-! ## Section 1: Permission Revocation Epochs (`AVAAuthorityMatrix.sol`) -/

/-- Permission slot key `(appId, roleKey, actionKey)` in `AVAAuthorityMatrix`. -/
structure PermKey where
  appId : Nat
  roleKey : Nat
  actionKey : Nat
  deriving DecidableEq, Repr

/-- Packed slot state (`allowed` bit + monotonic `revocationEpoch`) in `AVAAuthorityMatrix`. -/
structure PermSlot where
  allowed : Bool
  revocationEpoch : Nat
  deriving DecidableEq, Repr

/-- Permission state mapping every `(appId, roleKey, actionKey)` to its slot. -/
abbrev PermState := PermKey → PermSlot

/-- Initial permission state: all permissions disallowed at epoch `0`. -/
def emptyPermState : PermState :=
  fun _ => { allowed := false, revocationEpoch := 0 }

/-- Single-slot transition mirroring `AVAAuthorityMatrix._setPermission`:
    increments `revocationEpoch` strictly on `true -> false`, preserving epoch on
    `false -> true` grants/restores and no-op writes. -/
def applySetPermission (slot : PermSlot) (allowed : Bool) : PermSlot :=
  if slot.allowed != allowed then
    if allowed then
      { slot with allowed := true }
    else
      { allowed := false, revocationEpoch := slot.revocationEpoch + 1 }
  else
    slot

/-- Actions on `AVAAuthorityMatrix` permission slots. -/
inductive PermAction where
  | setPermission (key : PermKey) (allowed : Bool)
  deriving DecidableEq, Repr

/-- Single-step relation for `AVAAuthorityMatrix.setPermission`. -/
inductive PermStep : PermState → PermAction → PermState → Prop where
  | setPermission (st : PermState) (k : PermKey) (allowed : Bool) :
      PermStep st (.setPermission k allowed)
        (mapUpdate st k (applySetPermission (st k) allowed))

/-- Multi-step reflexive-transitive trace of permission updates. -/
inductive PermTrace : PermState → PermState → Prop where
  | refl (st : PermState) : PermTrace st st
  | tail {st₁ st₂ st₃ : PermState} {act : PermAction} :
      PermTrace st₁ st₂ → PermStep st₂ act st₃ → PermTrace st₁ st₃

/-- Exact revocation-epoch transition semantics for `setPermission`:
    epoch increases by 1 on `true -> false`, is preserved on `false -> true` restore/grant
    and on no-op writes, and unrelated keys are untouched. -/
theorem permStep_epoch_semantics
    {st st' : PermState} {k : PermKey} {allowed : Bool}
    (hstep : PermStep st (.setPermission k allowed) st') :
    (st' k).allowed = allowed ∧
    ((st k).allowed = true ∧ allowed = false →
      (st' k).revocationEpoch = (st k).revocationEpoch + 1) ∧
    (((st k).allowed = false ∨ allowed = true) →
      (st' k).revocationEpoch = (st k).revocationEpoch) ∧
    (∀ k', k' ≠ k → st' k' = st k') := by
  cases hstep
  refine ⟨?_, ?_, ?_, ?_⟩
  · cases hcur : (st k).allowed <;> cases allowed <;> simp [mapUpdate, applySetPermission, hcur]
  · intro ⟨ht, hf⟩
    simp [mapUpdate, applySetPermission, ht, hf]
  · intro hpres
    rcases hpres with hf | ht
    · cases allowed <;> simp [mapUpdate, applySetPermission, hf]
    · cases hcur : (st k).allowed <;> simp [mapUpdate, applySetPermission, hcur, ht]
  · intro k' hne
    simp [mapUpdate, hne]

/-- Permission revocation epochs are monotonically non-decreasing across arbitrary traces. -/
theorem permTrace_epoch_monotone
    {st₁ st₂ : PermState} (htrace : PermTrace st₁ st₂) (k : PermKey) :
    (st₁ k).revocationEpoch ≤ (st₂ k).revocationEpoch := by
  induction htrace with
  | refl => exact Nat.le_refl _
  | @tail stMid stEnd act _ hstep ih =>
      cases hstep with
      | setPermission k' allowed =>
          if hEq : k = k' then
            subst hEq
            cases hcur : (stMid k).allowed <;> cases allowed <;>
              simp [mapUpdate, applySetPermission, hcur] <;> omega
          else
            simp [mapUpdate, hEq]
            exact ih

/-- Any `true -> false` revocation break along a trace after commitment formation strictly
    increases `revocationEpoch` above `formationEpoch` permanently — even if permission is
    subsequently restored (`(st3 k).allowed = true`) — causing Rule U (`uninterrupted`) to
    refuse stale commitments permanently. -/
theorem revocation_break_permanently_blocks_rule_u
    {st0 st1 st2 st3 : PermState} {k : PermKey}
    (h01 : PermTrace st0 st1)
    (hAllowed : (st1 k).allowed = true)
    (hRevoke : PermStep st1 (.setPermission k false) st2)
    (h23 : PermTrace st2 st3) :
    (st0 k).revocationEpoch < (st3 k).revocationEpoch ∧
    ∀ (cfg : RuleConfig) (facts : RuleFacts),
      cfg.approvalRule = .uninterrupted →
      facts.authUnbroken = decide ((st3 k).revocationEpoch = (st0 k).revocationEpoch) →
      evaluateRule cfg facts ≠ .permitted := by
  have hle01 := permTrace_epoch_monotone h01 k
  have hinc := (permStep_epoch_semantics hRevoke).2.1 ⟨hAllowed, rfl⟩
  have hle23 := permTrace_epoch_monotone h23 k
  have hlt : (st0 k).revocationEpoch < (st3 k).revocationEpoch := by omega
  refine ⟨hlt, ?_⟩
  intro cfg facts hU hunb
  have hunbFalse : facts.authUnbroken = false := by
    rw [hunb]
    exact decide_eq_false (Nat.ne_of_gt hlt)
  unfold evaluateRule
  simp only [hU, hunbFalse, beq_self_eq_true, Bool.not_false, Bool.and_self, ↓reduceIte]
  repeat' (split <;> first | decide | skip)

/-! ## Section 2: Dispatch Track Guard (`AVADispatchTrackGuard.sol`) -/

/-- Dispatch execution tracks (`AVADispatchTrackGuard.TRACK_*`). -/
inductive DispatchTrack where
  | none            -- 0
  | direct          -- 1
  | batchCommitment -- 2
  | proofSettlement -- 3
  deriving DecidableEq, Repr

/-- Whether `t` is one of the three active execution tracks (`1..3`). -/
def isExecutionTrack : DispatchTrack → Bool
  | .none => false
  | .direct => true
  | .batchCommitment => true
  | .proofSettlement => true

/-- Lifecycle stages of a tracked obligation (`AVADispatchTrackGuard.STAGE_*`). -/
inductive DispatchStage where
  | none       -- 0
  | claimed    -- 1
  | dispatched -- 2
  | produced   -- 3
  deriving DecidableEq, Repr

/-- Append-only produced correction kinds (`AVADispatchTrackGuard.ProducedCorrectionKind`). -/
inductive ProducedCorrectionKind where
  | none
  | amendEffect
  | disputeProduced
  | voidAndReopen
  deriving DecidableEq, Repr

/-- Per-obligation dispatch slot (`AVADispatchTrackGuard.DispatchState`). -/
structure ObligationDispatch where
  track : DispatchTrack
  stage : DispatchStage
  handoffEpoch : Nat
  deriving DecidableEq, Repr

/-- Immutable first produced report for an obligation (`obligationEffectHash` / `obligationProducedAt`). -/
structure OriginalProduced where
  effectHash : Nat
  occurredAt : Nat
  deriving DecidableEq, Repr

/-- Append-only produced correction record (`AVADispatchTrackGuard.ProducedCorrectionRecord`). -/
structure ProducedCorrectionRecord where
  correctionId : Nat
  previousCorrectionId : Nat
  obligationId : Nat
  handoffEpoch : Nat
  kind : ProducedCorrectionKind
  effectiveEffectHash : Nat
  effectiveOccurredAt : Nat
  reasonHash : Nat
  deriving DecidableEq, Repr

/-- Modelled state of `AVADispatchTrackGuard`, including append-only audit logs of
    `(obligationId, handoffEpoch, track)` dispatches and productions. -/
structure DispatchGuardState where
  dispatch : Nat → ObligationDispatch
  originalProduced : Nat → Option OriginalProduced
  producedByEpoch : Nat → Nat → Option OriginalProduced
  corrections : Nat → Option ProducedCorrectionRecord
  latestCorrectionId : Nat → Nat
  nextCorrectionId : Nat
  dispatchLog : List (Nat × Nat × DispatchTrack)
  producedLog : List (Nat × Nat × DispatchTrack)

/-- Empty initial dispatch-guard state (`nextCorrectionId = 1`). -/
def emptyDispatchState : DispatchGuardState :=
  { dispatch := fun _ => { track := .none, stage := .none, handoffEpoch := 0 }
    originalProduced := fun _ => none
    producedByEpoch := fun _ _ => none
    corrections := fun _ => none
    latestCorrectionId := fun _ => 0
    nextCorrectionId := 1
    dispatchLog := []
    producedLog := [] }

/-- Protocol actions on `AVADispatchTrackGuard`. -/
inductive DispatchAction where
  | claimDispatchTrack (obId : Nat) (track : DispatchTrack)
  | consumeForTrack (obId : Nat) (track : DispatchTrack) (expectedEpoch : Nat)
  | releaseDispatchTrackForHandoff (obId : Nat) (reasonHash : Nat)
  | recordFormalExclusion (obId : Nat) (reasonHash : Nat)
  | markObligationProduced (obId : Nat) (effectHash occurredAt : Nat)
  | recordProducedCorrection (obId : Nat) (kind : ProducedCorrectionKind)
      (effHash effAt reasonHash : Nat)
  deriving DecidableEq, Repr

/-- Single-step relation mirroring `AVADispatchTrackGuard.sol`. -/
inductive DispatchStep : DispatchGuardState → DispatchAction → DispatchGuardState → Prop where
  | claimDispatchTrack {st : DispatchGuardState} {obId : Nat} {tr : DispatchTrack} :
      obId ≠ 0 →
      isExecutionTrack tr = true →
      (st.dispatch obId).stage ≠ .produced →
      (st.dispatch obId).stage ≠ .dispatched →
      ((st.dispatch obId).stage = .claimed → (st.dispatch obId).track = tr) →
      DispatchStep st (.claimDispatchTrack obId tr)
        { st with
          dispatch := mapUpdate st.dispatch obId
            { (st.dispatch obId) with track := tr, stage := .claimed } }
  | consumeForTrack {st : DispatchGuardState} {obId : Nat} {tr : DispatchTrack}
      {expectedEpoch : Nat} :
      obId ≠ 0 →
      isExecutionTrack tr = true →
      (st.dispatch obId).stage ≠ .produced →
      (st.dispatch obId).stage ≠ .dispatched →
      ((st.dispatch obId).stage = .claimed → (st.dispatch obId).track = tr) →
      (st.dispatch obId).handoffEpoch = expectedEpoch →
      DispatchStep st (.consumeForTrack obId tr expectedEpoch)
        { st with
          dispatch := mapUpdate st.dispatch obId
            { (st.dispatch obId) with track := tr, stage := .dispatched }
          dispatchLog := st.dispatchLog ++ [(obId, expectedEpoch, tr)] }
  | releaseDispatchTrackForHandoff {st : DispatchGuardState} {obId reasonHash : Nat} :
      obId ≠ 0 →
      reasonHash ≠ 0 →
      (st.dispatch obId).stage = .claimed →
      DispatchStep st (.releaseDispatchTrackForHandoff obId reasonHash)
        { st with
          dispatch := mapUpdate st.dispatch obId
            { track := .none
              stage := .none
              handoffEpoch := (st.dispatch obId).handoffEpoch + 1 } }
  | recordFormalExclusion {st : DispatchGuardState} {obId reasonHash : Nat} :
      obId ≠ 0 →
      reasonHash ≠ 0 →
      (st.dispatch obId).stage = .dispatched →
      DispatchStep st (.recordFormalExclusion obId reasonHash)
        { st with
          dispatch := mapUpdate st.dispatch obId
            { track := .none
              stage := .none
              handoffEpoch := (st.dispatch obId).handoffEpoch + 1 } }
  | markObligationProduced {st : DispatchGuardState} {obId effectHash occurredAt : Nat} :
      obId ≠ 0 →
      effectHash ≠ 0 →
      occurredAt ≠ 0 →
      (st.dispatch obId).stage ≠ .produced →
      DispatchStep st (.markObligationProduced obId effectHash occurredAt)
        { st with
          dispatch := mapUpdate st.dispatch obId
            { (st.dispatch obId) with stage := .produced }
          originalProduced :=
            match st.originalProduced obId with
            | none => mapUpdate st.originalProduced obId (some { effectHash, occurredAt })
            | some _ => st.originalProduced
          producedByEpoch :=
            match st.originalProduced obId with
            | none => st.producedByEpoch
            | some _ =>
                fun o e =>
                  if o = obId ∧ e = (st.dispatch obId).handoffEpoch then
                    some { effectHash, occurredAt }
                  else
                    st.producedByEpoch o e
          producedLog :=
            st.producedLog ++ [(obId, (st.dispatch obId).handoffEpoch, (st.dispatch obId).track)] }
  | recordProducedCorrection {st : DispatchGuardState} {obId : Nat}
      {kind : ProducedCorrectionKind} {effHash effAt reasonHash : Nat} :
      obId ≠ 0 →
      reasonHash ≠ 0 →
      kind ≠ .none →
      (st.dispatch obId).stage = .produced →
      (kind = .amendEffect → effHash ≠ 0 ∧ effAt ≠ 0) →
      DispatchStep st (.recordProducedCorrection obId kind effHash effAt reasonHash)
        (let cur := st.dispatch obId
         let cid := st.nextCorrectionId
         let prevCid := st.latestCorrectionId obId
         let nextDisp :=
           match kind with
           | .voidAndReopen => { track := .none, stage := .none, handoffEpoch := cur.handoffEpoch + 1 }
           | _ => cur
         let recHash := match kind with | .voidAndReopen => 0 | _ => effHash
         let recAt := match kind with | .voidAndReopen => 0 | _ => effAt
         { st with
           dispatch := mapUpdate st.dispatch obId nextDisp
           corrections := mapUpdate st.corrections cid
             (some { correctionId := cid
                     previousCorrectionId := prevCid
                     obligationId := obId
                     handoffEpoch := cur.handoffEpoch
                     kind := kind
                     effectiveEffectHash := recHash
                     effectiveOccurredAt := recAt
                     reasonHash := reasonHash })
           latestCorrectionId := mapUpdate st.latestCorrectionId obId cid
           nextCorrectionId := cid + 1 })

/-- Multi-step trace of `DispatchStep`. -/
inductive DispatchTrace : DispatchGuardState → DispatchGuardState → Prop where
  | refl (st : DispatchGuardState) : DispatchTrace st st
  | tail {st₁ st₂ st₃ : DispatchGuardState} {act : DispatchAction} :
      DispatchTrace st₁ st₂ → DispatchStep st₂ act st₃ → DispatchTrace st₁ st₃

/-- Trace excluding `voidAndReopen` on a specific obligation `obId`. -/
inductive NoVoidReopenTrace (obId : Nat) : DispatchGuardState → DispatchGuardState → Prop where
  | refl (st : DispatchGuardState) : NoVoidReopenTrace obId st st
  | tail {st₁ st₂ st₃ : DispatchGuardState} {act : DispatchAction} :
      NoVoidReopenTrace obId st₁ st₂ →
      DispatchStep st₂ act st₃ →
      (∀ eh ea rh, act ≠ .recordProducedCorrection obId .voidAndReopen eh ea rh) →
      NoVoidReopenTrace obId st₁ st₃

/-- Inductive state invariant for `AVADispatchTrackGuard`. -/
structure DispatchWellFormed (st : DispatchGuardState) : Prop where
  nextCorr_pos : 1 ≤ st.nextCorrectionId
  corr_bounded : ∀ cid rec, st.corrections cid = some rec →
    1 ≤ cid ∧ cid < st.nextCorrectionId ∧ rec.correctionId = cid
  dispatch_log_epoch : ∀ ob e tr, (ob, e, tr) ∈ st.dispatchLog →
    e ≤ (st.dispatch ob).handoffEpoch ∧
    (e = (st.dispatch ob).handoffEpoch →
      ((st.dispatch ob).stage = .dispatched ∨ (st.dispatch ob).stage = .produced) ∧
      tr = (st.dispatch ob).track)
  produced_log_epoch : ∀ ob e tr, (ob, e, tr) ∈ st.producedLog →
    e ≤ (st.dispatch ob).handoffEpoch ∧
    (e = (st.dispatch ob).handoffEpoch →
      (st.dispatch ob).stage = .produced ∧
      tr = (st.dispatch ob).track)
  dispatch_unique_per_epoch : ∀ ob e,
    (st.dispatchLog.filter (fun x => decide (x.1 = ob ∧ x.2.1 = e))).length ≤ 1
  produced_unique_per_epoch : ∀ ob e,
    (st.producedLog.filter (fun x => decide (x.1 = ob ∧ x.2.1 = e))).length ≤ 1
  dispatch_produced_same_track : ∀ ob e td tp,
    (ob, e, td) ∈ st.dispatchLog → (ob, e, tp) ∈ st.producedLog → td = tp

private theorem emptyDispatchState_wellFormed : DispatchWellFormed emptyDispatchState :=
  { nextCorr_pos := Nat.le_refl 1
    corr_bounded := fun _ _ h => by cases h
    dispatch_log_epoch := fun _ _ _ h => by cases h
    produced_log_epoch := fun _ _ _ h => by cases h
    dispatch_unique_per_epoch := fun _ _ => Nat.zero_le _
    produced_unique_per_epoch := fun _ _ => Nat.zero_le _
    dispatch_produced_same_track := fun _ _ _ _ h _ => by cases h }

private theorem filter_empty_of_forall_not {α : Type} (xs : List α) (p : α → Bool)
    (h : ∀ x ∈ xs, p x = false) :
    xs.filter p = [] :=
  List.filter_eq_nil_iff.mpr (fun x hx => by rw [h x hx]; decide)

private theorem resetEpoch_preserves_wellFormed
    {st : DispatchGuardState} {obId : Nat}
    (wf : DispatchWellFormed st) :
    DispatchWellFormed
      { st with
        dispatch := mapUpdate st.dispatch obId
          { track := .none
            stage := .none
            handoffEpoch := (st.dispatch obId).handoffEpoch + 1 } } :=
  { nextCorr_pos := wf.nextCorr_pos
    corr_bounded := wf.corr_bounded
    dispatch_log_epoch := fun ob e t hmem => by
      rcases wf.dispatch_log_epoch ob e t hmem with ⟨hle, _⟩
      if hOb : ob = obId then
        subst hOb
        simp only [mapUpdate, ↓reduceIte]
        exact ⟨Nat.le_succ_of_le hle, fun hEq => by omega⟩
      else
        simpa [mapUpdate, hOb] using wf.dispatch_log_epoch ob e t hmem
    produced_log_epoch := fun ob e t hmem => by
      rcases wf.produced_log_epoch ob e t hmem with ⟨hle, _⟩
      if hOb : ob = obId then
        subst hOb
        simp only [mapUpdate, ↓reduceIte]
        exact ⟨Nat.le_succ_of_le hle, fun hEq => by omega⟩
      else
        simpa [mapUpdate, hOb] using wf.produced_log_epoch ob e t hmem
    dispatch_unique_per_epoch := wf.dispatch_unique_per_epoch
    produced_unique_per_epoch := wf.produced_unique_per_epoch
    dispatch_produced_same_track := wf.dispatch_produced_same_track }

/-- Every valid `DispatchStep` preserves `DispatchWellFormed`. -/
theorem dispatchStep_preserves_wellFormed
    {st st' : DispatchGuardState} {act : DispatchAction}
    (wf : DispatchWellFormed st) (hstep : DispatchStep st act st') :
    DispatchWellFormed st' := by
  cases hstep with
  | @claimDispatchTrack obId tr _ _ hneProd hneDisp _ =>
      refine
        { nextCorr_pos := wf.nextCorr_pos
          corr_bounded := wf.corr_bounded
          dispatch_log_epoch := fun ob e t hmem => by
            rcases wf.dispatch_log_epoch ob e t hmem with ⟨hle, heq⟩
            if hOb : ob = obId then
              subst hOb
              simp only [mapUpdate, ↓reduceIte]
              refine ⟨hle, fun hEp => ?_⟩
              rcases (heq hEp).1 with hd | hp
              · exact absurd hd hneDisp
              · exact absurd hp hneProd
            else
              simpa [mapUpdate, hOb] using wf.dispatch_log_epoch ob e t hmem
          produced_log_epoch := fun ob e t hmem => by
            rcases wf.produced_log_epoch ob e t hmem with ⟨hle, heq⟩
            if hOb : ob = obId then
              subst hOb
              simp only [mapUpdate, ↓reduceIte]
              exact ⟨hle, fun hEp => absurd (heq hEp).1 hneProd⟩
            else
              simpa [mapUpdate, hOb] using wf.produced_log_epoch ob e t hmem
          dispatch_unique_per_epoch := wf.dispatch_unique_per_epoch
          produced_unique_per_epoch := wf.produced_unique_per_epoch
          dispatch_produced_same_track := wf.dispatch_produced_same_track }
  | @consumeForTrack obId tr expectedEpoch _ _ hneProd hneDisp _ hEpochEq =>
      have hnoDispAt : ∀ x ∈ st.dispatchLog,
          decide (x.1 = obId ∧ x.2.1 = expectedEpoch) = false := by
        intro ⟨o, e, t⟩ hmem
        simp only [decide_eq_false_iff_not, not_and]
        intro ho he
        subst ho; subst he
        rcases (wf.dispatch_log_epoch o _ t hmem).2 hEpochEq.symm with ⟨hd | hp, _⟩
        · exact hneDisp hd
        · exact hneProd hp
      have hnoProdAt : ∀ tp, (obId, expectedEpoch, tp) ∉ st.producedLog := by
        intro tp hmem
        have := (wf.produced_log_epoch obId expectedEpoch tp hmem).2 hEpochEq.symm
        exact hneProd this.1
      refine
        { nextCorr_pos := wf.nextCorr_pos
          corr_bounded := wf.corr_bounded
          dispatch_log_epoch := fun ob e t hmem => by
            rcases List.mem_append.mp hmem with hOld | hNew
            · rcases wf.dispatch_log_epoch ob e t hOld with ⟨hle, heq⟩
              if hOb : ob = obId then
                subst hOb
                simp only [mapUpdate, ↓reduceIte]
                refine ⟨hle, fun hEp => ?_⟩
                rcases (heq hEp).1 with hd | hp
                · exact absurd hd hneDisp
                · exact absurd hp hneProd
              else
                simpa [mapUpdate, hOb] using wf.dispatch_log_epoch ob e t hOld
            · simp only [List.mem_singleton, Prod.mk.injEq] at hNew
              rcases hNew with ⟨rfl, rfl, rfl⟩
              simp [mapUpdate, hEpochEq]
          produced_log_epoch := fun ob e t hmem => by
            rcases wf.produced_log_epoch ob e t hmem with ⟨hle, heq⟩
            if hOb : ob = obId then
              subst hOb
              simp only [mapUpdate, ↓reduceIte]
              exact ⟨hle, fun hEp => absurd (heq hEp).1 hneProd⟩
            else
              simpa [mapUpdate, hOb] using wf.produced_log_epoch ob e t hmem
          dispatch_unique_per_epoch := fun ob e => by
            rw [List.filter_append, List.length_append]
            if hMatch : ob = obId ∧ e = expectedEpoch then
              rcases hMatch with ⟨rfl, rfl⟩
              rw [filter_empty_of_forall_not _ _ hnoDispAt]
              simp
            else
              have hSing : ([(obId, expectedEpoch, tr)].filter
                  (fun x => decide (x.1 = ob ∧ x.2.1 = e))).length = 0 := by
                have hne : ¬ (obId = ob ∧ expectedEpoch = e) := fun ⟨a, b⟩ => hMatch ⟨a.symm, b.symm⟩
                simp [hne]
              rw [hSing, Nat.add_zero]
              exact wf.dispatch_unique_per_epoch ob e
          produced_unique_per_epoch := wf.produced_unique_per_epoch
          dispatch_produced_same_track := fun ob e td tp hd hp => by
            rcases List.mem_append.mp hd with hOld | hNew
            · exact wf.dispatch_produced_same_track ob e td tp hOld hp
            · simp only [List.mem_singleton, Prod.mk.injEq] at hNew
              rcases hNew with ⟨rfl, rfl, rfl⟩
              exact absurd hp (hnoProdAt tp) }
  | @releaseDispatchTrackForHandoff obId _ _ _ _ =>
      exact resetEpoch_preserves_wellFormed wf
  | @recordFormalExclusion obId _ _ _ _ =>
      exact resetEpoch_preserves_wellFormed wf
  | @markObligationProduced obId effectHash occurredAt _ _ _ hneProd =>
      let ep := (st.dispatch obId).handoffEpoch
      let tr := (st.dispatch obId).track
      have hnoProdAt : ∀ x ∈ st.producedLog,
          decide (x.1 = obId ∧ x.2.1 = ep) = false := by
        intro ⟨o, e, t⟩ hmem
        simp only [decide_eq_false_iff_not, not_and]
        intro ho he
        subst ho; subst he
        exact hneProd ((wf.produced_log_epoch o ep t hmem).2 rfl).1
      refine
        { nextCorr_pos := wf.nextCorr_pos
          corr_bounded := wf.corr_bounded
          dispatch_log_epoch := fun ob e t hmem => by
            rcases wf.dispatch_log_epoch ob e t hmem with ⟨hle, heq⟩
            if hOb : ob = obId then
              subst hOb
              simp only [mapUpdate, ↓reduceIte]
              exact ⟨hle, fun hEp => ⟨Or.inr trivial, (heq hEp).2⟩⟩
            else
              simpa [mapUpdate, hOb] using wf.dispatch_log_epoch ob e t hmem
          produced_log_epoch := fun ob e t hmem => by
            rcases List.mem_append.mp hmem with hOld | hNew
            · rcases wf.produced_log_epoch ob e t hOld with ⟨hle, heq⟩
              if hOb : ob = obId then
                subst hOb
                simp only [mapUpdate, ↓reduceIte]
                exact ⟨hle, fun hEp => absurd (heq hEp).1 hneProd⟩
              else
                simpa [mapUpdate, hOb] using wf.produced_log_epoch ob e t hOld
            · simp only [List.mem_singleton, Prod.mk.injEq] at hNew
              rcases hNew with ⟨rfl, rfl, rfl⟩
              simp [mapUpdate]
          dispatch_unique_per_epoch := wf.dispatch_unique_per_epoch
          produced_unique_per_epoch := fun ob e => by
            rw [List.filter_append, List.length_append]
            if hMatch : ob = obId ∧ e = ep then
              rcases hMatch with ⟨rfl, rfl⟩
              rw [filter_empty_of_forall_not _ _ hnoProdAt]
              simp [ep]
            else
              have hSing : ([(obId, ep, tr)].filter
                  (fun x => decide (x.1 = ob ∧ x.2.1 = e))).length = 0 := by
                have hne : ¬ (obId = ob ∧ ep = e) := fun ⟨a, b⟩ => hMatch ⟨a.symm, b.symm⟩
                simp [hne]
              rw [hSing, Nat.add_zero]
              exact wf.produced_unique_per_epoch ob e
          dispatch_produced_same_track := fun ob e td tp hd hp => by
            rcases List.mem_append.mp hp with hOld | hNew
            · exact wf.dispatch_produced_same_track ob e td tp hd hOld
            · simp only [List.mem_singleton, Prod.mk.injEq] at hNew
              rcases hNew with ⟨rfl, rfl, rfl⟩
              exact ((wf.dispatch_log_epoch ob ep td hd).2 rfl).2 }
  | @recordProducedCorrection obId kind effHash effAt reasonHash _ _ _ hProd _ =>
      refine
        { nextCorr_pos := Nat.le_trans wf.nextCorr_pos (Nat.le_succ _)
          corr_bounded := fun cid rec hrec => by
            simp only [mapUpdate] at hrec
            split at hrec
            · next heq =>
                subst heq; injection hrec with hrec; subst hrec
                exact ⟨wf.nextCorr_pos, Nat.lt_succ_self _, rfl⟩
            · rcases wf.corr_bounded cid rec hrec with ⟨h1, h2, h3⟩
              exact ⟨h1, Nat.lt_succ_of_lt h2, h3⟩
          dispatch_log_epoch := fun ob e t hmem => by
            rcases wf.dispatch_log_epoch ob e t hmem with ⟨hle, heq⟩
            if hOb : ob = obId then
              subst hOb
              cases kind <;> simp only [mapUpdate, ↓reduceIte]
              · exact ⟨hle, heq⟩
              · exact ⟨hle, heq⟩
              · exact ⟨hle, heq⟩
              · exact ⟨Nat.le_succ_of_le hle, fun hEq => by omega⟩
            else
              simpa [mapUpdate, hOb] using wf.dispatch_log_epoch ob e t hmem
          produced_log_epoch := fun ob e t hmem => by
            rcases wf.produced_log_epoch ob e t hmem with ⟨hle, heq⟩
            if hOb : ob = obId then
              subst hOb
              cases kind <;> simp only [mapUpdate, ↓reduceIte]
              · exact ⟨hle, heq⟩
              · exact ⟨hle, heq⟩
              · exact ⟨hle, heq⟩
              · exact ⟨Nat.le_succ_of_le hle, fun hEq => by omega⟩
            else
              simpa [mapUpdate, hOb] using wf.produced_log_epoch ob e t hmem
          dispatch_unique_per_epoch := wf.dispatch_unique_per_epoch
          produced_unique_per_epoch := wf.produced_unique_per_epoch
          dispatch_produced_same_track := wf.dispatch_produced_same_track }

private theorem dispatchTrace_preserves_wellFormed_from
    {st₁ st₂ : DispatchGuardState}
    (wf₁ : DispatchWellFormed st₁) (htrace : DispatchTrace st₁ st₂) :
    DispatchWellFormed st₂ := by
  induction htrace with
  | refl => exact wf₁
  | tail _ hstep ih => exact dispatchStep_preserves_wellFormed ih hstep

/-- Any multi-step `DispatchTrace` from `emptyDispatchState` preserves `DispatchWellFormed`. -/
theorem dispatchTrace_preserves_wellFormed
    {st : DispatchGuardState} (htrace : DispatchTrace emptyDispatchState st) :
    DispatchWellFormed st :=
  dispatchTrace_preserves_wellFormed_from emptyDispatchState_wellFormed htrace

private theorem dispatchStep_epoch_monotone
    {st st' : DispatchGuardState} {act : DispatchAction}
    (hstep : DispatchStep st act st') (obId : Nat) :
    (st.dispatch obId).handoffEpoch ≤ (st'.dispatch obId).handoffEpoch := by
  cases hstep with
  | @claimDispatchTrack o _ _ _ _ _ _ =>
      if h : obId = o then subst h; simp [mapUpdate] else simp [mapUpdate, h]
  | @consumeForTrack o _ _ _ _ _ _ _ _ =>
      if h : obId = o then subst h; simp [mapUpdate] else simp [mapUpdate, h]
  | @releaseDispatchTrackForHandoff o _ _ _ _ =>
      if h : obId = o then subst h; simp [mapUpdate] else simp [mapUpdate, h]
  | @recordFormalExclusion o _ _ _ _ =>
      if h : obId = o then subst h; simp [mapUpdate] else simp [mapUpdate, h]
  | @markObligationProduced o _ _ _ _ _ _ =>
      if h : obId = o then subst h; simp [mapUpdate] else simp [mapUpdate, h]
  | @recordProducedCorrection o k _ _ _ _ _ _ _ _ =>
      if h : obId = o then
        subst h
        cases k <;> simp [mapUpdate]
      else
        simp [mapUpdate, h]

private theorem dispatchTrace_epoch_monotone
    {st₁ st₂ : DispatchGuardState} (htrace : DispatchTrace st₁ st₂) (obId : Nat) :
    (st₁.dispatch obId).handoffEpoch ≤ (st₂.dispatch obId).handoffEpoch := by
  induction htrace with
  | refl => exact Nat.le_refl _
  | tail _ hstep ih => exact Nat.le_trans ih (dispatchStep_epoch_monotone hstep obId)

/-- `handoffEpoch` is monotonically non-decreasing across all `DispatchTrace`s; recording a
    formal exclusion from epoch `e` bumps `handoffEpoch` to `e + 1` and permanently blocks
    stale `consumeForTrack` attempts at any `expectedEpoch <= e` across all future traces. -/
theorem dispatch_epoch_monotone_and_exclusion_blocks_stale_replay
    {st stEx stFuture : DispatchGuardState} {obId reasonHash : Nat}
    (hExcl : DispatchStep st (.recordFormalExclusion obId reasonHash) stEx)
    (hFuture : DispatchTrace stEx stFuture) :
    (stEx.dispatch obId).handoffEpoch = (st.dispatch obId).handoffEpoch + 1 ∧
    (stEx.dispatch obId).stage = .none ∧
    (st.dispatch obId).handoffEpoch < (stFuture.dispatch obId).handoffEpoch ∧
    (∀ tr staleEpoch stNext,
      staleEpoch ≤ (st.dispatch obId).handoffEpoch →
      ¬ DispatchStep stFuture (.consumeForTrack obId tr staleEpoch) stNext) := by
  have hExEp : (stEx.dispatch obId).handoffEpoch = (st.dispatch obId).handoffEpoch + 1 := by
    cases hExcl; simp [mapUpdate]
  have hExStage : (stEx.dispatch obId).stage = .none := by
    cases hExcl; simp [mapUpdate]
  have hMono := dispatchTrace_epoch_monotone hFuture obId
  have hLt : (st.dispatch obId).handoffEpoch < (stFuture.dispatch obId).handoffEpoch := by
    omega
  refine ⟨hExEp, hExStage, hLt, ?_⟩
  intro tr staleEpoch stNext hStale hConsume
  cases hConsume with
  | consumeForTrack _ _ _ _ _ hEq => omega

private theorem filter_len_le_one_mem_eq {α : Type} {xs : List α} {p : α → Bool}
    (hlen : (xs.filter p).length ≤ 1) {a b : α}
    (ha : a ∈ xs) (hb : b ∈ xs) (hpa : p a = true) (hpb : p b = true) :
    a = b := by
  have ha' : a ∈ xs.filter p := List.mem_filter.mpr ⟨ha, hpa⟩
  have hb' : b ∈ xs.filter p := List.mem_filter.mpr ⟨hb, hpb⟩
  cases hf : xs.filter p with
  | nil => rw [hf] at ha'; cases ha'
  | cons x rest =>
      rw [hf] at hlen ha' hb'
      cases rest with
      | nil =>
          simp only [List.mem_singleton] at ha' hb'
          exact ha'.trans hb'.symm
      | cons _ _ => simp at hlen

/-- Cross-track single-dispatch and single-production exclusion:
    1. Across any trace from `emptyDispatchState`, at most one track dispatches and at most one
       track produces `(obId, epoch)`, and if both occur they agree on the same track.
    2. While an obligation is `dispatched`, no track can claim or consume it until formal
       exclusion advances `handoffEpoch`.
    3. Once an obligation is `produced` on track `t`, across any trace without `voidAndReopen`
       on `obId`, it stays `produced` on `t` and cannot be consumed (`consumeForTrack`) or
       re-produced (`markObligationProduced`). -/
theorem cross_track_single_dispatch_and_production_exclusion
    {st : DispatchGuardState} (htrace : DispatchTrace emptyDispatchState st) :
    (∀ ob e t1 t2, (ob, e, t1) ∈ st.dispatchLog → (ob, e, t2) ∈ st.dispatchLog → t1 = t2) ∧
    (∀ ob e t1 t2, (ob, e, t1) ∈ st.producedLog → (ob, e, t2) ∈ st.producedLog → t1 = t2) ∧
    (∀ ob e td tp, (ob, e, td) ∈ st.dispatchLog → (ob, e, tp) ∈ st.producedLog → td = tp) ∧
    (∀ ob tr e st', (st.dispatch ob).stage = .dispatched →
      ¬ DispatchStep st (.consumeForTrack ob tr e) st' ∧
      ¬ DispatchStep st (.claimDispatchTrack ob tr) st') ∧
    (∀ ob st2, (st.dispatch ob).stage = .produced → NoVoidReopenTrace ob st st2 →
      (st2.dispatch ob).stage = .produced ∧
      (st2.dispatch ob).track = (st.dispatch ob).track ∧
      (∀ tr e st', ¬ DispatchStep st2 (.consumeForTrack ob tr e) st') ∧
      (∀ eh ea st', ¬ DispatchStep st2 (.markObligationProduced ob eh ea) st')) := by
  have wf := dispatchTrace_preserves_wellFormed htrace
  refine ⟨?_, ?_, wf.dispatch_produced_same_track, ?_, ?_⟩
  · intro ob e t1 t2 h1 h2
    have heq := filter_len_le_one_mem_eq (wf.dispatch_unique_per_epoch ob e) h1 h2
      (by simp) (by simp)
    injection heq with _ h2'
    injection h2' with _ ht
  · intro ob e t1 t2 h1 h2
    have heq := filter_len_le_one_mem_eq (wf.produced_unique_per_epoch ob e) h1 h2
      (by simp) (by simp)
    injection heq with _ h2'
    injection h2' with _ ht
  · intro ob tr e st' hDisp
    refine ⟨?_, ?_⟩
    · intro hc; cases hc with | consumeForTrack _ _ _ hne _ _ => exact hne hDisp
    · intro hc; cases hc with | claimDispatchTrack _ _ _ hne _ => exact hne hDisp
  · intro ob st2 hProd hNoVoid
    have hKeep : (st2.dispatch ob).stage = .produced ∧
        (st2.dispatch ob).track = (st.dispatch ob).track := by
      induction hNoVoid with
      | refl => exact ⟨hProd, rfl⟩
      | @tail sMid sEnd act _ hstep hnotVoid ih =>
          rcases ih with ⟨ihStage, ihTrack⟩
          cases hstep with
          | @claimDispatchTrack o _ _ _ hneProd _ _ =>
              if h : ob = o then subst h; exact absurd ihStage hneProd
              else simp [mapUpdate, h, ihStage, ihTrack]
          | @consumeForTrack o _ _ _ _ hneProd _ _ _ =>
              if h : ob = o then subst h; exact absurd ihStage hneProd
              else simp [mapUpdate, h, ihStage, ihTrack]
          | @releaseDispatchTrackForHandoff o _ _ _ hCl =>
              if h : ob = o then subst h; rw [ihStage] at hCl; cases hCl
              else simp [mapUpdate, h, ihStage, ihTrack]
          | @recordFormalExclusion o _ _ _ hDi =>
              if h : ob = o then subst h; rw [ihStage] at hDi; cases hDi
              else simp [mapUpdate, h, ihStage, ihTrack]
          | @markObligationProduced o _ _ _ _ _ hneProd =>
              if h : ob = o then subst h; exact absurd ihStage hneProd
              else simp [mapUpdate, h, ihStage, ihTrack]
          | @recordProducedCorrection o k eh ea rh _ _ _ _ _ =>
              if h : ob = o then
                subst h
                cases k with
                | voidAndReopen => exact absurd rfl (hnotVoid eh ea rh)
                | none => simp [mapUpdate, ihStage, ihTrack]
                | amendEffect => simp [mapUpdate, ihStage, ihTrack]
                | disputeProduced => simp [mapUpdate, ihStage, ihTrack]
              else
                simp [mapUpdate, h, ihStage, ihTrack]
    refine ⟨hKeep.1, hKeep.2, ?_, ?_⟩
    · intro tr e st' hc; cases hc with | consumeForTrack _ _ hne _ _ _ => exact hne hKeep.1
    · intro eh ea st' hm; cases hm with | markObligationProduced _ _ _ hne => exact hne hKeep.1

private theorem dispatchStep_preserves_original_and_corrections
    {st st' : DispatchGuardState} {act : DispatchAction}
    (wf : DispatchWellFormed st) (hstep : DispatchStep st act st') :
    (∀ ob orig, st.originalProduced ob = some orig → st'.originalProduced ob = some orig) ∧
    (∀ cid rec, st.corrections cid = some rec → st'.corrections cid = some rec) := by
  cases hstep with
  | claimDispatchTrack => exact ⟨fun _ _ h => h, fun _ _ h => h⟩
  | consumeForTrack => exact ⟨fun _ _ h => h, fun _ _ h => h⟩
  | releaseDispatchTrackForHandoff => exact ⟨fun _ _ h => h, fun _ _ h => h⟩
  | recordFormalExclusion => exact ⟨fun _ _ h => h, fun _ _ h => h⟩
  | @markObligationProduced obId _ _ _ _ _ _ =>
      refine ⟨fun ob orig h => ?_, fun _ _ h => h⟩
      if hEq : ob = obId then
        subst hEq; simp [h]
      else
        cases hcur : st.originalProduced obId <;> simp [mapUpdate, hEq, h]
  | recordProducedCorrection =>
      refine ⟨fun _ _ h => h, fun cid rec h => ?_⟩
      have hLt := (wf.corr_bounded cid rec h).2.1
      simp [mapUpdate, Nat.ne_of_lt hLt, h]

/-- Append-only produced corrections (including `amendEffect`, `disputeProduced`, and
    `voidAndReopen` followed by re-production) never overwrite or erase an obligation's
    original produced record or any prior correction record. -/
theorem produced_corrections_preserve_original_record_and_history
    {st₁ st₂ : DispatchGuardState}
    (wf₁ : DispatchWellFormed st₁) (htrace : DispatchTrace st₁ st₂) :
    (∀ ob orig, st₁.originalProduced ob = some orig → st₂.originalProduced ob = some orig) ∧
    (∀ cid rec, st₁.corrections cid = some rec → st₂.corrections cid = some rec) := by
  induction htrace with
  | refl => exact ⟨fun _ _ h => h, fun _ _ h => h⟩
  | @tail sMid sEnd _ htr hstep ih =>
      have wfMid := dispatchTrace_preserves_wellFormed_from wf₁ htr
      have hPres := dispatchStep_preserves_original_and_corrections wfMid hstep
      exact ⟨fun ob orig h => hPres.1 ob orig (ih.1 ob orig h),
             fun cid rec h => hPres.2 cid rec (ih.2 cid rec h)⟩

/-! ## Section 3: Notice Obligation Three-State Derivation & Append-Only Voiding
    (`AVANoticeObligationExtension.sol`) -/

/-- Bounded per-state transition-chain hop budget (`AVANoticeObligationExtension.MAX_STATE_TRANSITION_HOPS`). -/
def MAX_STATE_TRANSITION_HOPS : Nat := 64

/-- Three-state notice derivation status (`DERIVATION_NOT_TRIGGERED / TRIGGERED / UNKNOWN`). -/
inductive DerivationStatus where
  | notTriggered -- 0
  | triggered    -- 1
  | unknown      -- 2
  deriving DecidableEq, Repr

/-- Recognised-state lifecycle status (`AVACoreTypes.RecognisedStateStatus`). -/
inductive RecognisedStatus where
  | none
  | draft
  | registered
  | provisional
  | challengeable
  | vested
  | frozen
  | downgraded
  | voided
  | restored
  deriving DecidableEq, Repr

/-- Narrowing status predicate (`AVANoticeObligationExtension._isNarrowingStatus`). -/
def isNarrowingStatus : RecognisedStatus → Bool
  | .downgraded => true
  | .voided => true
  | _ => false

/-- Kernel read outcome distinguishing verified invalid reference from read failure
    (`READ_OK / READ_INVALID_REF / READ_FAILED`). -/
inductive KernelRead (α : Type) where
  | ok (val : α)
  | invalidRef
  | failed
  deriving DecidableEq, Repr

/-- Per-state transition link returned by `AVAGovernanceKernel.getRecognisedStateTransitionLink`. -/
structure TransitionLink where
  stateId : Nat
  prevTxId : Nat
  toStatus : RecognisedStatus
  createdAt : Nat
  deriving DecidableEq, Repr

/-- Read-only view of the Core Kernel for notice derivation. -/
structure KernelView where
  stateLastTx : Nat → KernelRead Nat
  transitionLink : Nat → KernelRead TransitionLink

/-- Bounded backward walk along a single state's transition chain (`_discoverFirstTrigger` loop).
    `rem` starts at `MAX_STATE_TRANSITION_HOPS = 64`, allowing at most 64 hops (`hops = 0..64`). -/
def discoverLoop (kv : KernelView) (originStateId originTxId : Nat) :
    Nat → Nat → Option (Nat × Nat) → (DerivationStatus × Nat × Nat)
  | rem, cur, earliest =>
      if cur = originTxId then
        match earliest with
        | some (tx, ts) => (.triggered, tx, ts)
        | none => (.unknown, 0, 0)
      else
        match rem with
        | 0 => (.unknown, 0, 0)
        | rem' + 1 =>
            if cur = 0 ∨ cur < originTxId then
              (.notTriggered, 0, 0)
            else
              match kv.transitionLink cur with
              | .ok link =>
                  if link.stateId ≠ originStateId ∨ link.prevTxId ≥ cur then
                    (.unknown, 0, 0)
                  else
                    let earliest' :=
                      if isNarrowingStatus link.toStatus then some (cur, link.createdAt)
                      else earliest
                    discoverLoop kv originStateId originTxId rem' link.prevTxId earliest'
              | .invalidRef => (.unknown, 0, 0)
              | .failed => (.unknown, 0, 0)

/-- Full single-state kernel trigger discovery (`AVANoticeObligationExtension._discoverFirstTrigger`). -/
def discoverFirstTrigger (kv : KernelView) (originStateId originTxId : Nat) :
    DerivationStatus × Nat × Nat :=
  if originStateId = 0 ∨ originTxId = 0 then
    (.notTriggered, 0, 0)
  else
    match kv.stateLastTx originStateId with
    | .failed => (.unknown, 0, 0)
    | .invalidRef => (.notTriggered, 0, 0)
    | .ok lastTxId =>
        if lastTxId ≤ originTxId then
          (.notTriggered, 0, 0)
        else
          match kv.transitionLink originTxId with
          | .failed => (.unknown, 0, 0)
          | .invalidRef => (.notTriggered, 0, 0)
          | .ok orig =>
              if orig.stateId ≠ originStateId ∨ orig.toStatus ≠ .vested then
                (.notTriggered, 0, 0)
              else
                discoverLoop kv originStateId originTxId MAX_STATE_TRANSITION_HOPS lastTxId none

/-- Policy revision entry (`AVANoticeObligationExtension.NoticeWindowRevision`). -/
structure NoticeWindowRevision where
  effectiveFromTransitionId : Nat
  effectiveAt : Nat
  window : Nat
  deriving DecidableEq, Repr

/-- Strictly increasing `effectiveFromTransitionId` invariant on `noticeWindowRevisions`. -/
def RevisionsWellFormed (revs : List NoticeWindowRevision) : Prop :=
  revs.Pairwise (fun a b => a.effectiveFromTransitionId < b.effectiveFromTransitionId)

/-- Causal `transitionId` window lookup (`AVANoticeObligationExtension.noticeWindowForTransition`).
    Returns the latest revision with `effectiveFromTransitionId <= txId`, completely independent
    of `effectiveAt` timestamps. -/
def lookupNoticeWindowByTransition (revs : List NoticeWindowRevision) (txId : Nat) : Nat × Bool :=
  match revs.reverse.find? (fun r => decide (r.effectiveFromTransitionId ≤ txId)) with
  | none => (0, false)
  | some r => (r.window, decide (0 < r.window))

/-- Update `noticeWindowRevisions` (`AVANoticeObligationExtension.setNoticeWindow`). -/
def applySetNoticeWindow (revs : List NoticeWindowRevision) (nextTx nowTs w : Nat) :
    List NoticeWindowRevision :=
  match revs.getLast? with
  | none =>
      if w = 0 then []
      else [{ effectiveFromTransitionId := nextTx, effectiveAt := nowTs, window := w }]
  | some tail =>
      if tail.window = w then revs
      else if tail.effectiveFromTransitionId = nextTx then
        revs.dropLast ++ [{ tail with effectiveAt := nowTs, window := w }]
      else if tail.effectiveFromTransitionId < nextTx then
        revs ++ [{ effectiveFromTransitionId := nextTx, effectiveAt := nowTs, window := w }]
      else revs

/-- Notice correction kinds (`AVANoticeObligationExtension.NoticeCorrectionKind`). -/
inductive NoticeCorrectionKind where
  | none
  | amendDetails
  | amendDelivery
  | voidNotice
  deriving DecidableEq, Repr

/-- Initial stored notice record (`AVANoticeObligationExtension.NoticeRecord`). -/
structure NoticeRecord where
  triggeredAt : Nat
  dueAt : Nat
  actualDeliveredAt : Nat
  closedAt : Nat
  closed : Bool
  deriving DecidableEq, Repr

/-- Append-only notice correction record (`AVANoticeObligationExtension.NoticeCorrectionRecord`). -/
structure NoticeCorrectionRecord where
  correctionId : Nat
  previousCorrectionId : Nat
  obligationId : Nat
  kind : NoticeCorrectionKind
  triggeredAt : Nat
  dueAt : Nat
  actualDeliveredAt : Nat
  closedAt : Nat
  closed : Bool
  voided : Bool
  reasonHash : Nat
  deriving DecidableEq, Repr

/-- Effective view of a stored notice incorporating append-only corrections (`EffectiveNotice`). -/
structure EffectiveNoticeView where
  existsFlag : Bool
  closed : Bool
  voided : Bool
  owed : Bool
  triggeredAt : Nat
  dueAt : Nat
  actualDeliveredAt : Nat
  closedAt : Nat
  latestCorrectionId : Nat
  deriving DecidableEq, Repr

/-- Modelled state of `AVANoticeObligationExtension`. -/
structure NoticeLedgerState where
  now : Nat
  notices : Nat → Option NoticeRecord
  corrections : Nat → Option NoticeCorrectionRecord
  latestCorrectionId : Nat → Nat
  nextCorrectionId : Nat
  windowRevisions : List NoticeWindowRevision

/-- Empty initial notice-ledger state (`nextCorrectionId = 1`). -/
def emptyNoticeState : NoticeLedgerState :=
  { now := 0
    notices := fun _ => none
    corrections := fun _ => none
    latestCorrectionId := fun _ => 0
    nextCorrectionId := 1
    windowRevisions := [] }

/-- Resolve the effective notice state (`AVANoticeObligationExtension._effectiveNoticeCore`). -/
def effectiveNoticeOf (st : NoticeLedgerState) (obId : Nat) : EffectiveNoticeView :=
  match st.notices obId with
  | none =>
      { existsFlag := false, closed := false, voided := false, owed := false
        triggeredAt := 0, dueAt := 0, actualDeliveredAt := 0, closedAt := 0
        latestCorrectionId := 0 }
  | some rec =>
      let cid := st.latestCorrectionId obId
      if cid = 0 then
        { existsFlag := true, closed := rec.closed, voided := false, owed := !rec.closed
          triggeredAt := rec.triggeredAt, dueAt := rec.dueAt
          actualDeliveredAt := rec.actualDeliveredAt, closedAt := rec.closedAt
          latestCorrectionId := 0 }
      else
        match st.corrections cid with
        | some corr =>
            { existsFlag := true, closed := corr.closed, voided := corr.voided
              owed := !corr.closed && !corr.voided
              triggeredAt := corr.triggeredAt, dueAt := corr.dueAt
              actualDeliveredAt := corr.actualDeliveredAt, closedAt := corr.closedAt
              latestCorrectionId := cid }
        | none =>
            { existsFlag := true, closed := rec.closed, voided := false, owed := !rec.closed
              triggeredAt := rec.triggeredAt, dueAt := rec.dueAt
              actualDeliveredAt := rec.actualDeliveredAt, closedAt := rec.closedAt
              latestCorrectionId := 0 }

/-- Output of `deriveNoticeFromKernel` (`AVANoticeObligationExtension.deriveNoticeFromKernel`). -/
structure NoticeDerivationResult where
  status : DerivationStatus
  triggered : Bool
  recorded : Bool
  windowConfigured : Bool
  owed : Bool
  closed : Bool
  canDefer : Bool
  onTime : Bool
  triggeredAt : Nat
  dueAt : Nat
  deriving DecidableEq, Repr

/-- Pure derivation matching `AVANoticeObligationExtension.deriveNoticeFromKernel`. -/
def deriveNoticeFromKernel (st : NoticeLedgerState) (kv : KernelView)
    (obId originStateId originTxId atTimestamp : Nat) : NoticeDerivationResult :=
  match st.notices obId with
  | some _ =>
      let eff := effectiveNoticeOf st obId
      if eff.voided then
        { status := .notTriggered, triggered := false, recorded := true
          windowConfigured := true, owed := false, closed := false
          canDefer := false, onTime := false
          triggeredAt := eff.triggeredAt, dueAt := eff.dueAt }
      else
        let owed := !eff.closed
        { status := .triggered, triggered := true, recorded := true
          windowConfigured := true, owed := owed, closed := eff.closed
          canDefer := owed && decide (atTimestamp < eff.dueAt)
          onTime := eff.closed && decide (eff.actualDeliveredAt ≤ eff.dueAt)
          triggeredAt := eff.triggeredAt, dueAt := eff.dueAt }
  | none =>
      let (status, trigTx, trigTs) := discoverFirstTrigger kv originStateId originTxId
      match status with
      | .triggered =>
          if trigTs = 0 then
            { status := .triggered, triggered := true, recorded := false
              windowConfigured := false, owed := true, closed := false
              canDefer := false, onTime := false, triggeredAt := 0, dueAt := 0 }
          else
            let (win, hasWin) := lookupNoticeWindowByTransition st.windowRevisions trigTx
            if !hasWin then
              { status := .triggered, triggered := true, recorded := false
                windowConfigured := false, owed := true, closed := false
                canDefer := false, onTime := false, triggeredAt := trigTs, dueAt := 0 }
            else
              let due := trigTs + win
              { status := .triggered, triggered := true, recorded := false
                windowConfigured := true, owed := true, closed := false
                canDefer := decide (atTimestamp < due), onTime := false
                triggeredAt := trigTs, dueAt := due }
      | other =>
          { status := other, triggered := false, recorded := false
            windowConfigured := false, owed := false, closed := false
            canDefer := false, onTime := false, triggeredAt := 0, dueAt := 0 }

/-- Protocol actions on `AVANoticeObligationExtension`. -/
inductive NoticeAction where
  | advanceTime (dt : Nat)
  | setNoticeWindow (nextTx window : Nat)
  | recordNoticeObligation (obId triggeredAt dueAt : Nat)
  | deliverNotice (obId actualDeliveredAt : Nat)
  | amendNoticeDetails (obId corrTriggeredAt corrDueAt reasonHash : Nat)
  | voidNotice (obId reasonHash : Nat)
  deriving DecidableEq, Repr

/-- Single-step relation mirroring `AVANoticeObligationExtension.sol`. -/
inductive NoticeStep : NoticeLedgerState → NoticeAction → NoticeLedgerState → Prop where
  | advanceTime {st : NoticeLedgerState} {dt : Nat} :
      NoticeStep st (.advanceTime dt) { st with now := st.now + dt }
  | setNoticeWindow {st : NoticeLedgerState} {nextTx window : Nat} :
      (∀ r ∈ st.windowRevisions, r.effectiveFromTransitionId ≤ nextTx) →
      NoticeStep st (.setNoticeWindow nextTx window)
        { st with windowRevisions := applySetNoticeWindow st.windowRevisions nextTx st.now window }
  | recordNoticeObligation {st : NoticeLedgerState} {obId triggeredAt dueAt : Nat} :
      obId ≠ 0 →
      triggeredAt ≠ 0 →
      triggeredAt ≤ dueAt →
      st.notices obId = none →
      NoticeStep st (.recordNoticeObligation obId triggeredAt dueAt)
        { st with
          notices := mapUpdate st.notices obId
            (some { triggeredAt := triggeredAt
                    dueAt := dueAt
                    actualDeliveredAt := 0
                    closedAt := 0
                    closed := false }) }
  | deliverNotice {st : NoticeLedgerState} {obId actualDeliveredAt : Nat} {rec : NoticeRecord} :
      obId ≠ 0 →
      st.notices obId = some rec →
      (effectiveNoticeOf st obId).voided = false →
      (effectiveNoticeOf st obId).closed = false →
      (effectiveNoticeOf st obId).triggeredAt ≤ actualDeliveredAt →
      actualDeliveredAt ≤ st.now →
      NoticeStep st (.deliverNotice obId actualDeliveredAt)
        (let eff := effectiveNoticeOf st obId
         if st.latestCorrectionId obId = 0 then
           { st with
             notices := mapUpdate st.notices obId
               (some { rec with
                       actualDeliveredAt := actualDeliveredAt
                       closedAt := st.now
                       closed := true }) }
         else
           let cid := st.nextCorrectionId
           { st with
             corrections := mapUpdate st.corrections cid
               (some { correctionId := cid
                       previousCorrectionId := st.latestCorrectionId obId
                       obligationId := obId
                       kind := .amendDelivery
                       triggeredAt := eff.triggeredAt
                       dueAt := eff.dueAt
                       actualDeliveredAt := actualDeliveredAt
                       closedAt := st.now
                       closed := true
                       voided := false
                       reasonHash := 1 })
             latestCorrectionId := mapUpdate st.latestCorrectionId obId cid
             nextCorrectionId := cid + 1 })
  | amendNoticeDetails {st : NoticeLedgerState}
      {obId corrTriggeredAt corrDueAt reasonHash : Nat} {rec : NoticeRecord} :
      obId ≠ 0 →
      reasonHash ≠ 0 →
      st.notices obId = some rec →
      (effectiveNoticeOf st obId).voided = false →
      corrTriggeredAt ≠ 0 →
      corrTriggeredAt ≤ corrDueAt →
      ((effectiveNoticeOf st obId).closed = true →
        corrTriggeredAt ≤ (effectiveNoticeOf st obId).actualDeliveredAt) →
      NoticeStep st (.amendNoticeDetails obId corrTriggeredAt corrDueAt reasonHash)
        (let eff := effectiveNoticeOf st obId
         let cid := st.nextCorrectionId
         { st with
           corrections := mapUpdate st.corrections cid
             (some { correctionId := cid
                     previousCorrectionId := st.latestCorrectionId obId
                     obligationId := obId
                     kind := .amendDetails
                     triggeredAt := corrTriggeredAt
                     dueAt := corrDueAt
                     actualDeliveredAt := eff.actualDeliveredAt
                     closedAt := eff.closedAt
                     closed := eff.closed
                     voided := false
                     reasonHash := reasonHash })
           latestCorrectionId := mapUpdate st.latestCorrectionId obId cid
           nextCorrectionId := cid + 1 })
  | voidNotice {st : NoticeLedgerState} {obId reasonHash : Nat} {rec : NoticeRecord} :
      obId ≠ 0 →
      reasonHash ≠ 0 →
      st.notices obId = some rec →
      (effectiveNoticeOf st obId).voided = false →
      NoticeStep st (.voidNotice obId reasonHash)
        (let eff := effectiveNoticeOf st obId
         let cid := st.nextCorrectionId
         { st with
           corrections := mapUpdate st.corrections cid
             (some { correctionId := cid
                     previousCorrectionId := st.latestCorrectionId obId
                     obligationId := obId
                     kind := .voidNotice
                     triggeredAt := eff.triggeredAt
                     dueAt := eff.dueAt
                     actualDeliveredAt := 0
                     closedAt := 0
                     closed := false
                     voided := true
                     reasonHash := reasonHash })
           latestCorrectionId := mapUpdate st.latestCorrectionId obId cid
           nextCorrectionId := cid + 1 })

/-- Multi-step trace of `NoticeStep`. -/
inductive NoticeTrace : NoticeLedgerState → NoticeLedgerState → Prop where
  | refl (st : NoticeLedgerState) : NoticeTrace st st
  | tail {st₁ st₂ st₃ : NoticeLedgerState} {act : NoticeAction} :
      NoticeTrace st₁ st₂ → NoticeStep st₂ act st₃ → NoticeTrace st₁ st₃

/-- Inductive state invariant for `NoticeLedgerState`. -/
structure NoticeWellFormed (st : NoticeLedgerState) : Prop where
  nextCorr_pos : 1 ≤ st.nextCorrectionId
  corr_bounded : ∀ cid rec, st.corrections cid = some rec →
    1 ≤ cid ∧ cid < st.nextCorrectionId ∧ rec.correctionId = cid
  latest_valid : ∀ ob, st.latestCorrectionId ob ≠ 0 →
    ∃ rec, st.corrections (st.latestCorrectionId ob) = some rec ∧
      rec.obligationId = ob ∧
      st.notices ob ≠ none
  revisions_wf : RevisionsWellFormed st.windowRevisions

private theorem pairwise_append_singleton {α : Type} {R : α → α → Prop}
    {xs : List α} {y : α} (hxs : xs.Pairwise R) (hlt : ∀ x ∈ xs, R x y) :
    (xs ++ [y]).Pairwise R := by
  induction xs with
  | nil => exact List.pairwise_singleton R y
  | cons a tl ih =>
      rcases List.pairwise_cons.mp hxs with ⟨ha, htl⟩
      refine List.pairwise_cons.mpr ⟨?_, ih htl (fun x hx => hlt x (List.mem_cons_of_mem a hx))⟩
      intro z hz
      rcases List.mem_append.mp hz with hztl | hzy
      · exact ha z hztl
      · simp only [List.mem_singleton] at hzy; subst hzy
        exact hlt a List.mem_cons_self

private theorem dropLast_append_last_eq {α : Type} {xs : List α} {t : α}
    (h : xs.getLast? = some t) :
    xs.dropLast ++ [t] = xs := by
  induction xs with
  | nil => cases h
  | cons a tl ih =>
      cases tl with
      | nil => simp at h; subst h; rfl
      | cons b rest =>
          have htl : (b :: rest).getLast? = some t := by simpa using h
          simp [List.dropLast, ih htl]

private theorem applySetNoticeWindow_preserves_wf
    {revs : List NoticeWindowRevision} {nextTx nowTs w : Nat}
    (hwf : RevisionsWellFormed revs) :
    RevisionsWellFormed (applySetNoticeWindow revs nextTx nowTs w) := by
  unfold applySetNoticeWindow RevisionsWellFormed at *
  split
  · split
    · exact List.Pairwise.nil
    · exact List.pairwise_singleton _ _
  · next tail hlast =>
      split
      · exact hwf
      · split
        · have hdecomp := dropLast_append_last_eq hlast
          rw [← hdecomp] at hwf
          have hinit : revs.dropLast.Pairwise
              (fun a b => a.effectiveFromTransitionId < b.effectiveFromTransitionId) :=
            (List.pairwise_append.mp hwf).1
          have hltTail : ∀ x ∈ revs.dropLast,
              x.effectiveFromTransitionId < tail.effectiveFromTransitionId :=
            fun x hx => (List.pairwise_append.mp hwf).2.2 x hx tail List.mem_cons_self
          exact pairwise_append_singleton hinit (fun x hx => hltTail x hx)
        · split
          · next hlt =>
              have hdecomp := dropLast_append_last_eq hlast
              have hall : ∀ x ∈ revs, x.effectiveFromTransitionId < nextTx := by
                intro x hx
                rw [← hdecomp] at hx hwf
                rcases List.mem_append.mp hx with hinit | htl
                · have hxlt := (List.pairwise_append.mp hwf).2.2 x hinit tail List.mem_cons_self
                  omega
                · simp only [List.mem_singleton] at htl; subst htl; exact hlt
              exact pairwise_append_singleton hwf hall
          · exact hwf

private theorem appendCorrection_preserves_wellFormed
    {st : NoticeLedgerState} {obId : Nat} {rec : NoticeRecord}
    {kind : NoticeCorrectionKind}
    {triggeredAt dueAt actualDeliveredAt closedAt reasonHash : Nat}
    {closed voided : Bool}
    (wf : NoticeWellFormed st) (hNot : st.notices obId = some rec) :
    NoticeWellFormed
      (let cid := st.nextCorrectionId
       { st with
         corrections := mapUpdate st.corrections cid
           (some { correctionId := cid
                   previousCorrectionId := st.latestCorrectionId obId
                   obligationId := obId
                   kind := kind
                   triggeredAt := triggeredAt
                   dueAt := dueAt
                   actualDeliveredAt := actualDeliveredAt
                   closedAt := closedAt
                   closed := closed
                   voided := voided
                   reasonHash := reasonHash })
         latestCorrectionId := mapUpdate st.latestCorrectionId obId cid
         nextCorrectionId := cid + 1 }) :=
  { nextCorr_pos := Nat.le_trans wf.nextCorr_pos (Nat.le_succ _)
    corr_bounded := fun cid crec hrec => by
      simp only [mapUpdate] at hrec; split at hrec
      · next heq =>
          subst heq; injection hrec with hrec; subst hrec
          exact ⟨wf.nextCorr_pos, Nat.lt_succ_self _, rfl⟩
      · rcases wf.corr_bounded cid crec hrec with ⟨h1, h2, h3⟩
        exact ⟨h1, Nat.lt_succ_of_lt h2, h3⟩
    latest_valid := fun ob hne => by
      simp only [mapUpdate] at hne ⊢
      split at hne
      · next heq =>
          subst heq
          refine ⟨{ correctionId := st.nextCorrectionId
                    previousCorrectionId := st.latestCorrectionId ob
                    obligationId := ob
                    kind := kind
                    triggeredAt := triggeredAt
                    dueAt := dueAt
                    actualDeliveredAt := actualDeliveredAt
                    closedAt := closedAt
                    closed := closed
                    voided := voided
                    reasonHash := reasonHash }, by simp, rfl, by simp [hNot]⟩
      · next hneq =>
          rcases wf.latest_valid ob hne with ⟨crec, hrec, hob, hnotNone⟩
          have hlt := (wf.corr_bounded _ crec hrec).2.1
          exact ⟨crec, by simp [hneq, Nat.ne_of_lt hlt, hrec], hob, hnotNone⟩
    revisions_wf := wf.revisions_wf }

private theorem noticeStep_preserves_wellFormed
    {st st' : NoticeLedgerState} {act : NoticeAction}
    (wf : NoticeWellFormed st) (hstep : NoticeStep st act st') :
    NoticeWellFormed st' := by
  cases hstep with
  | advanceTime =>
      exact { wf with }
  | setNoticeWindow =>
      exact { wf with revisions_wf := applySetNoticeWindow_preserves_wf wf.revisions_wf }
  | @recordNoticeObligation obId _ _ _ _ _ hNone =>
      refine
        { nextCorr_pos := wf.nextCorr_pos
          corr_bounded := wf.corr_bounded
          latest_valid := fun ob hne => by
            rcases wf.latest_valid ob hne with ⟨rec, hrec, hob, hnotNone⟩
            if h : ob = obId then
              subst h; exact absurd hNone hnotNone
            else
              exact ⟨rec, hrec, hob, by simp [mapUpdate, h, hnotNone]⟩
          revisions_wf := wf.revisions_wf }
  | @deliverNotice obId actualDeliveredAt rec _ hNot _ _ _ _ =>
      dsimp only
      split
      · refine
          { nextCorr_pos := wf.nextCorr_pos
            corr_bounded := wf.corr_bounded
            latest_valid := fun ob hne => by
              rcases wf.latest_valid ob hne with ⟨crec, hrec, hob, hnotNone⟩
              if h : ob = obId then
                subst h; exact ⟨crec, hrec, hob, by simp [mapUpdate]⟩
              else
                exact ⟨crec, hrec, hob, by simp [mapUpdate, h, hnotNone]⟩
            revisions_wf := wf.revisions_wf }
      · exact appendCorrection_preserves_wellFormed wf hNot
  | @amendNoticeDetails obId corrTriggeredAt corrDueAt reasonHash rec _ _ hNot _ _ _ _ =>
      exact appendCorrection_preserves_wellFormed wf hNot
  | @voidNotice obId reasonHash rec _ _ hNot _ =>
      exact appendCorrection_preserves_wellFormed wf hNot

private theorem noticeTrace_preserves_wellFormed
    {st₁ st₂ : NoticeLedgerState} (wf : NoticeWellFormed st₁) (htr : NoticeTrace st₁ st₂) :
    NoticeWellFormed st₂ := by
  induction htr with
  | refl => exact wf
  | tail _ hstep ih => exact noticeStep_preserves_wellFormed ih hstep

/-- Three-state derivation exhaustiveness and mutual exclusion: every `deriveNoticeFromKernel`
    result falls into exactly one of `NOT_TRIGGERED`, `TRIGGERED`, or `UNKNOWN`, and
    `triggered = true` iff `status = .triggered`. -/
theorem derivation_three_state_exclusive_and_exhaustive
    (st : NoticeLedgerState) (kv : KernelView) (obId originStateId originTxId atTs : Nat) :
    let res := deriveNoticeFromKernel st kv obId originStateId originTxId atTs
    (res.status = .notTriggered ∨ res.status = .triggered ∨ res.status = .unknown) ∧
    (DerivationStatus.notTriggered ≠ .triggered ∧
     DerivationStatus.triggered ≠ .unknown ∧
     DerivationStatus.notTriggered ≠ .unknown) ∧
    (res.triggered = true ↔ res.status = .triggered) := by
  dsimp only
  refine ⟨?_, ⟨by decide, by decide, by decide⟩, ?_⟩
  · cases (deriveNoticeFromKernel st kv obId originStateId originTxId atTs).status <;> simp
  · unfold deriveNoticeFromKernel
    cases st.notices obId with
    | some _ =>
        dsimp only
        cases (effectiveNoticeOf st obId).voided <;> simp
    | none =>
        dsimp only
        cases (discoverFirstTrigger kv originStateId originTxId).1 with
        | notTriggered => simp
        | unknown => simp
        | triggered =>
            dsimp only
            split
            · simp
            · split <;> simp

/-- Valid per-state backward transition chain of exact length `n` starting at `cur` without
    crossing `originTxId` before step `n`. -/
inductive StateChainSteps (kv : KernelView) (originStateId originTxId : Nat) :
    Nat → Nat → Nat → Bool → Prop where
  | zero (tx : Nat) :
      StateChainSteps kv originStateId originTxId 0 tx tx false
  | step {n cur target : Nat} {link : TransitionLink} {hasNarrow : Bool} :
      cur ≠ originTxId →
      originTxId < cur →
      kv.transitionLink cur = .ok link →
      link.stateId = originStateId →
      link.prevTxId < cur →
      StateChainSteps kv originStateId originTxId n link.prevTxId target hasNarrow →
      StateChainSteps kv originStateId originTxId (n + 1) cur target
        (isNarrowingStatus link.toStatus || hasNarrow)

private theorem discoverLoop_over_budget_unknown
    (kv : KernelView) (originStateId originTxId : Nat) :
    ∀ (rem cur target : Nat) (hasNarrow : Bool) (earliest : Option (Nat × Nat)),
      StateChainSteps kv originStateId originTxId (rem + 1) cur target hasNarrow →
      (discoverLoop kv originStateId originTxId rem cur earliest).1 = .unknown := by
  intro rem
  induction rem with
  | zero =>
      intro cur target hasNarrow earliest hchain
      cases hchain with
      | step hne _ _ _ _ _ =>
          simp [discoverLoop, hne]
  | succ r ih =>
      intro cur target hasNarrow earliest hchain
      cases hchain with
      | @step _ _ _ link _ hne hgt hlink hst hprev hrest =>
          have hnotzero : ¬ (cur = 0 ∨ cur < originTxId) := by omega
          have hnotbad : ¬ (link.stateId ≠ originStateId ∨ link.prevTxId ≥ cur) := by omega
          simp only [discoverLoop, hne, ↓reduceIte, hnotzero, hlink, hnotbad]
          exact ih link.prevTxId target _ _ hrest

/-- Any valid per-state chain requiring strictly more than `MAX_STATE_TRANSITION_HOPS` (`64`)
    hops from `lastTxId` without reaching `originTxId` fails closed to `DERIVATION_UNKNOWN`
    (and never reports `DERIVATION_NOT_TRIGGERED`). -/
theorem notice_derivation_exceeding_64_hops_fails_closed_unknown
    {kv : KernelView} {originStateId originTxId lastTxId target : Nat}
    {origLink : TransitionLink} {hasNarrow : Bool}
    (hStatePos : originStateId ≠ 0)
    (hOrigPos : originTxId ≠ 0)
    (hLast : kv.stateLastTx originStateId = .ok lastTxId)
    (hGt : originTxId < lastTxId)
    (hOrig : kv.transitionLink originTxId = .ok origLink)
    (hOrigState : origLink.stateId = originStateId)
    (hOrigVested : origLink.toStatus = .vested)
    (hChain65 : StateChainSteps kv originStateId originTxId (MAX_STATE_TRANSITION_HOPS + 1)
      lastTxId target hasNarrow) :
    (discoverFirstTrigger kv originStateId originTxId).1 = .unknown ∧
    (discoverFirstTrigger kv originStateId originTxId).1 ≠ .notTriggered := by
  have hnotz : ¬ (originStateId = 0 ∨ originTxId = 0) := by omega
  have hnotle : ¬ (lastTxId ≤ originTxId) := by omega
  have hnotbad : ¬ (origLink.stateId ≠ originStateId ∨ origLink.toStatus ≠ .vested) := by
    simp [hOrigState, hOrigVested]
  have hUnk : (discoverFirstTrigger kv originStateId originTxId).1 = .unknown := by
    simp only [discoverFirstTrigger, hnotz, ↓reduceIte, hLast, hnotle, hOrig, hnotbad]
    exact discoverLoop_over_budget_unknown kv originStateId originTxId
      MAX_STATE_TRANSITION_HOPS lastTxId target hasNarrow none hChain65
  exact ⟨hUnk, by rw [hUnk]; decide⟩

private theorem discoverLoop_non_narrowing_unknown
    (kv : KernelView) (originStateId originTxId : Nat) :
    ∀ (n rem cur : Nat),
      n ≤ rem →
      StateChainSteps kv originStateId originTxId n cur originTxId false →
      (discoverLoop kv originStateId originTxId rem cur none).1 = .unknown := by
  intro n
  induction n with
  | zero =>
      intro rem cur _ hchain
      cases hchain
      unfold discoverLoop
      simp
  | succ k ih =>
      intro rem cur hle hchain
      cases rem with
      | zero => omega
      | succ r =>
          generalize hb : false = b at hchain
          cases hchain with
          | @step _ _ _ link hasN hne hgt hlink hst hprev hrest =>
              have hnar : isNarrowingStatus link.toStatus = false := by
                cases h1 : isNarrowingStatus link.toStatus <;> simp [h1] at hb
                rfl
              have hhasN : hasN = false := by
                rw [hnar] at hb; simpa using hb.symm
              subst hhasN
              have hnotzero : ¬ (cur = 0 ∨ cur < originTxId) := by omega
              have hnotbad : ¬ (link.stateId ≠ originStateId ∨ link.prevTxId ≥ cur) := by omega
              simp only [discoverLoop, hne, ↓reduceIte, hnotzero, hlink, hnotbad, hnar,
                Bool.false_eq_true]
              exact ih r link.prevTxId (by omega) hrest

/-- Moving away from a `Vested` `originTxId` via any valid non-narrowing chain within the 64-hop
    budget (e.g., `Vested -> Frozen`, `Vested -> Challengeable`, `Vested -> Restored`) fails
    closed to `DERIVATION_UNKNOWN` and never claims `DERIVATION_NOT_TRIGGERED`. -/
theorem notice_derivation_non_narrowing_from_vested_fails_closed_unknown
    {kv : KernelView} {originStateId originTxId lastTxId n : Nat}
    {origLink : TransitionLink}
    (hStatePos : originStateId ≠ 0)
    (hOrigPos : originTxId ≠ 0)
    (hLast : kv.stateLastTx originStateId = .ok lastTxId)
    (hGt : originTxId < lastTxId)
    (hOrig : kv.transitionLink originTxId = .ok origLink)
    (hOrigState : origLink.stateId = originStateId)
    (hOrigVested : origLink.toStatus = .vested)
    (hWithin : n ≤ MAX_STATE_TRANSITION_HOPS)
    (hChain : StateChainSteps kv originStateId originTxId n lastTxId originTxId false) :
    (discoverFirstTrigger kv originStateId originTxId).1 = .unknown ∧
    (discoverFirstTrigger kv originStateId originTxId).1 ≠ .notTriggered := by
  have hnotz : ¬ (originStateId = 0 ∨ originTxId = 0) := by omega
  have hnotle : ¬ (lastTxId ≤ originTxId) := by omega
  have hnotbad : ¬ (origLink.stateId ≠ originStateId ∨ origLink.toStatus ≠ .vested) := by
    simp [hOrigState, hOrigVested]
  have hUnk : (discoverFirstTrigger kv originStateId originTxId).1 = .unknown := by
    simp only [discoverFirstTrigger, hnotz, ↓reduceIte, hLast, hnotle, hOrig, hnotbad]
    exact discoverLoop_non_narrowing_unknown kv originStateId originTxId n
      MAX_STATE_TRANSITION_HOPS lastTxId hWithin hChain
  exact ⟨hUnk, by rw [hUnk]; decide⟩

private theorem find_none_of_forall_false {α : Type} {xs : List α} {p : α → Bool}
    (h : ∀ x ∈ xs, p x = false) :
    xs.find? p = none := by
  induction xs with
  | nil => rfl
  | cons a tl ih =>
      simp [List.find?, h a List.mem_cons_self, ih (fun x hx => h x (List.mem_cons_of_mem a hx))]

private theorem find_append_of_none {α : Type} {xs ys : List α} {p : α → Bool}
    (h : xs.find? p = none) :
    (xs ++ ys).find? p = ys.find? p := by
  induction xs with
  | nil => rfl
  | cons a tl ih =>
      simp only [List.find?] at h
      cases hpa : p a with
      | true => rw [hpa] at h; cases h
      | false =>
          rw [hpa] at h
          simp [hpa, ih h]

/-- Causal `transitionId` window binding resolves equal timestamps deterministically:
    1. `lookupNoticeWindowByTransition` is independent of `effectiveAt` timestamps.
    2. Given two consecutive revisions `r1, r2` in a well-formed schedule with
       `r1.effectiveFromTransitionId <= tx1 < r2.effectiveFromTransitionId <= tx2` and all later
       revisions starting strictly after `tx2`, `tx1` resolves to `r1.window` and `tx2` resolves
       to `r2.window` even when `r1.effectiveAt = r2.effectiveAt`.
    3. Appending any future revision with `effectiveFromTransitionId > tx` never alters the
       window resolved for `tx`. -/
theorem causal_transition_window_resolves_equal_timestamps_deterministically
    {pre suf : List NoticeWindowRevision} {r1 r2 : NoticeWindowRevision} {tx1 tx2 : Nat}
    (htx1 : r1.effectiveFromTransitionId ≤ tx1)
    (hsep : tx1 < r2.effectiveFromTransitionId)
    (htx2 : r2.effectiveFromTransitionId ≤ tx2)
    (hsuf : ∀ r ∈ suf, tx2 < r.effectiveFromTransitionId) :
    let revs := pre ++ [r1, r2] ++ suf
    lookupNoticeWindowByTransition revs tx1 = (r1.window, decide (0 < r1.window)) ∧
    lookupNoticeWindowByTransition revs tx2 = (r2.window, decide (0 < r2.window)) ∧
    (∀ (rNew : NoticeWindowRevision) (tx : Nat),
      tx < rNew.effectiveFromTransitionId →
      lookupNoticeWindowByTransition (revs ++ [rNew]) tx =
      lookupNoticeWindowByTransition revs tx) := by
  dsimp only
  have hSufFalse1 : ∀ r ∈ suf.reverse,
      decide (r.effectiveFromTransitionId ≤ tx1) = false := by
    intro r hr
    have := hsuf r (List.mem_reverse.mp hr)
    exact decide_eq_false (by omega)
  have hSufFalse2 : ∀ r ∈ suf.reverse,
      decide (r.effectiveFromTransitionId ≤ tx2) = false := by
    intro r hr
    have := hsuf r (List.mem_reverse.mp hr)
    exact decide_eq_false (by omega)
  refine ⟨?_, ?_, ?_⟩
  · unfold lookupNoticeWindowByTransition
    have hrev : (pre ++ [r1, r2] ++ suf).reverse =
        suf.reverse ++ (r2 :: r1 :: pre.reverse) := by
      simp [List.reverse_append, List.append_assoc]
    rw [hrev, find_append_of_none (find_none_of_forall_false hSufFalse1)]
    have hnot2 : decide (r2.effectiveFromTransitionId ≤ tx1) = false :=
      decide_eq_false (by omega)
    have hyes1 : decide (r1.effectiveFromTransitionId ≤ tx1) = true :=
      decide_eq_true htx1
    simp [List.find?, hnot2, hyes1]
  · unfold lookupNoticeWindowByTransition
    have hrev : (pre ++ [r1, r2] ++ suf).reverse =
        suf.reverse ++ (r2 :: r1 :: pre.reverse) := by
      simp [List.reverse_append, List.append_assoc]
    rw [hrev, find_append_of_none (find_none_of_forall_false hSufFalse2)]
    have hyes2 : decide (r2.effectiveFromTransitionId ≤ tx2) = true :=
      decide_eq_true htx2
    simp [List.find?, hyes2]
  · intro rNew tx hlt
    unfold lookupNoticeWindowByTransition
    have hnotNew : decide (rNew.effectiveFromTransitionId ≤ tx) = false :=
      decide_eq_false (by omega)
    simp [List.reverse_append, List.find?, hnotNew]

private theorem noticeStep_preserves_records_and_corrections
    {st st' : NoticeLedgerState} {act : NoticeAction}
    (wf : NoticeWellFormed st) (hstep : NoticeStep st act st') :
    (∀ ob rec, st.notices ob = some rec →
      ∃ rec', st'.notices ob = some rec' ∧
        rec'.triggeredAt = rec.triggeredAt ∧ rec'.dueAt = rec.dueAt) ∧
    (∀ ob rec, st.notices ob = some rec → st.latestCorrectionId ob ≠ 0 →
      st'.notices ob = some rec ∧ st'.latestCorrectionId ob ≠ 0) ∧
    (∀ cid crec, st.corrections cid = some crec → st'.corrections cid = some crec) := by
  cases hstep with
  | advanceTime =>
      exact ⟨fun _ rec h => ⟨rec, h, rfl, rfl⟩, fun _ _ h hne => ⟨h, hne⟩, fun _ _ h => h⟩
  | setNoticeWindow =>
      exact ⟨fun _ rec h => ⟨rec, h, rfl, rfl⟩, fun _ _ h hne => ⟨h, hne⟩, fun _ _ h => h⟩
  | @recordNoticeObligation obId _ _ _ _ _ hNone =>
      refine ⟨fun ob rec h => ?_, fun ob rec h hne => ?_, fun _ _ h => h⟩
      · if hEq : ob = obId then subst hEq; rw [hNone] at h; cases h
        else exact ⟨rec, by simp [mapUpdate, hEq, h], rfl, rfl⟩
      · if hEq : ob = obId then subst hEq; rw [hNone] at h; cases h
        else exact ⟨by simp [mapUpdate, hEq, h], hne⟩
  | @deliverNotice obId actualDeliveredAt rec0 _ hNot _ _ _ _ =>
      dsimp only
      split
      · next hZero =>
          refine ⟨fun ob rec h => ?_, fun ob rec h hne => ?_, fun _ _ h => h⟩
          · if hEq : ob = obId then
              subst hEq; rw [hNot] at h; injection h with h; subst h
              exact ⟨{ rec0 with actualDeliveredAt := actualDeliveredAt
                                 closedAt := st.now
                                 closed := true }, by simp [mapUpdate], rfl, rfl⟩
            else
              exact ⟨rec, by simp [mapUpdate, hEq, h], rfl, rfl⟩
          · if hEq : ob = obId then subst hEq; exact absurd hZero hne
            else exact ⟨by simp [mapUpdate, hEq, h], hne⟩
      · refine ⟨fun _ rec h => ⟨rec, h, rfl, rfl⟩, fun ob rec h hne => ?_, fun cid crec h => ?_⟩
        · if hEq : ob = obId then
            subst hEq
            have hpos := wf.nextCorr_pos
            exact ⟨h, by simp [mapUpdate]; omega⟩
          else
            exact ⟨h, by simp [mapUpdate, hEq, hne]⟩
        · have hlt := (wf.corr_bounded cid crec h).2.1
          simp [mapUpdate, Nat.ne_of_lt hlt, h]
  | @amendNoticeDetails obId _ _ _ _ _ _ _ _ _ _ _ =>
      refine ⟨fun _ rec h => ⟨rec, h, rfl, rfl⟩, fun ob rec h hne => ?_, fun cid crec h => ?_⟩
      · if hEq : ob = obId then
          subst hEq
          have hpos := wf.nextCorr_pos
          exact ⟨h, by simp [mapUpdate]; omega⟩
        else
          exact ⟨h, by simp [mapUpdate, hEq, hne]⟩
      · have hlt := (wf.corr_bounded cid crec h).2.1
        simp [mapUpdate, Nat.ne_of_lt hlt, h]
  | @voidNotice obId _ _ _ _ _ _ =>
      refine ⟨fun _ rec h => ⟨rec, h, rfl, rfl⟩, fun ob rec h hne => ?_, fun cid crec h => ?_⟩
      · if hEq : ob = obId then
          subst hEq
          have hpos := wf.nextCorr_pos
          exact ⟨h, by simp [mapUpdate]; omega⟩
        else
          exact ⟨h, by simp [mapUpdate, hEq, hne]⟩
      · have hlt := (wf.corr_bounded cid crec h).2.1
        simp [mapUpdate, Nat.ne_of_lt hlt, h]

/-- Across arbitrary `NoticeTrace`s from a well-formed state, initial notice `triggeredAt` and
    `dueAt` are never overwritten, any notice with at least one correction keeps its initial
    `notices` record verbatim forever, and all appended `noticeCorrections` entries persist. -/
theorem noticeTrace_preserves_original_records_and_corrections
    {st₁ st₂ : NoticeLedgerState}
    (wf₁ : NoticeWellFormed st₁) (htrace : NoticeTrace st₁ st₂) :
    (∀ ob rec, st₁.notices ob = some rec →
      ∃ rec', st₂.notices ob = some rec' ∧
        rec'.triggeredAt = rec.triggeredAt ∧ rec'.dueAt = rec.dueAt) ∧
    (∀ ob rec, st₁.notices ob = some rec → st₁.latestCorrectionId ob ≠ 0 →
      st₂.notices ob = some rec ∧ st₂.latestCorrectionId ob ≠ 0) ∧
    (∀ cid crec, st₁.corrections cid = some crec → st₂.corrections cid = some crec) := by
  induction htrace with
  | refl =>
      exact ⟨fun _ rec h => ⟨rec, h, rfl, rfl⟩, fun _ _ h hne => ⟨h, hne⟩, fun _ _ h => h⟩
  | @tail sMid sEnd _ htr hstep ih =>
      have wfMid := noticeTrace_preserves_wellFormed wf₁ htr
      have hP := noticeStep_preserves_records_and_corrections wfMid hstep
      refine ⟨?_, ?_, ?_⟩
      · intro ob rec h
        rcases ih.1 ob rec h with ⟨rMid, hrMid, ht1, hd1⟩
        rcases hP.1 ob rMid hrMid with ⟨rEnd, hrEnd, ht2, hd2⟩
        exact ⟨rEnd, hrEnd, ht2.trans ht1, hd2.trans hd1⟩
      · intro ob rec h hne
        rcases ih.2.1 ob rec h hne with ⟨hrMid, hneMid⟩
        exact hP.2.1 ob rec hrMid hneMid
      · intro cid crec h
        exact hP.2.2 cid crec (ih.2.2 cid crec h)

private theorem voided_persists_step
    {st st' : NoticeLedgerState} {act : NoticeAction} {obId : Nat}
    (wf : NoticeWellFormed st) (hstep : NoticeStep st act st')
    (hVoid : (effectiveNoticeOf st obId).voided = true)
    (hRec : ∃ rec, st.notices obId = some rec)
    (hLatest : st.latestCorrectionId obId ≠ 0) :
    (effectiveNoticeOf st' obId).voided = true ∧
    (effectiveNoticeOf st' obId).owed = false ∧
    st'.notices obId = st.notices obId ∧
    st'.latestCorrectionId obId = st.latestCorrectionId obId := by
  rcases hRec with ⟨rec0, hrec0⟩
  rcases wf.latest_valid obId hLatest with ⟨crec, hcrec, _, _⟩
  have hEffVoid : crec.voided = true := by
    simpa [effectiveNoticeOf, hrec0, hLatest, hcrec] using hVoid
  have hPres := noticeStep_preserves_records_and_corrections wf hstep
  have hSameRec : st'.notices obId = some rec0 := (hPres.2.1 obId rec0 hrec0 hLatest).1
  have hSameCorr : st'.corrections (st.latestCorrectionId obId) = some crec :=
    hPres.2.2 (st.latestCorrectionId obId) crec hcrec
  have hSameLatest : st'.latestCorrectionId obId = st.latestCorrectionId obId := by
    cases hstep with
    | advanceTime => rfl
    | setNoticeWindow => rfl
    | recordNoticeObligation => rfl
    | @deliverNotice o _ _ _ _ hNotVoid _ _ _ =>
        dsimp only
        split
        · rfl
        · if h : obId = o then subst h; rw [hVoid] at hNotVoid; cases hNotVoid
          else simp [mapUpdate, h]
    | @amendNoticeDetails o _ _ _ _ _ _ _ hNotVoid _ _ _ =>
        if h : obId = o then subst h; rw [hVoid] at hNotVoid; cases hNotVoid
        else simp [mapUpdate, h]
    | @voidNotice o _ _ _ _ _ hNotVoid =>
        if h : obId = o then subst h; rw [hVoid] at hNotVoid; cases hNotVoid
        else simp [mapUpdate, h]
  refine ⟨?_, ?_, hSameRec.trans hrec0.symm, hSameLatest⟩
  · simp [effectiveNoticeOf, hSameRec, hSameLatest, hLatest, hSameCorr, hEffVoid]
  · simp [effectiveNoticeOf, hSameRec, hSameLatest, hLatest, hSameCorr, hEffVoid]

/-- `voidNotice` appends a voiding correction without modifying the original `notices[obId]`
    record; across every subsequent `NoticeTrace`, the original record remains intact verbatim,
    `voided = true` and `owed = false` persist, `deriveNoticeFromKernel` reports
    `status = .notTriggered` and `triggered = false`, and both `deliverNotice` and further
    corrections are permanently blocked. -/
theorem voidNotice_preserves_original_record_and_stops_delivery
    {st stVoid stFuture : NoticeLedgerState} {obId reasonHash : Nat} {origRec : NoticeRecord}
    (wf : NoticeWellFormed st)
    (hOrig : st.notices obId = some origRec)
    (hVoidStep : NoticeStep st (.voidNotice obId reasonHash) stVoid)
    (hFuture : NoticeTrace stVoid stFuture) :
    stFuture.notices obId = some origRec ∧
    (effectiveNoticeOf stFuture obId).voided = true ∧
    (effectiveNoticeOf stFuture obId).owed = false ∧
    (∀ kv origState origTx atTs,
      (deriveNoticeFromKernel stFuture kv obId origState origTx atTs).status = .notTriggered ∧
      (deriveNoticeFromKernel stFuture kv obId origState origTx atTs).triggered = false ∧
      (deriveNoticeFromKernel stFuture kv obId origState origTx atTs).owed = false) ∧
    (∀ deliveredAt stNext, ¬ NoticeStep stFuture (.deliverNotice obId deliveredAt) stNext) ∧
    (∀ r stNext, ¬ NoticeStep stFuture (.voidNotice obId r) stNext) ∧
    (∀ t d r stNext, ¬ NoticeStep stFuture (.amendNoticeDetails obId t d r) stNext) := by
  have wfVoid := noticeStep_preserves_wellFormed wf hVoidStep
  have hInit :
      stVoid.notices obId = some origRec ∧
      stVoid.latestCorrectionId obId ≠ 0 ∧
      (effectiveNoticeOf stVoid obId).voided = true ∧
      (effectiveNoticeOf stVoid obId).owed = false := by
    cases hVoidStep with
    | voidNotice _ _ _ _ =>
        have hpos := wf.nextCorr_pos
        have hne : st.nextCorrectionId ≠ 0 := by omega
        refine ⟨hOrig, by simp [mapUpdate, hne], ?_, ?_⟩
        · simp [effectiveNoticeOf, hOrig, mapUpdate, hne]
        · simp [effectiveNoticeOf, hOrig, mapUpdate, hne]
  have hPersist :
      stFuture.notices obId = some origRec ∧
      stFuture.latestCorrectionId obId ≠ 0 ∧
      (effectiveNoticeOf stFuture obId).voided = true ∧
      (effectiveNoticeOf stFuture obId).owed = false := by
    induction hFuture with
    | refl => exact hInit
    | @tail sMid sEnd _ htr hstep ih =>
        have wfMid := noticeTrace_preserves_wellFormed wfVoid htr
        rcases ih with ⟨ihRec, ihLat, ihVoid, _⟩
        have hP := voided_persists_step wfMid hstep ihVoid ⟨origRec, ihRec⟩ ihLat
        exact ⟨hP.2.2.1.trans ihRec, hP.2.2.2 ▸ ihLat, hP.1, hP.2.1⟩
  rcases hPersist with ⟨hRecF, _, hVoidF, hOwedF⟩
  refine ⟨hRecF, hVoidF, hOwedF, ?_, ?_, ?_, ?_⟩
  · intro kv origState origTx atTs
    simp [deriveNoticeFromKernel, hRecF, hVoidF]
  · intro deliveredAt stNext hd
    cases hd with
    | deliverNotice _ _ hnv _ _ _ => rw [hVoidF] at hnv; cases hnv
  · intro r stNext hv
    cases hv with
    | voidNotice _ _ _ hnv => rw [hVoidF] at hnv; cases hnv
  · intro t d r stNext ha
    cases ha with
    | amendNoticeDetails _ _ _ hnv _ _ _ => rw [hVoidF] at hnv; cases hnv

/-! ## Section 4: Portable Rule v1 `evaluateRule` (`AVACommitmentRuleLib.sol`) -/

private def refusalList : List RefusalCode :=
  [ .noOrder, .consumed, .cancelled, .premature, .expired, .stayActive,
    .subjectMismatch, .subjectInactive, .authorityRevoked, .authorityInterrupted,
    .assessmentInvalid, .invalidFormation, .effectUnknown, .insufficientInfo, .emptyBatch ]

private theorem find?_cons_getD {α : Type} (p : α → Bool) (x : α) (xs : List α) (d : α) :
    ((x :: xs).find? p).getD d = if p x = true then x else (xs.find? p).getD d := by
  cases h : p x <;> simp [List.find?, h]

private theorem evaluateRule_eq_find (cfg : RuleConfig) (facts : RuleFacts) :
    evaluateRule cfg facts = (refusalList.find? (isFailureActive cfg facts)).getD .permitted := by
  unfold evaluateRule refusalList
  simp only [find?_cons_getD, List.find?_nil, Option.getD_none, isFailureActive]
  rfl

private theorem mem_refusalList_iff (c : RefusalCode) :
    c ∈ refusalList ↔ c ≠ .permitted := by
  cases c <;> decide

private theorem refusalList_pairwise :
    refusalList.Pairwise (fun a b => refusalRank a < refusalRank b) := by
  decide

private theorem find?_eq_some_iff_lt_aux {p : RefusalCode → Bool} :
    ∀ (xs : List RefusalCode),
      xs.Pairwise (fun a b => refusalRank a < refusalRank b) →
      ∀ c, xs.find? p = some c ↔
        c ∈ xs ∧ p c = true ∧ ∀ c' ∈ xs, refusalRank c' < refusalRank c → p c' = false := by
  intro xs hpair
  induction xs with
  | nil => intro c; simp
  | cons a tl ih =>
      rcases List.pairwise_cons.mp hpair with ⟨ha, htl⟩
      intro c
      simp only [List.find?]
      cases hpa : p a with
      | true =>
          simp only [Option.some.injEq]
          constructor
          · intro heq; subst heq
            refine ⟨List.mem_cons_self, hpa, fun c' hc' hlt => ?_⟩
            rcases List.mem_cons.mp hc' with rfl | hmem
            · omega
            · have := ha c' hmem; omega
          · intro ⟨hc, _, hmin⟩
            rcases List.mem_cons.mp hc with rfl | hmem
            · rfl
            · have hlt := ha c hmem
              have hf := hmin a List.mem_cons_self hlt
              rw [hpa] at hf; cases hf
      | false =>
          rw [ih htl c]
          constructor
          · intro ⟨hm, hpc, hmin⟩
            refine ⟨List.mem_cons_of_mem a hm, hpc, fun c' hc' hlt => ?_⟩
            rcases List.mem_cons.mp hc' with rfl | hmem
            · exact hpa
            · exact hmin c' hmem hlt
          · intro ⟨hm, hpc, hmin⟩
            rcases List.mem_cons.mp hm with rfl | hmem
            · rw [hpa] at hpc; cases hpc
            · exact ⟨hmem, hpc, fun c' hc' hlt => hmin c' (List.mem_cons_of_mem a hc') hlt⟩

private theorem find?_eq_some_iff_rank {p : RefusalCode → Bool}
    (hp0 : p .permitted = false) (c : RefusalCode) (hne : c ≠ .permitted) :
    refusalList.find? p = some c ↔
      p c = true ∧ ∀ c' : RefusalCode, refusalRank c' < refusalRank c → p c' = false := by
  rw [find?_eq_some_iff_lt_aux refusalList refusalList_pairwise c]
  constructor
  · intro ⟨_, hpc, hmin⟩
    refine ⟨hpc, fun c' hlt => ?_⟩
    if h0 : c' = .permitted then
      subst h0; exact hp0
    else
      exact hmin c' ((mem_refusalList_iff c').mpr h0) hlt
  · intro ⟨hpc, hmin⟩
    exact ⟨(mem_refusalList_iff c).mpr hne, hpc, fun c' _ hlt => hmin c' hlt⟩

/-- Strict 1..15 priority characterization of `evaluateRule`:
    - `evaluateRule cfg facts = .permitted` iff no refusal condition `1..15` is active;
    - otherwise `evaluateRule cfg facts = c` iff `c` is active and every strictly higher-priority
      refusal code `c'` (`1 <= refusalRank c' < refusalRank c`) is inactive. -/
theorem evaluateRule_strict_priority_1_to_15 (cfg : RuleConfig) (facts : RuleFacts) :
    (evaluateRule cfg facts = .permitted ↔
      ∀ c : RefusalCode, c ≠ .permitted → isFailureActive cfg facts c = false) ∧
    (∀ c : RefusalCode, c ≠ .permitted →
      (evaluateRule cfg facts = c ↔
        isFailureActive cfg facts c = true ∧
        ∀ c' : RefusalCode, refusalRank c' < refusalRank c →
          isFailureActive cfg facts c' = false)) := by
  have heq := evaluateRule_eq_find cfg facts
  have hnotPerm : ∀ x, refusalList.find? (isFailureActive cfg facts) = some x → x ≠ .permitted := by
    intro x hx
    exact (mem_refusalList_iff x).mp (List.mem_of_find?_eq_some hx)
  refine ⟨?_, ?_⟩
  · rw [heq]
    constructor
    · intro hP c hne
      cases hf : refusalList.find? (isFailureActive cfg facts) with
      | none =>
          exact Bool.eq_false_iff.mpr (List.find?_eq_none.mp hf c ((mem_refusalList_iff c).mpr hne))
      | some x =>
          rw [hf] at hP
          exact absurd hP (hnotPerm x hf)
    · intro hall
      have hnone : refusalList.find? (isFailureActive cfg facts) = none :=
        List.find?_eq_none.mpr fun c hc =>
          Bool.eq_false_iff.mp (hall c ((mem_refusalList_iff c).mp hc))
      rw [hnone]; rfl
  · intro c hne
    rw [heq]
    have hiff : (refusalList.find? (isFailureActive cfg facts)).getD .permitted = c ↔
        refusalList.find? (isFailureActive cfg facts) = some c := by
      cases hf : refusalList.find? (isFailureActive cfg facts) with
      | none =>
          simp only [Option.getD]
          exact ⟨fun h => absurd h.symm hne, fun h => by cases h⟩
      | some x =>
          simp only [Option.getD, Option.some.injEq]
    exact hiff.trans (find?_eq_some_iff_rank rfl c hne)

/-- Zero-initialized `emptyFacts` always fails closed (`= .noOrder ≠ .permitted`) under
    every `RuleConfig`. -/
theorem evaluateRule_emptyFacts_fails_closed (cfg : RuleConfig) :
    evaluateRule cfg emptyFacts = .noOrder ∧ evaluateRule cfg emptyFacts ≠ .permitted := by
  exact ⟨rfl, by simp [evaluateRule, emptyFacts]⟩

private theorem isFailureActive_monotone_config
    {cfg₁ cfg₂ : RuleConfig} (hle : ConfigLe cfg₁ cfg₂)
    (facts : RuleFacts) (c : RefusalCode) :
    isFailureActive cfg₁ facts c = true → isFailureActive cfg₂ facts c = true := by
  rcases hle with ⟨hApp, hAss, hSubj⟩
  intro h
  cases c <;> simp only [isFailureActive] at h ⊢
  · exact h
  · exact h
  · exact h
  · exact h
  · exact h
  · exact h
  · exact h
  · rcases Bool.and_eq_true_iff.mp h with ⟨hGate, hSm⟩
    refine Bool.and_eq_true_iff.mpr ⟨?_, hSm⟩
    cases ha1 : cfg₁.approvalRule <;> cases ha2 : cfg₂.approvalRule <;>
      simp [approvalRuleRank, ha1, ha2] at hApp hGate ⊢
    exact hSubj ha1 ha2 hGate
  · rcases Bool.and_eq_true_iff.mp h with ⟨hGate, hSi⟩
    refine Bool.and_eq_true_iff.mpr ⟨?_, hSi⟩
    cases ha1 : cfg₁.approvalRule <;> cases ha2 : cfg₂.approvalRule <;>
      simp [approvalRuleRank, ha1, ha2] at hApp hGate ⊢
    exact hSubj ha1 ha2 hGate
  · rcases Bool.and_eq_true_iff.mp h with ⟨hGate, hAc⟩
    refine Bool.and_eq_true_iff.mpr ⟨?_, hAc⟩
    cases ha1 : cfg₁.approvalRule <;> cases ha2 : cfg₂.approvalRule <;>
      simp [approvalRuleRank, ha1, ha2] at hApp hGate ⊢
  · rcases Bool.and_eq_true_iff.mp h with ⟨hGate, hAu⟩
    refine Bool.and_eq_true_iff.mpr ⟨?_, hAu⟩
    cases ha1 : cfg₁.approvalRule <;> cases ha2 : cfg₂.approvalRule <;>
      simp [approvalRuleRank, ha1, ha2] at hApp hGate ⊢
  · rcases Bool.and_eq_true_iff.mp h with ⟨hGate, hAs⟩
    refine Bool.and_eq_true_iff.mpr ⟨?_, hAs⟩
    cases hs1 : cfg₁.assessmentRule <;> cases hs2 : cfg₂.assessmentRule <;>
      simp [assessmentRuleRank, hs1, hs2] at hAss hGate ⊢
  · exact h
  · exact h
  · exact h
  · exact h

/-- Monotonicity of `evaluateRule` across `S <= L <= U` and `AtSelection <= AtExecution`
    (and `ConfigLe` generally):
    - Permitting under a stricter configuration implies permitting under any weaker configuration.
    - Refusing under a weaker configuration implies refusing under any stricter configuration
      with equal or higher priority (`refusalRank (evaluateRule cfg₂ facts) <= refusalRank (evaluateRule cfg₁ facts)`). -/
theorem evaluateRule_monotone_approval_and_assessment
    {cfg₁ cfg₂ : RuleConfig} (hle : ConfigLe cfg₁ cfg₂) (facts : RuleFacts) :
    (evaluateRule cfg₂ facts = .permitted → evaluateRule cfg₁ facts = .permitted) ∧
    (evaluateRule cfg₁ facts ≠ .permitted →
      evaluateRule cfg₂ facts ≠ .permitted ∧
      refusalRank (evaluateRule cfg₂ facts) ≤ refusalRank (evaluateRule cfg₁ facts)) := by
  have h1 := evaluateRule_strict_priority_1_to_15 cfg₁ facts
  have h2 := evaluateRule_strict_priority_1_to_15 cfg₂ facts
  have hPermMono : evaluateRule cfg₂ facts = .permitted → evaluateRule cfg₁ facts = .permitted := by
    intro hP2
    refine h1.1.mpr fun c hne => ?_
    cases hc : isFailureActive cfg₁ facts c with
    | false => rfl
    | true =>
        have hc2 := isFailureActive_monotone_config hle facts c hc
        have hfalse := h2.1.mp hP2 c hne
        rw [hc2] at hfalse; cases hfalse
  refine ⟨hPermMono, ?_⟩
  intro hNe1
  have hNe2 : evaluateRule cfg₂ facts ≠ .permitted := fun hP2 => hNe1 (hPermMono hP2)
  refine ⟨hNe2, ?_⟩
  have hAct1 : isFailureActive cfg₁ facts (evaluateRule cfg₁ facts) = true :=
    ((h1.2 (evaluateRule cfg₁ facts) hNe1).mp rfl).1
  have hAct2 : isFailureActive cfg₂ facts (evaluateRule cfg₁ facts) = true :=
    isFailureActive_monotone_config hle facts _ hAct1
  have hMin2 := ((h2.2 (evaluateRule cfg₂ facts) hNe2).mp rfl).2
  if hleRank : refusalRank (evaluateRule cfg₂ facts) ≤ refusalRank (evaluateRule cfg₁ facts) then
    exact hleRank
  else
    have hLt : refusalRank (evaluateRule cfg₁ facts) < refusalRank (evaluateRule cfg₂ facts) := by
      omega
    have hF := hMin2 (evaluateRule cfg₁ facts) hLt
    rw [hAct2] at hF; cases hF

/-! ## Section 5: Concrete Non-Vacuity Witnesses (All 4 Mechanisms) -/

/-- Witness 1 (Permission Revocation Epochs + Rule U):
    Granting `(1, 2, 3)` keeps `revocationEpoch = 0`; revoking bumps epoch to `1`; restoring
    keeps epoch at `1`. With `authCurrent = true`, Rule S and Rule L permit, while Rule U
    permanently refuses with `.authorityInterrupted`. -/
theorem witness_revocation_epoch_blocks_rule_u_after_restore :
    ∃ (k : PermKey) (stGrant stRev stRest : PermState),
      PermStep emptyPermState (.setPermission k true) stGrant ∧
      PermStep stGrant (.setPermission k false) stRev ∧
      PermStep stRev (.setPermission k true) stRest ∧
      (stGrant k).revocationEpoch = 0 ∧
      (stRest k).allowed = true ∧
      (stRest k).revocationEpoch = 1 ∧
      let facts : RuleFacts :=
        { orderExists := true, consumed := false, cancelled := false, premature := false
          expired := false, stayBlocked := false, subjectMismatch := false
          subjectInactive := false, authCurrent := (stRest k).allowed
          authUnbroken := decide ((stRest k).revocationEpoch = (stGrant k).revocationEpoch)
          assessmentCurrent := true, formationValid := true, effectUnknown := false
          insufficientInfo := false, emptyBatch := false }
      evaluateRule { approvalRule := .standing, assessmentRule := .atSelection,
                     requireActiveSubjectOnS := true } facts = .permitted ∧
      evaluateRule { approvalRule := .live, assessmentRule := .atSelection,
                     requireActiveSubjectOnS := false } facts = .permitted ∧
      evaluateRule { approvalRule := .uninterrupted, assessmentRule := .atSelection,
                     requireActiveSubjectOnS := false } facts = .authorityInterrupted := by
  let k : PermKey := { appId := 1, roleKey := 2, actionKey := 3 }
  let stGrant := mapUpdate emptyPermState k (applySetPermission (emptyPermState k) true)
  let stRev := mapUpdate stGrant k (applySetPermission (stGrant k) false)
  let stRest := mapUpdate stRev k (applySetPermission (stRev k) true)
  refine ⟨k, stGrant, stRev, stRest,
    PermStep.setPermission emptyPermState k true,
    PermStep.setPermission stGrant k false,
    PermStep.setPermission stRev k true,
    by decide, by decide, by decide, by decide, by decide, by decide⟩

/-- Witness 2 (Dispatch Track Guard):
    Track `direct` consumes obligation `10` at epoch `0`, blocking `batchCommitment`.
    `recordFormalExclusion` bumps `handoffEpoch` to `1`, blocking stale epoch-0 replay.
    `batchCommitment` consumes at epoch `1` and produces original `(1001, 50)`.
    Appending `amendEffect`, `voidAndReopen` (bumping epoch to `2`), and re-production with
    `(3003, 90)` preserves original `(1001, 50)` and all prior correction records. -/
theorem witness_dispatch_guard_exclusion_epoch_and_append_only_correction :
    ∃ st1 stEx stProd stFinal,
      DispatchTrace emptyDispatchState st1 ∧
      DispatchStep st1 (.recordFormalExclusion 10 900) stEx ∧
      DispatchTrace stEx stProd ∧
      DispatchTrace stProd stFinal ∧
      (∀ st', ¬ DispatchStep st1 (.consumeForTrack 10 .batchCommitment 0) st') ∧
      (stEx.dispatch 10).handoffEpoch = 1 ∧
      (∀ st', ¬ DispatchStep stEx (.consumeForTrack 10 .direct 0) st') ∧
      stFinal.originalProduced 10 = some { effectHash := 1001, occurredAt := 50 } ∧
      (stFinal.corrections 1).isSome = true ∧
      (stFinal.corrections 2).isSome = true ∧
      (stFinal.dispatch 10).handoffEpoch = 2 := by
  let st1 : DispatchGuardState :=
    { emptyDispatchState with
      dispatch := mapUpdate emptyDispatchState.dispatch 10
        { track := .direct, stage := .dispatched, handoffEpoch := 0 }
      dispatchLog := [(10, 0, .direct)] }
  have h1 : DispatchStep emptyDispatchState (.consumeForTrack 10 .direct 0) st1 := by
    apply DispatchStep.consumeForTrack <;> decide
  let stEx : DispatchGuardState :=
    { st1 with
      dispatch := mapUpdate st1.dispatch 10
        { track := .none, stage := .none, handoffEpoch := 1 } }
  have hEx : DispatchStep st1 (.recordFormalExclusion 10 900) stEx := by
    apply DispatchStep.recordFormalExclusion <;> decide
  let st2 : DispatchGuardState :=
    { stEx with
      dispatch := mapUpdate stEx.dispatch 10
        { track := .batchCommitment, stage := .dispatched, handoffEpoch := 1 }
      dispatchLog := stEx.dispatchLog ++ [(10, 1, .batchCommitment)] }
  have h2 : DispatchStep stEx (.consumeForTrack 10 .batchCommitment 1) st2 := by
    apply DispatchStep.consumeForTrack <;> decide
  let stProd : DispatchGuardState :=
    { st2 with
      dispatch := mapUpdate st2.dispatch 10
        { track := .batchCommitment, stage := .produced, handoffEpoch := 1 }
      originalProduced := mapUpdate st2.originalProduced 10
        (some { effectHash := 1001, occurredAt := 50 })
      producedLog := st2.producedLog ++ [(10, 1, .batchCommitment)] }
  have hProd : DispatchStep st2 (.markObligationProduced 10 1001 50) stProd := by
    apply DispatchStep.markObligationProduced <;> decide
  let stAmend : DispatchGuardState :=
    { stProd with
      dispatch := mapUpdate stProd.dispatch 10 (stProd.dispatch 10)
      corrections := mapUpdate stProd.corrections 1
        (some { correctionId := 1, previousCorrectionId := 0, obligationId := 10
                handoffEpoch := 1, kind := .amendEffect, effectiveEffectHash := 2002
                effectiveOccurredAt := 55, reasonHash := 901 })
      latestCorrectionId := mapUpdate stProd.latestCorrectionId 10 1
      nextCorrectionId := 2 }
  have hAmend : DispatchStep stProd (.recordProducedCorrection 10 .amendEffect 2002 55 901) stAmend := by
    apply DispatchStep.recordProducedCorrection <;> decide
  let stReopen : DispatchGuardState :=
    { stAmend with
      dispatch := mapUpdate stAmend.dispatch 10
        { track := .none, stage := .none, handoffEpoch := 2 }
      corrections := mapUpdate stAmend.corrections 2
        (some { correctionId := 2, previousCorrectionId := 1, obligationId := 10
                handoffEpoch := 1, kind := .voidAndReopen, effectiveEffectHash := 0
                effectiveOccurredAt := 0, reasonHash := 902 })
      latestCorrectionId := mapUpdate stAmend.latestCorrectionId 10 2
      nextCorrectionId := 3 }
  have hReopen : DispatchStep stAmend (.recordProducedCorrection 10 .voidAndReopen 0 0 902) stReopen := by
    apply DispatchStep.recordProducedCorrection <;> decide
  let stFinal : DispatchGuardState :=
    { stReopen with
      dispatch := mapUpdate stReopen.dispatch 10
        { track := .none, stage := .produced, handoffEpoch := 2 }
      producedByEpoch := fun o e =>
        if o = 10 ∧ e = 2 then some { effectHash := 3003, occurredAt := 90 }
        else stReopen.producedByEpoch o e
      producedLog := stReopen.producedLog ++ [(10, 2, .none)] }
  have hFinal : DispatchStep stReopen (.markObligationProduced 10 3003 90) stFinal := by
    apply DispatchStep.markObligationProduced <;> decide
  have hTr1 : DispatchTrace emptyDispatchState st1 :=
    DispatchTrace.tail (DispatchTrace.refl _) h1
  have hTrProd : DispatchTrace stEx stProd :=
    DispatchTrace.tail (DispatchTrace.tail (DispatchTrace.refl _) h2) hProd
  have hTrFinal : DispatchTrace stProd stFinal :=
    DispatchTrace.tail (DispatchTrace.tail (DispatchTrace.tail (DispatchTrace.refl _)
      hAmend) hReopen) hFinal
  refine ⟨st1, stEx, stProd, stFinal, hTr1, hEx, hTrProd, hTrFinal, ?_, by decide, ?_,
    by decide, by decide, by decide, by decide⟩
  · intro st' hc
    cases hc with
    | consumeForTrack _ _ _ hne _ _ => exact hne (by decide)
  · intro st' hc
    cases hc with
    | consumeForTrack _ _ _ _ _ heq =>
        have : (stEx.dispatch 10).handoffEpoch = 1 := by decide
        omega

/-- Witness 3 (Notice Obligation Three-State Derivation, Causal Window & Append-Only Voiding):
    Demonstrates (a) `TRIGGERED`, non-narrowing `UNKNOWN`, and 65-hop overflow `UNKNOWN`;
    (b) equal-timestamp causal `transitionId` window binding resolving `tx=3` to `3600` and
    `tx=5` to `7200`; and (c) `voidNotice` preserving the initial `notices` record while
    permanently stopping delivery. -/
theorem witness_notice_three_state_causal_window_and_voiding :
    ∃ (kvTrig kvNonNarrow kv65 : KernelView) (revs : List NoticeWindowRevision)
      (stRec stVoid : NoticeLedgerState),
      (discoverFirstTrigger kvTrig 1 1).1 = .triggered ∧
      (discoverFirstTrigger kvNonNarrow 1 1).1 = .unknown ∧
      (discoverFirstTrigger kv65 1 1).1 = .unknown ∧
      lookupNoticeWindowByTransition revs 3 = (3600, true) ∧
      lookupNoticeWindowByTransition revs 5 = (7200, true) ∧
      NoticeStep emptyNoticeState (.recordNoticeObligation 77 100 3700) stRec ∧
      NoticeStep stRec (.voidNotice 77 555) stVoid ∧
      stVoid.notices 77 = stRec.notices 77 ∧
      (effectiveNoticeOf stVoid 77).voided = true ∧
      (effectiveNoticeOf stVoid 77).owed = false ∧
      (∀ deliveredAt stNext, ¬ NoticeStep stVoid (.deliverNotice 77 deliveredAt) stNext) := by
  -- 1. Vested (tx=1) -> Frozen (tx=2) -> Downgraded (tx=3)
  let kvTrig : KernelView :=
    { stateLastTx := fun s => if s = 1 then .ok 3 else .invalidRef
      transitionLink := fun tx =>
        if tx = 1 then .ok { stateId := 1, prevTxId := 0, toStatus := .vested, createdAt := 10 }
        else if tx = 2 then .ok { stateId := 1, prevTxId := 1, toStatus := .frozen, createdAt := 20 }
        else if tx = 3 then .ok { stateId := 1, prevTxId := 2, toStatus := .downgraded, createdAt := 30 }
        else .invalidRef }
  -- 2. Vested (tx=1) -> Frozen (tx=2) (non-narrowing -> UNKNOWN)
  let kvNonNarrow : KernelView :=
    { stateLastTx := fun s => if s = 1 then .ok 2 else .invalidRef
      transitionLink := fun tx =>
        if tx = 1 then .ok { stateId := 1, prevTxId := 0, toStatus := .vested, createdAt := 10 }
        else if tx = 2 then .ok { stateId := 1, prevTxId := 1, toStatus := .frozen, createdAt := 20 }
        else .invalidRef }
  -- 3. 65-hop chain from tx=66 back to Vested tx=1 (exceeds 64-hop budget -> UNKNOWN)
  let kv65 : KernelView :=
    { stateLastTx := fun s => if s = 1 then .ok 66 else .invalidRef
      transitionLink := fun tx =>
        if tx = 1 then .ok { stateId := 1, prevTxId := 0, toStatus := .vested, createdAt := 10 }
        else if 2 ≤ tx ∧ tx ≤ 66 then
          .ok { stateId := 1, prevTxId := tx - 1, toStatus := .downgraded, createdAt := tx * 10 }
        else .invalidRef }
  -- 4. Equal-timestamp revisions (both effectiveAt = 100)
  let revs : List NoticeWindowRevision :=
    [ { effectiveFromTransitionId := 1, effectiveAt := 100, window := 3600 },
      { effectiveFromTransitionId := 5, effectiveAt := 100, window := 7200 } ]
  -- 5. Record notice 77 and void it
  let stRec : NoticeLedgerState :=
    { emptyNoticeState with
      notices := mapUpdate emptyNoticeState.notices 77
        (some { triggeredAt := 100, dueAt := 3700, actualDeliveredAt := 0
                closedAt := 0, closed := false }) }
  have hRec : NoticeStep emptyNoticeState (.recordNoticeObligation 77 100 3700) stRec := by
    apply NoticeStep.recordNoticeObligation <;> decide
  let stVoid : NoticeLedgerState :=
    { stRec with
      corrections := mapUpdate stRec.corrections 1
        (some { correctionId := 1, previousCorrectionId := 0, obligationId := 77
                kind := .voidNotice, triggeredAt := 100, dueAt := 3700
                actualDeliveredAt := 0, closedAt := 0, closed := false, voided := true
                reasonHash := 555 })
      latestCorrectionId := mapUpdate stRec.latestCorrectionId 77 1
      nextCorrectionId := 2 }
  let rec77 : NoticeRecord :=
    { triggeredAt := 100, dueAt := 3700, actualDeliveredAt := 0, closedAt := 0, closed := false }
  have hVoid : NoticeStep stRec (.voidNotice 77 555) stVoid := by
    apply NoticeStep.voidNotice (rec := rec77) <;> decide
  have h65Build : ∀ k, k ≤ 65 → ∃ b, StateChainSteps kv65 1 1 k (1 + k) 1 b := by
    intro k
    induction k with
    | zero => intro _; exact ⟨false, StateChainSteps.zero 1⟩
    | succ m ih =>
        intro hm
        rcases ih (by omega) with ⟨b, hb⟩
        have hlink : kv65.transitionLink (1 + (m + 1)) =
            .ok { stateId := 1, prevTxId := 1 + m, toStatus := .downgraded,
                  createdAt := (1 + (m + 1)) * 10 } := by
          have hge2 : 2 ≤ 1 + (m + 1) := by omega
          have hle66 : 1 + (m + 1) ≤ 66 := by omega
          have hsub : 1 + (m + 1) - 1 = 1 + m := by omega
          simp [kv65, hge2, hle66, hsub]
        refine ⟨_, StateChainSteps.step (by omega) (by omega) hlink rfl ?_ hb⟩
        dsimp only; omega
  rcases h65Build 65 (Nat.le_refl 65) with ⟨b65, h65Chain⟩
  let origLink65 : TransitionLink :=
    { stateId := 1, prevTxId := 0, toStatus := .vested, createdAt := 10 }
  have h65Unk : (discoverFirstTrigger kv65 1 1).1 = .unknown :=
    (notice_derivation_exceeding_64_hops_fails_closed_unknown
      (origLink := origLink65) (by decide) (by decide) rfl (by decide) rfl rfl rfl h65Chain).1
  refine ⟨kvTrig, kvNonNarrow, kv65, revs, stRec, stVoid,
    by decide, by decide, h65Unk, by decide, by decide, hRec, hVoid,
    rfl, by decide, by decide, ?_⟩
  intro deliveredAt stNext hd
  cases hd with
  | deliverNotice _ _ hnv _ _ _ =>
      have : (effectiveNoticeOf stVoid 77).voided = true := by decide
      rw [this] at hnv; cases hnv

/-- Witness 4 (Portable Rule v1):
    Concrete evidence of strict priority ordering (`consumed` beats `expired` and `stayActive`),
    fail-closed `emptyFacts`, and strict monotonicity separation across `S < L < U` and
    `AtSelection < AtExecution`. -/
theorem witness_portable_rule_priority_fail_closed_and_monotonicity :
    let cfgS : RuleConfig :=
      { approvalRule := .standing, assessmentRule := .atSelection, requireActiveSubjectOnS := false }
    let cfgL : RuleConfig :=
      { approvalRule := .live, assessmentRule := .atSelection, requireActiveSubjectOnS := false }
    let cfgU : RuleConfig :=
      { approvalRule := .uninterrupted, assessmentRule := .atSelection, requireActiveSubjectOnS := false }
    let cfgExec : RuleConfig :=
      { approvalRule := .standing, assessmentRule := .atExecution, requireActiveSubjectOnS := false }
    let baseOk : RuleFacts :=
      { orderExists := true, consumed := false, cancelled := false, premature := false
        expired := false, stayBlocked := false, subjectMismatch := false, subjectInactive := false
        authCurrent := true, authUnbroken := true, assessmentCurrent := true
        formationValid := true, effectUnknown := false, insufficientInfo := false
        emptyBatch := false }
    evaluateRule cfgS emptyFacts = .noOrder ∧
    evaluateRule cfgS { baseOk with consumed := true, expired := true, stayBlocked := true } = .consumed ∧
    evaluateRule cfgS { baseOk with authCurrent := false } = .permitted ∧
    evaluateRule cfgL { baseOk with authCurrent := false } = .authorityRevoked ∧
    evaluateRule cfgL { baseOk with authUnbroken := false } = .permitted ∧
    evaluateRule cfgU { baseOk with authUnbroken := false } = .authorityInterrupted ∧
    evaluateRule cfgS { baseOk with assessmentCurrent := false } = .permitted ∧
    evaluateRule cfgExec { baseOk with assessmentCurrent := false } = .assessmentInvalid := by
  decide

end AVAFormal.CommitmentFulfillment
