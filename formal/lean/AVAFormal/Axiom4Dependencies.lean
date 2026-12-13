/-!
# Axiom 4 — Recognised-State & Causal Dependency DAG

Machine-checked Lean 4 formalization of AVA Protocol Axiom 4 (`AX4.1`, `AX4.2`, `AX4.3`,
`SM-ATTRIB`, `SM-VERIFY`), modeling:

- `src/core/AVACoreTypes.sol` (`Stage`, `RecognisedStateStatus`, `TransitionKind`,
  `SourceOccurrence`)
- `src/core/AVACoreTransitionRules.sol` (`isInitialStatus`, `isGenericTransition`,
  `isVestingSource`, `isChallengeTarget`, `isSourceBoundTransition`)
- `src/core/AVAGovernanceKernel.sol` (`registerGovernedObjectWithDependencies`,
  `formRecognisedState`, `transitionRecognisedState`, `vestRecognisedState`,
  `requestSourceBoundTransition`, `applyAuthorisedCorrection`)
- `src/core/AVARecognitionDependencies.sol` (`MAX_DEPENDENCIES = 16`, `MAX_TRAVERSAL = 64`,
  `bind`, `bindForVerifiedObject`, `dependenciesCurrent`, `requireCurrent`)

Lean checks the model theorems. `AVAFormal/AxiomAudit.lean` records their axiom dependencies.
-/

namespace AVAFormal.Axiom4

/-- `AVARecognitionDependencies.MAX_DEPENDENCIES` -/
def MAX_DEPENDENCIES : Nat := 16

/-- `AVARecognitionDependencies.MAX_TRAVERSAL` -/
def MAX_TRAVERSAL : Nat := 64

/-- Corresponds to `AVACoreTypes.Stage`. -/
inductive Stage where
  | none
  | attribution
  | verification
  | allocation
  deriving DecidableEq, Repr

/-- Corresponds to `AVACoreTypes.RecognisedStateStatus`. -/
inductive RecognisedStateStatus where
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

/-- Corresponds to `AVACoreTypes.TransitionKind`. -/
inductive TransitionKind where
  | none
  | initialFormation
  | generic
  | vesting
  | challengeCorrection
  | restoration
  | authorisedRepair
  deriving DecidableEq, Repr

/-- Corresponds to `AVACoreTransitionRules.isInitialStatus`. -/
def isInitialStatus (s : RecognisedStateStatus) : Bool :=
  match s with
  | .draft | .registered | .provisional | .challengeable => true
  | _ => false

/-- Corresponds to `AVACoreTransitionRules.isGenericTransition`. -/
def isGenericTransition (fromStatus toStatus : RecognisedStateStatus) : Bool :=
  match fromStatus, toStatus with
  | .draft, .registered => true
  | .registered, .provisional => true
  | .registered, .challengeable => true
  | .provisional, .challengeable => true
  | .challengeable, .frozen => true
  | .frozen, .challengeable => true
  | _, _ => false

/-- Corresponds to `AVACoreTransitionRules.isVestingSource`. -/
def isVestingSource (s : RecognisedStateStatus) : Bool :=
  match s with
  | .registered | .provisional | .challengeable => true
  | _ => false

/-- Corresponds to `AVACoreTransitionRules.isChallengeTarget`. -/
def isChallengeTarget (s : RecognisedStateStatus) : Bool :=
  match s with
  | .challengeable | .vested | .restored => true
  | _ => false

/-- Corresponds to `AVACoreTransitionRules.isSourceBoundTransition`. -/
def isSourceBoundTransition
    (fromStatus toStatus : RecognisedStateStatus)
    (kind : TransitionKind) : Bool :=
  match kind with
  | .generic => isGenericTransition fromStatus toStatus
  | .vesting => toStatus == .vested && isVestingSource fromStatus
  | .challengeCorrection =>
      isChallengeTarget fromStatus && (toStatus == .downgraded || toStatus == .voided)
  | .restoration =>
      match fromStatus with
      | .downgraded | .voided => toStatus == .challengeable || toStatus == .restored
      | .vested => toStatus == .restored
      | _ => false
  | _ => false

/-- Guard from `AVAGovernanceKernel.applyAuthorisedCorrection`. -/
def isAuthorisedRepairTransition (fromStatus toStatus : RecognisedStateStatus) : Bool :=
  isChallengeTarget fromStatus && toStatus == .voided

/-- Live reliance status predicate from `AVARecognitionDependencies._sourceBaseCurrent`. -/
def isLiveEligibleStatus (s : RecognisedStateStatus) : Bool :=
  s == .vested || s == .restored

/-- Corresponds to `AVACoreTypes.SourceOccurrence`. -/
structure SourceOccurrence where
  recognisedStateId : Nat
  transitionId : Nat
  deriving DecidableEq, Repr

/-- Immutable governed-object provenance record (`AVACoreTypes.GovernedObjectRecord`
    paired with immutable `AVARecognitionDependencies` pinned source edges). -/
structure GovernedObject where
  id : Nat
  appId : Nat
  packageId : Nat
  evidenceId : Nat
  dependencies : List SourceOccurrence
  deriving DecidableEq, Repr

/-- Current head record of a recognised state (`AVACoreTypes.RecognisedStateRecord`). -/
structure RecognisedState where
  id : Nat
  governedObjectId : Nat
  appId : Nat
  packageId : Nat
  stage : Stage
  status : RecognisedStateStatus
  evidenceId : Nat
  lastTransitionId : Nat
  deriving DecidableEq, Repr

/-- Append-only historical transition entry (`AVACoreTypes.RecognisedStateTransitionRecord`). -/
structure TransitionRecord where
  id : Nat
  recognisedStateId : Nat
  governedObjectId : Nat
  fromStatus : RecognisedStateStatus
  toStatus : RecognisedStateStatus
  kind : TransitionKind
  deriving DecidableEq, Repr

/-- Abstract kernel + dependency + evidence availability state. -/
structure KernelState where
  objects : Nat → Option GovernedObject
  states : Nat → Option RecognisedState
  transitions : List TransitionRecord
  evidenceAvailable : Nat → Nat → Bool
  nextObjectId : Nat
  nextStateId : Nat
  nextTransitionId : Nat

/-- Local eligibility check for one pinned `SourceOccurrence` under `rootAppId` and `childObjId`.
    Matches `AVARecognitionDependencies._sourceBaseCurrent` plus evidence availability. -/
def edgeLocallyCurrent
    (st : KernelState) (rootAppId childObjId : Nat) (occ : SourceOccurrence) : Bool :=
  match st.states occ.recognisedStateId with
  | none => false
  | some rs =>
      rs.appId == rootAppId &&
      decide (rs.governedObjectId < childObjId) &&
      rs.stage == .verification &&
      rs.lastTransitionId == occ.transitionId &&
      isLiveEligibleStatus rs.status &&
      st.evidenceAvailable rs.evidenceId rs.packageId

/-- Walk pinned dependencies with one unit of fuel per edge visit. The walk returns
    `false` on an ineligible edge or when work remains after the fuel runs out. The default
    budget is `MAX_TRAVERSAL = 64`. Solidity's `AVARecognitionDependencies._traverseDag` expands
    each shared ancestor object once, so the model can charge more visits on shared graphs. -/
def checkWorklist (st : KernelState) (rootAppId : Nat) :
    Nat → List (Nat × SourceOccurrence) → Bool
  | _, [] => true
  | 0, _ :: _ => false
  | fuel + 1, (childObjId, occ) :: rest =>
      match st.states occ.recognisedStateId with
      | none => false
      | some rs =>
          if edgeLocallyCurrent st rootAppId childObjId occ then
            match st.objects rs.governedObjectId with
            | none => false
            | some ancObj =>
                if decide (ancObj.dependencies.length ≤ MAX_DEPENDENCIES) then
                  let ancEdges := ancObj.dependencies.map (fun d => (rs.governedObjectId, d))
                  checkWorklist st rootAppId fuel (ancEdges ++ rest)
                else
                  false
          else
            false

/-- Check the object's pinned dependencies within the fan-out and traversal bounds.
    In the model, a missing object, an ineligible dependency, and exhausted traversal fuel
    each return `false`. Solidity can revert when the traversal bound is exceeded. -/
def dependenciesCurrent (st : KernelState) (objId : Nat) : Bool :=
  match st.objects objId with
  | none => false
  | some obj =>
      if decide (obj.dependencies.length ≤ MAX_DEPENDENCIES) then
        let initEdges := obj.dependencies.map (fun d => (objId, d))
        checkWorklist st obj.appId MAX_TRAVERSAL initEdges
      else
        false

/-- `DependsOn st childObjId occ` means `occ` is a pinned source occurrence reachable
    directly or transitively from `childObjId`. -/
inductive DependsOn (st : KernelState) : Nat → SourceOccurrence → Prop where
  | direct {objId : Nat} {obj : GovernedObject} {occ : SourceOccurrence} :
      st.objects objId = some obj →
      occ ∈ obj.dependencies →
      DependsOn st objId occ
  | trans {objId : Nat} {midOcc occ : SourceOccurrence}
      {midRs : RecognisedState} {midObj : GovernedObject} :
      DependsOn st objId midOcc →
      st.states midOcc.recognisedStateId = some midRs →
      st.objects midRs.governedObjectId = some midObj →
      occ ∈ midObj.dependencies →
      DependsOn st objId occ

/-- Witness that `objId` has a directed dependency chain of at least `n` edges in `st`. -/
inductive HasChainOfLength (st : KernelState) : Nat → Nat → Prop where
  | zero (objId : Nat) : HasChainOfLength st objId 0
  | step {objId n : Nat} {obj : GovernedObject} {occ : SourceOccurrence}
      {rs : RecognisedState} :
      st.objects objId = some obj →
      occ ∈ obj.dependencies →
      st.states occ.recognisedStateId = some rs →
      HasChainOfLength st rs.governedObjectId n →
      HasChainOfLength st objId (n + 1)

/-- Protocol actions for Axiom 4 (`AVAGovernanceKernel` + `AVARecognitionDependencies`
    + evidence availability loss). -/
inductive KernelAction where
  | registerObject (appId packageId evidenceId : Nat) (deps : List SourceOccurrence)
  | formState (objId : Nat) (stage : Stage) (status : RecognisedStateStatus)
  | transitionState (stateId : Nat) (toStatus : RecognisedStateStatus) (kind : TransitionKind)
  | revokeEvidence (evidenceId packageId : Nat)
  deriving DecidableEq, Repr

/-- Update a functional map at a single key. -/
def fnUpdate {α : Type} (f : Nat → α) (k : Nat) (v : α) : Nat → α :=
  fun x => if x == k then v else f x

/-- Generic, vesting and restoration steps require current dependencies. Challenge correction
    and authorised repair use their own transition guards and remain eligible after dependency
    loss when those guards pass. See `AVAGovernanceKernel.sol`. -/
def kindRequiresLiveDeps (k : TransitionKind) : Bool :=
  match k with
  | .generic | .vesting | .restoration => true
  | _ => false

/-- Valid transition predicate for `transitionState`. -/
def validStateTransition
    (fromStatus toStatus : RecognisedStateStatus) (kind : TransitionKind) : Bool :=
  match kind with
  | .generic => isGenericTransition fromStatus toStatus
  | .vesting => toStatus == .vested && isVestingSource fromStatus
  | .challengeCorrection =>
      isChallengeTarget fromStatus && (toStatus == .downgraded || toStatus == .voided)
  | .restoration => isSourceBoundTransition fromStatus toStatus .restoration
  | .authorisedRepair => isAuthorisedRepairTransition fromStatus toStatus
  | _ => false

/-- Single-step kernel transition relation (`AX4.1`, `AX4.2`, `AX4.3`, `SM-VERIFY`). -/
inductive KernelStep : KernelState → KernelAction → KernelState → Prop where
  | registerObject {st : KernelState} {appId packageId evidenceId : Nat}
      {deps : List SourceOccurrence} :
      st.objects st.nextObjectId = none →
      deps.length ≤ MAX_DEPENDENCIES →
      (let obj : GovernedObject :=
        { id := st.nextObjectId
          appId := appId
          packageId := packageId
          evidenceId := evidenceId
          dependencies := deps }
       let st' : KernelState :=
        { st with
          objects := fnUpdate st.objects st.nextObjectId (some obj)
          nextObjectId := st.nextObjectId + 1 }
       dependenciesCurrent st' st.nextObjectId = true) →
      KernelStep st (.registerObject appId packageId evidenceId deps)
        { st with
          objects := fnUpdate st.objects st.nextObjectId
            (some { id := st.nextObjectId
                    appId := appId
                    packageId := packageId
                    evidenceId := evidenceId
                    dependencies := deps })
          nextObjectId := st.nextObjectId + 1 }
  | formState {st : KernelState} {objId : Nat} {obj : GovernedObject}
      {stage : Stage} {status : RecognisedStateStatus} :
      st.objects objId = some obj →
      st.states st.nextStateId = none →
      stage ≠ .none →
      isInitialStatus status = true →
      dependenciesCurrent st objId = true →
      KernelStep st (.formState objId stage status)
        { st with
          states := fnUpdate st.states st.nextStateId
            (some { id := st.nextStateId
                    governedObjectId := objId
                    appId := obj.appId
                    packageId := obj.packageId
                    stage := stage
                    status := status
                    evidenceId := obj.evidenceId
                    lastTransitionId := st.nextTransitionId })
          transitions := st.transitions ++
            [{ id := st.nextTransitionId
               recognisedStateId := st.nextStateId
               governedObjectId := objId
               fromStatus := .none
               toStatus := status
               kind := .initialFormation }]
          nextStateId := st.nextStateId + 1
          nextTransitionId := st.nextTransitionId + 1 }
  | transitionState {st : KernelState} {stateId : Nat} {rs : RecognisedState}
      {toStatus : RecognisedStateStatus} {kind : TransitionKind} :
      st.states stateId = some rs →
      validStateTransition rs.status toStatus kind = true →
      (kindRequiresLiveDeps kind = true → dependenciesCurrent st rs.governedObjectId = true) →
      KernelStep st (.transitionState stateId toStatus kind)
        { st with
          states := fnUpdate st.states stateId
            (some { rs with
                    status := toStatus
                    lastTransitionId := st.nextTransitionId })
          transitions := st.transitions ++
            [{ id := st.nextTransitionId
               recognisedStateId := stateId
               governedObjectId := rs.governedObjectId
               fromStatus := rs.status
               toStatus := toStatus
               kind := kind }]
          nextTransitionId := st.nextTransitionId + 1 }
  | revokeEvidence {st : KernelState} {evidenceId packageId : Nat} :
      KernelStep st (.revokeEvidence evidenceId packageId)
        { st with
          evidenceAvailable := fun ev pkg =>
            if ev == evidenceId && pkg == packageId then false
            else st.evidenceAvailable ev pkg }

/-- Reflexive-transitive closure of `KernelStep`. -/
inductive KernelTrace : KernelState → KernelState → Prop where
  | refl (st : KernelState) : KernelTrace st st
  | tail {st₁ st₂ st₃ : KernelState} {act : KernelAction} :
      KernelTrace st₁ st₂ → KernelStep st₂ act st₃ → KernelTrace st₁ st₃

/-! ### Core Lemmas on `checkWorklist` -/

/-- Every entry in a passing worklist is locally current and its ancestor's dependencies
    also appear in a passing worklist with strictly smaller remaining fuel. -/
theorem checkWorklist_mem_valid
    (st : KernelState) (rootAppId : Nat) :
    ∀ (fuel : Nat) (wl : List (Nat × SourceOccurrence)),
      checkWorklist st rootAppId fuel wl = true →
      ∀ (childObjId : Nat) (occ : SourceOccurrence),
        (childObjId, occ) ∈ wl →
        ∃ (rs : RecognisedState) (ancObj : GovernedObject) (fuel' : Nat)
          (wl' : List (Nat × SourceOccurrence)),
          fuel' < fuel ∧
          st.states occ.recognisedStateId = some rs ∧
          edgeLocallyCurrent st rootAppId childObjId occ = true ∧
          st.objects rs.governedObjectId = some ancObj ∧
          ancObj.dependencies.length ≤ MAX_DEPENDENCIES ∧
          checkWorklist st rootAppId fuel' wl' = true ∧
          ∀ d ∈ ancObj.dependencies, (rs.governedObjectId, d) ∈ wl' := by
  intro fuel
  induction fuel with
  | zero =>
      rintro (_ | ⟨_, _⟩) hwl _ _ hmem
      · cases hmem
      · simp [checkWorklist] at hwl
  | succ fuel ih =>
      rintro (_ | ⟨⟨c₀, occ₀⟩, tl⟩) hwl childObjId occ hmem
      · cases hmem
      · simp only [checkWorklist] at hwl
        cases hst₀ : st.states occ₀.recognisedStateId with
        | none => simp [hst₀] at hwl
        | some rs₀ =>
            cases hedge₀ : edgeLocallyCurrent st rootAppId c₀ occ₀ with
            | false => simp [hst₀, hedge₀] at hwl
            | true =>
                cases hobj₀ : st.objects rs₀.governedObjectId with
                | none => simp [hst₀, hedge₀, hobj₀] at hwl
                | some ancObj₀ =>
                    cases hlen₀ : decide (ancObj₀.dependencies.length ≤ MAX_DEPENDENCIES) with
                    | false => simp [hst₀, hedge₀, hobj₀, hlen₀] at hwl
                    | true =>
                        simp only [hst₀, hedge₀, hobj₀, hlen₀, ↓reduceIte] at hwl
                        rcases List.mem_cons.mp hmem with heq | htl
                        · cases heq
                          exact ⟨rs₀, ancObj₀, fuel, _, Nat.lt_succ_self fuel, hst₀, hedge₀, hobj₀,
                            of_decide_eq_true hlen₀, hwl,
                            fun d hd => List.mem_append_left _ (List.mem_map.mpr ⟨d, hd, rfl⟩)⟩
                        · rcases ih _ hwl childObjId occ (List.mem_append_right _ htl) with
                            ⟨rs, ancObj, fuel', wl', hlt, hrs, hedge, hanc, hlen, hwl', hdeps⟩
                          exact ⟨rs, ancObj, fuel', wl', Nat.lt_trans hlt (Nat.lt_succ_self fuel),
                            hrs, hedge, hanc, hlen, hwl', hdeps⟩

/-- Any transitive dependency of a current object sits in a passing worklist with fuel `≤ MAX_TRAVERSAL`. -/
theorem dependsOn_in_passing_worklist
    {st : KernelState} {objId : Nat} {obj : GovernedObject} {occ : SourceOccurrence}
    (hobj : st.objects objId = some obj)
    (hcur : dependenciesCurrent st objId = true)
    (hdep : DependsOn st objId occ) :
    ∃ (childObjId fuel : Nat) (wl : List (Nat × SourceOccurrence)),
      fuel ≤ MAX_TRAVERSAL ∧
      checkWorklist st obj.appId fuel wl = true ∧
      (childObjId, occ) ∈ wl := by
  induction hdep with
  | direct hobj' hmem =>
      cases hobj.symm.trans hobj'
      simp only [dependenciesCurrent, hobj] at hcur
      split at hcur
      · exact ⟨objId, MAX_TRAVERSAL, _, Nat.le_refl _, hcur, List.mem_map.mpr ⟨_, hmem, rfl⟩⟩
      · cases hcur
  | trans _ hmidRs hmidObj hmem ih =>
      rcases ih with ⟨midChild, fuel, wl, hle, hwl, hmidMem⟩
      rcases checkWorklist_mem_valid st obj.appId fuel wl hwl midChild _ hmidMem with
        ⟨rs, ancObj, fuel', wl', hlt, hrs, _, hanc, _, hwl', hdeps⟩
      cases hmidRs.symm.trans hrs; cases hmidObj.symm.trans hanc
      exact ⟨_, fuel', wl', Nat.le_trans (Nat.le_of_lt hlt) hle, hwl', hdeps _ hmem⟩

/-! ### Main Axiom 4 Theorems -/

/-- **Axiom 4a. Transitive dependency invalidation (`AX4.3`).**
    If `DependsOn st objId occ` holds, `dependenciesCurrent st objId` returns `false` when the
    pinned state is missing, outside `{Vested, Restored}`, outside verification, at a different
    transition ID, or backed by unavailable evidence. -/
theorem transitive_upstream_loss_forces_not_current
    {st : KernelState} {objId : Nat} {occ : SourceOccurrence}
    (hdep : DependsOn st objId occ)
    (hloss :
      match st.states occ.recognisedStateId with
      | none => True
      | some rs =>
          rs.stage ≠ .verification ∨
          rs.lastTransitionId ≠ occ.transitionId ∨
          isLiveEligibleStatus rs.status = false ∨
          st.evidenceAvailable rs.evidenceId rs.packageId = false) :
    dependenciesCurrent st objId = false := by
  cases hcur : dependenciesCurrent st objId with
  | false => rfl
  | true =>
      exfalso
      cases hobj : st.objects objId with
      | none => simp [dependenciesCurrent, hobj] at hcur
      | some obj =>
          rcases dependsOn_in_passing_worklist hobj hcur hdep with ⟨childObjId, fuel, wl, _, hwl, hmem⟩
          rcases checkWorklist_mem_valid st obj.appId fuel wl hwl childObjId occ hmem with
            ⟨rs, _, _, _, _, hrs, hedge, _, _, _, _⟩
          rw [hrs] at hloss
          simp only [edgeLocallyCurrent, hrs, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hedge
          rcases hedge with ⟨⟨⟨⟨⟨_, _⟩, hstage⟩, htr⟩, hstat⟩, hev⟩
          rcases hloss with h | h | h | h
          · exact h hstage
          · exact h htr
          · rw [hstat] at h; cases h
          · rw [hev] at h; cases h

/-- Helper: every dependency chain of length `n` starting from an edge inside a passing
    worklist consumes at least `n + 1` units of fuel. -/
theorem chain_consumes_fuel
    (st : KernelState) (rootAppId : Nat) :
    ∀ (n : Nat) (childObjId : Nat) (occ : SourceOccurrence) (rs : RecognisedState)
      (fuel : Nat) (wl : List (Nat × SourceOccurrence)),
      checkWorklist st rootAppId fuel wl = true →
      (childObjId, occ) ∈ wl →
      st.states occ.recognisedStateId = some rs →
      HasChainOfLength st rs.governedObjectId n →
      n + 1 ≤ fuel := by
  intro n
  induction n with
  | zero =>
      intro childObjId occ rs fuel wl hwl hmem _ _
      rcases checkWorklist_mem_valid st rootAppId fuel wl hwl childObjId occ hmem with
        ⟨_, _, _, _, hlt, _, _, _, _, _, _⟩
      omega
  | succ k ih =>
      intro childObjId occ rs fuel wl hwl hmem hrs hchain
      cases hchain with
      | step hancObj hnextMem hnextRs hrest =>
          rcases checkWorklist_mem_valid st rootAppId fuel wl hwl childObjId occ hmem with
            ⟨rs', ancObj', fuel', wl', hlt, hrs', _, hanc', _, hwl', hdeps⟩
          cases hrs.symm.trans hrs'; cases hancObj.symm.trans hanc'
          have hsub := ih rs.governedObjectId _ _ fuel' wl' hwl' (hdeps _ hnextMem) hnextRs hrest
          omega

/-- **Axiom 4a'. Traversal bound (`AX4.2`, `AX4.3`).**
    A dependency chain of at least `MAX_TRAVERSAL + 1` edges makes the model return
    `dependenciesCurrent = false`. -/
theorem traversal_bound_overflow_fails_closed
    {st : KernelState} {objId : Nat}
    (hoverflow : HasChainOfLength st objId (MAX_TRAVERSAL + 1)) :
    dependenciesCurrent st objId = false := by
  cases hcur : dependenciesCurrent st objId with
  | false => rfl
  | true =>
      exfalso
      rcases hoverflow with _ | @⟨_, _, obj, occ, rs, hobj, hmem, hrs, hrest⟩
      simp only [dependenciesCurrent, hobj] at hcur
      split at hcur
      · have hbound :=
          chain_consumes_fuel st obj.appId MAX_TRAVERSAL objId occ rs MAX_TRAVERSAL _
            hcur (List.mem_map.mpr ⟨occ, hmem, rfl⟩) hrs hrest
        omega
      · cases hcur

/-- **Axiom 4a''. Transitions requiring current dependencies (`AX4.3`).**
    When `dependenciesCurrent st objId = false`, the model blocks state formation on that
    object and blocks generic, vesting and restoration transitions of its recognised states. -/
theorem live_reliance_blocked_when_not_current
    {st st' : KernelState} {objId : Nat}
    (hnot : dependenciesCurrent st objId = false) :
    (∀ stage status, ¬ KernelStep st (.formState objId stage status) st') ∧
    (∀ stateId rs toStatus kind,
      st.states stateId = some rs →
      rs.governedObjectId = objId →
      kindRequiresLiveDeps kind = true →
      ¬ KernelStep st (.transitionState stateId toStatus kind) st') := by
  constructor
  · intro _ _ hstep; cases hstep with | formState _ _ _ _ hdep => rw [hnot] at hdep; cases hdep
  · intro _ _ _ _ hrs hobj hreq hstep
    cases hstep with
    | transitionState hrs' _ hdep =>
        cases hrs.symm.trans hrs'
        have hcur := hdep hreq
        rw [hobj, hnot] at hcur; cases hcur

/-- **Axiom 4b. Transition history (`AX4.1`, `AX4.3`).**
    Every `KernelStep` preserves the existing log as a prefix (`st.transitions <+: st'.transitions`). -/
theorem kernelStep_preserves_history_prefix
    {st st' : KernelState} {act : KernelAction}
    (h : KernelStep st act st') :
    st.transitions <+: st'.transitions := by
  cases h with
  | formState | transitionState => exact List.prefix_append _ _
  | _ => exact List.prefix_refl _

/-- The initial transition log remains a prefix after any `KernelTrace`. -/
theorem kernelTrace_preserves_history_prefix
    {st₁ st₂ : KernelState} (h : KernelTrace st₁ st₂) :
    st₁.transitions <+: st₂.transitions := by
  induction h with
  | refl => exact List.prefix_refl _
  | tail _ hstep ih => exact ih.trans (kernelStep_preserves_history_prefix hstep)

/-- A recognised-state transition preserves every governed object and every other
    recognised-state record, including descendants, and appends one transition to the log. -/
theorem upstream_transition_never_mutates_descendants
    {st st' : KernelState} {upstreamStateId : Nat}
    {toStatus : RecognisedStateStatus} {kind : TransitionKind}
    (hstep : KernelStep st (.transitionState upstreamStateId toStatus kind) st') :
    (∀ objId, st'.objects objId = st.objects objId) ∧
    (∀ otherStateId, otherStateId ≠ upstreamStateId →
      st'.states otherStateId = st.states otherStateId) ∧
    (st.transitions <+: st'.transitions) := by
  cases hstep with
  | transitionState =>
      exact ⟨fun _ => rfl, fun _ hne => by simp [fnUpdate, beq_iff_eq, hne], List.prefix_append _ _⟩

/-- A passing worklist still passes if the new state preserves all existing
    object and recognised-state entries and all evidence-availability values. -/
theorem checkWorklist_frame
    {st st' : KernelState} {rootAppId : Nat}
    (hobjs : ∀ id obj, st.objects id = some obj → st'.objects id = some obj)
    (hsts : ∀ id rs, st.states id = some rs → st'.states id = some rs)
    (hev : ∀ ev pkg, st.evidenceAvailable ev pkg = st'.evidenceAvailable ev pkg) :
    ∀ (fuel : Nat) (wl : List (Nat × SourceOccurrence)),
      checkWorklist st rootAppId fuel wl = true →
      checkWorklist st' rootAppId fuel wl = true := by
  intro fuel
  induction fuel with
  | zero =>
      rintro (_ | ⟨_, _⟩) hwl
      · rfl
      · simp [checkWorklist] at hwl
  | succ fuel ih =>
      rintro (_ | ⟨⟨c₀, occ₀⟩, tl⟩) hwl
      · rfl
      · simp only [checkWorklist] at hwl ⊢
        cases hst₀ : st.states occ₀.recognisedStateId with
        | none => simp [hst₀] at hwl
        | some rs₀ =>
            have hst₀' := hsts _ _ hst₀
            rw [hst₀']; simp only [hst₀] at hwl
            cases hedge₀ : edgeLocallyCurrent st rootAppId c₀ occ₀ with
            | false => simp [hedge₀] at hwl
            | true =>
                have hedge₀' : edgeLocallyCurrent st' rootAppId c₀ occ₀ = true := by
                  simpa only [edgeLocallyCurrent, hst₀, hst₀', hev rs₀.evidenceId rs₀.packageId] using hedge₀
                rw [hedge₀']; simp only [hedge₀, ↓reduceIte] at hwl ⊢
                cases hobj₀ : st.objects rs₀.governedObjectId with
                | none => simp [hobj₀] at hwl
                | some ancObj₀ =>
                    rw [hobjs _ _ hobj₀]; simp only [hobj₀] at hwl
                    cases hlen₀ : decide (ancObj₀.dependencies.length ≤ MAX_DEPENDENCIES) with
                    | false => simp [hlen₀] at hwl
                    | true => simp only [hlen₀, ↓reduceIte] at hwl ⊢; exact ih _ hwl

private theorem fnUpdate_preserves_some
    {α : Type} {f : Nat → Option α} {k : Nat} {w : Option α}
    (hnone : f k = none) :
    ∀ id v, f id = some v → fnUpdate f k w id = some v := by
  intro id v h
  have hne : id ≠ k := fun heq => by rw [heq, hnone] at h; cases h
  simp [fnUpdate, beq_iff_eq, hne, h]

private theorem dependenciesCurrent_frame
    {st st' : KernelState} {objId : Nat}
    (hobjs : ∀ id obj, st.objects id = some obj → st'.objects id = some obj)
    (hsts : ∀ id rs, st.states id = some rs → st'.states id = some rs)
    (hev : ∀ ev pkg, st.evidenceAvailable ev pkg = st'.evidenceAvailable ev pkg)
    (hcur : dependenciesCurrent st objId = true) :
    dependenciesCurrent st' objId = true := by
  simp only [dependenciesCurrent] at hcur ⊢
  cases hobj : st.objects objId with
  | none => simp [hobj] at hcur
  | some obj =>
      rw [hobj] at hcur; rw [hobjs _ _ hobj]
      cases hlen : decide (obj.dependencies.length ≤ MAX_DEPENDENCIES) with
      | false => simp [hlen] at hcur
      | true =>
          simp only [hlen, ↓reduceIte] at hcur ⊢
          exact checkWorklist_frame hobjs hsts hev _ _ hcur

/-- **Axiom 4c. Fresh verification using a remaining eligible source (`AX4.3`).**
    The source's own dependencies must pass `checkWorklist` with `MAX_TRAVERSAL - 1` units of
    fuel, leaving one unit for the new pin. The model assumes fresh object and state IDs, a lower ID
    for the source object than for the new one, and an existing state distinct from the new state.
    Under these assumptions the model can register an object, form its verification state and vest it.
    The new object has current dependencies. The existing state and the earlier log prefix are preserved. -/
theorem fresh_reverification_restores_live_reliance
    {st : KernelState} {keepStateId badStateId : Nat}
    {keepRs badRs : RecognisedState} {keepObj : GovernedObject}
    (hkeepRs : st.states keepStateId = some keepRs)
    (hkeepObj : st.objects keepRs.governedObjectId = some keepObj)
    (hkeepStage : keepRs.stage = .verification)
    (hkeepStatus : isLiveEligibleStatus keepRs.status = true)
    (hkeepEv : st.evidenceAvailable keepRs.evidenceId keepRs.packageId = true)
    (hkeepLen : keepObj.dependencies.length ≤ MAX_DEPENDENCIES)
    (hkeepDepsCurrent :
      checkWorklist st keepRs.appId (MAX_TRAVERSAL - 1)
        (keepObj.dependencies.map (fun d => (keepRs.governedObjectId, d))) = true)
    (hkeepLt : keepRs.governedObjectId < st.nextObjectId)
    (hfreshObj : st.objects st.nextObjectId = none)
    (hfreshState : st.states st.nextStateId = none)
    (hbadRs : st.states badStateId = some badRs)
    (hbadNeFresh : badStateId ≠ st.nextStateId) :
    ∃ (st' : KernelState),
      KernelTrace st st' ∧
      dependenciesCurrent st' st.nextObjectId = true ∧
      st'.states st.nextStateId = some
        { id := st.nextStateId
          governedObjectId := st.nextObjectId
          appId := keepRs.appId
          packageId := keepRs.packageId
          stage := .verification
          status := .vested
          evidenceId := keepRs.evidenceId
          lastTransitionId := st.nextTransitionId + 1 } ∧
      st'.states badStateId = some badRs ∧
      st.transitions <+: st'.transitions := by
  let occ : SourceOccurrence := { recognisedStateId := keepStateId, transitionId := keepRs.lastTransitionId }
  let newObj : GovernedObject :=
    { id := st.nextObjectId, appId := keepRs.appId, packageId := keepRs.packageId,
      evidenceId := keepRs.evidenceId, dependencies := [occ] }
  let st₁ : KernelState :=
    { st with objects := fnUpdate st.objects st.nextObjectId (some newObj), nextObjectId := st.nextObjectId + 1 }
  have hobjs₁ := fnUpdate_preserves_some (w := some newObj) hfreshObj
  have hcur₁ : dependenciesCurrent st₁ st.nextObjectId = true := by
    have hobj₁ : st₁.objects st.nextObjectId = some newObj := by simp [st₁, fnUpdate]
    have hedge : edgeLocallyCurrent st₁ keepRs.appId st.nextObjectId occ = true := by
      simp [edgeLocallyCurrent, st₁, occ, hkeepRs, hkeepLt, hkeepStage, hkeepStatus, hkeepEv]
    have hlen16 : keepObj.dependencies.length ≤ 16 := hkeepLen
    unfold dependenciesCurrent
    rw [hobj₁]
    simp only [newObj, List.length_cons, List.length_nil, Nat.zero_add, MAX_DEPENDENCIES,
      List.map, MAX_TRAVERSAL, checkWorklist]
    rw [show st₁.states keepStateId = some keepRs from hkeepRs, hedge]
    simp only [↓reduceIte]
    rw [show st₁.objects keepRs.governedObjectId = some keepObj from hobjs₁ _ _ hkeepObj]
    simp only [hlen16, List.append_nil, decide_true, ↓reduceIte, Nat.reduceLeDiff]
    exact checkWorklist_frame (st' := st₁) hobjs₁ (fun _ _ h => h) (fun _ _ => rfl) _ _ hkeepDepsCurrent
  have hstep₁ : KernelStep st (.registerObject keepRs.appId keepRs.packageId keepRs.evidenceId [occ]) st₁ :=
    KernelStep.registerObject hfreshObj (by simp [MAX_DEPENDENCIES]) hcur₁
  let rs₂ : RecognisedState :=
    { id := st.nextStateId, governedObjectId := st.nextObjectId, appId := keepRs.appId,
      packageId := keepRs.packageId, stage := .verification, status := .challengeable,
      evidenceId := keepRs.evidenceId, lastTransitionId := st.nextTransitionId }
  let st₂ : KernelState :=
    { st₁ with
      states := fnUpdate st₁.states st₁.nextStateId (some rs₂)
      transitions := st₁.transitions ++
        [{ id := st₁.nextTransitionId, recognisedStateId := st₁.nextStateId,
           governedObjectId := st.nextObjectId, fromStatus := .none,
           toStatus := .challengeable, kind := .initialFormation }]
      nextStateId := st₁.nextStateId + 1
      nextTransitionId := st₁.nextTransitionId + 1 }
  have hstep₂ : KernelStep st₁ (.formState st.nextObjectId .verification .challengeable) st₂ :=
    KernelStep.formState (st := st₁) (obj := newObj)
      (by simp [st₁, fnUpdate]) hfreshState (by decide) rfl hcur₁
  have hsts₂ := fnUpdate_preserves_some (w := some rs₂) hfreshState
  have hcur₂ : dependenciesCurrent st₂ st.nextObjectId = true :=
    dependenciesCurrent_frame (st := st₁) (st' := st₂) (fun _ _ h => h) hsts₂ (fun _ _ => rfl) hcur₁
  let rs₃ : RecognisedState := { rs₂ with status := .vested, lastTransitionId := st₂.nextTransitionId }
  let st₃ : KernelState :=
    { st₂ with
      states := fnUpdate st₂.states st.nextStateId (some rs₃)
      transitions := st₂.transitions ++
        [{ id := st₂.nextTransitionId, recognisedStateId := st.nextStateId,
           governedObjectId := st.nextObjectId, fromStatus := .challengeable,
           toStatus := .vested, kind := .vesting }]
      nextTransitionId := st₂.nextTransitionId + 1 }
  have hstep₃ : KernelStep st₂ (.transitionState st.nextStateId .vested .vesting) st₃ :=
    KernelStep.transitionState (st := st₂) (rs := rs₂) (by simp [st₂, st₁, fnUpdate]) rfl (fun _ => hcur₂)
  have htrace : KernelTrace st st₃ :=
    KernelTrace.tail (KernelTrace.tail (KernelTrace.tail (KernelTrace.refl st) hstep₁) hstep₂) hstep₃
  have hsts₃ : ∀ id rs, st₁.states id = some rs → st₃.states id = some rs := by
    intro id rs h
    have hne : id ≠ st.nextStateId := fun heq => by rw [heq, hfreshState] at h; cases h
    simpa [st₃, st₂, st₁, fnUpdate, beq_iff_eq, hne] using h
  have hcur₃ : dependenciesCurrent st₃ st.nextObjectId = true :=
    dependenciesCurrent_frame (st := st₁) (st' := st₃) (fun _ _ h => h) hsts₃ (fun _ _ => rfl) hcur₁
  refine ⟨st₃, htrace, hcur₃, by simp [st₃, st₂, st₁, fnUpdate, rs₃, rs₂],
    by simp [st₃, st₂, st₁, fnUpdate, beq_iff_eq, hbadNeFresh, hbadRs],
    kernelTrace_preserves_history_prefix htrace⟩

/-! ### Concrete dependency examples -/

/-- Concrete 2-hop DAG: object 1 (root, vested state 1) <- object 2 (mid, vested state 2)
    <- object 3 (leaf). -/
def witnessValidChain : KernelState :=
  { objects := fun id =>
      match id with
      | 1 => some { id := 1, appId := 1, packageId := 1, evidenceId := 10, dependencies := [] }
      | 2 => some { id := 2, appId := 1, packageId := 1, evidenceId := 11,
                    dependencies := [{ recognisedStateId := 1, transitionId := 1 }] }
      | 3 => some { id := 3, appId := 1, packageId := 1, evidenceId := 12,
                    dependencies := [{ recognisedStateId := 2, transitionId := 2 }] }
      | _ => none
    states := fun id =>
      match id with
      | 1 => some { id := 1, governedObjectId := 1, appId := 1, packageId := 1,
                    stage := .verification, status := .vested, evidenceId := 10,
                    lastTransitionId := 1 }
      | 2 => some { id := 2, governedObjectId := 2, appId := 1, packageId := 1,
                    stage := .verification, status := .vested, evidenceId := 11,
                    lastTransitionId := 2 }
      | _ => none
    transitions :=
      [ { id := 1, recognisedStateId := 1, governedObjectId := 1,
          fromStatus := .challengeable, toStatus := .vested, kind := .vesting },
        { id := 2, recognisedStateId := 2, governedObjectId := 2,
          fromStatus := .challengeable, toStatus := .vested, kind := .vesting } ]
    evidenceAvailable := fun _ _ => true
    nextObjectId := 4
    nextStateId := 3
    nextTransitionId := 3 }

/-- In this example, the valid two-edge chain has current dependencies. -/
theorem witness_valid_chain_is_current :
    dependenciesCurrent witnessValidChain 3 = true := by
  decide

/-- In this example, authorised repair voids root state `1` and makes the dependencies
    of leaf object `3` non-current. The leaf object, state `2` and the log prefix are preserved. -/
theorem witness_voiding_root_breaks_leaf_without_mutating_history :
    ∃ st',
      KernelStep witnessValidChain (.transitionState 1 .voided .authorisedRepair) st' ∧
      dependenciesCurrent st' 3 = false ∧
      st'.objects 3 = witnessValidChain.objects 3 ∧
      st'.states 2 = witnessValidChain.states 2 ∧
      witnessValidChain.transitions <+: st'.transitions := by
  let st' : KernelState :=
    { witnessValidChain with
      states := fnUpdate witnessValidChain.states 1
        (some { id := 1, governedObjectId := 1, appId := 1, packageId := 1,
                stage := .verification, status := .voided, evidenceId := 10,
                lastTransitionId := 3 })
      transitions := witnessValidChain.transitions ++
        [{ id := 3, recognisedStateId := 1, governedObjectId := 1,
           fromStatus := .vested, toStatus := .voided, kind := .authorisedRepair }]
      nextTransitionId := 4 }
  have hstep : KernelStep witnessValidChain (.transitionState 1 .voided .authorisedRepair) st' :=
    KernelStep.transitionState (st := witnessValidChain) (stateId := 1)
      (toStatus := .voided) (kind := .authorisedRepair) rfl rfl (fun h => by cases h)
  have hnot : dependenciesCurrent st' 3 = false := by
    have hdep : DependsOn st' 3 { recognisedStateId := 1, transitionId := 1 } :=
      DependsOn.trans
        (midOcc := { recognisedStateId := 2, transitionId := 2 })
        (DependsOn.direct
          (obj := { id := 3, appId := 1, packageId := 1, evidenceId := 12,
                    dependencies := [{ recognisedStateId := 2, transitionId := 2 }] })
          rfl (by simp))
        (midRs := { id := 2, governedObjectId := 2, appId := 1, packageId := 1,
                    stage := .verification, status := .vested, evidenceId := 11,
                    lastTransitionId := 2 })
        rfl
        (midObj := { id := 2, appId := 1, packageId := 1, evidenceId := 11,
                     dependencies := [{ recognisedStateId := 1, transitionId := 1 }] })
        rfl (by simp)
    exact transitive_upstream_loss_forces_not_current hdep
      (by simp [st', fnUpdate, isLiveEligibleStatus])
  exact ⟨st', hstep, hnot, rfl, rfl, kernelStep_preserves_history_prefix hstep⟩

/-- Concrete 65-hop chain witness exceeding `MAX_TRAVERSAL = 64`: object `k + 1` depends on
    vested state `k` (of object `k`) for every `k ≥ 1`. -/
def witnessDeepChain : KernelState :=
  { objects := fun id =>
      if id == 0 then none
      else if id == 1 then
        some { id := 1, appId := 1, packageId := 1, evidenceId := 1, dependencies := [] }
      else
        some { id := id, appId := 1, packageId := 1, evidenceId := id,
               dependencies := [{ recognisedStateId := id - 1, transitionId := id - 1 }] }
    states := fun id =>
      if id == 0 then none
      else
        some { id := id, governedObjectId := id, appId := 1, packageId := 1,
               stage := .verification, status := .vested, evidenceId := id,
               lastTransitionId := id }
    transitions := []
    evidenceAvailable := fun _ _ => true
    nextObjectId := 100
    nextStateId := 100
    nextTransitionId := 100 }

/-- Helper building a chain of length `n` from object `n + 1` down to object `1`. -/
theorem witnessDeepChain_has_chain :
    ∀ n : Nat, HasChainOfLength witnessDeepChain (n + 1) n := by
  intro n
  induction n with
  | zero => exact HasChainOfLength.zero 1
  | succ k ih =>
      exact HasChainOfLength.step
        (obj := { id := k + 2, appId := 1, packageId := 1, evidenceId := k + 2,
                  dependencies := [{ recognisedStateId := k + 1, transitionId := k + 1 }] })
        (occ := { recognisedStateId := k + 1, transitionId := k + 1 })
        (rs := { id := k + 1, governedObjectId := k + 1, appId := 1, packageId := 1,
                 stage := .verification, status := .vested, evidenceId := k + 1,
                 lastTransitionId := k + 1 })
        (by simp [witnessDeepChain]) (by simp) (by simp [witnessDeepChain]) ih

/-- Object `66` has a 65-edge chain and exceeds the traversal budget of 64. The model
    returns `false` even though each ancestor is vested and has available evidence. -/
theorem witness_65_hop_chain_fails_closed :
    dependenciesCurrent witnessDeepChain (MAX_TRAVERSAL + 2) = false :=
  traversal_bound_overflow_fails_closed (witnessDeepChain_has_chain (MAX_TRAVERSAL + 1))

end AVAFormal.Axiom4
