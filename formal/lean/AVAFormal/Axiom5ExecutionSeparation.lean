/-!
# Axiom 5 — Decision, Allocation & Fenced-Execution Separation

Machine-checked Lean 4 formalization of AVA Protocol Axiom 5 (`AX5.1`, `AX5.2`, `AX5.3`,
`SM-ALLOC`, `SM-SPLIT`), modeling:

- `src/core/interfaces/IAVADecisionPolicy.sol` (`Kind`)
- `src/extensions/decisions/AVADecisionRegistry.sol` (`choose`, `DecisionRecord`)
- `src/extensions/requests/AVARequestAllocation.sol` (`approve`, `approveFromDecision`,
  `declareSplitMode`, `consume`, `consumeSplit`, `complete`, `completeAttempt`, `reportAttempt`,
  `authoriseRecovery`, `consumeRecovery`, `_requireActiveState` with strict `now < validUntil`,
  `consumedRequestIdByMeaning`)
- `src/extensions/requests/AVAExecutionLifecycle.sol` (`ReportKind`, `Declaration`, `Attempt`,
  `AttemptReport`, `Recovery`, `declareSplit`, `begin`, `report`, `authorise`, `recover`,
  `complete`)

Lean checks the model theorems. `AVAFormal/AxiomAudit.lean` records their axiom dependencies.
-/

namespace AVAFormal.Axiom5

/-- Corresponds to `IAVADecisionPolicy.Kind`. -/
inductive OptionKind where
  | substantive
  | withhold
  | pause
  | seekEvidence
  | escalate
  | resume
  | close
  deriving DecidableEq, Repr

/-- Corresponds to `AVAExecutionLifecycle.ReportKind`. -/
inductive ReportKind where
  | none
  | failedNoEffect
  | partialEffect
  | outcomeUnknown
  | contradictoryEffect
  deriving DecidableEq, Repr

/-- The model identifies partial effect, unknown outcome and contradictory effect as
    freezing report kinds. -/
def isFreezingReportKind (k : ReportKind) : Bool :=
  match k with
  | .partialEffect | .outcomeUnknown | .contradictoryEffect => true
  | _ => false

/-- Distinct governance action keys separating decision, allocation, and recovery authority. -/
inductive ExecAuthorityKey where
  | chooseDecision
  | approveAllocation
  | authoriseRecovery
  deriving DecidableEq, Repr

/-- Decision record appended by `AVADecisionRegistry.choose`. -/
structure DecisionRecord where
  id : Nat
  decisionRequestId : Nat
  optionKind : OptionKind
  actor : Nat
  executionRequestId : Nat
  deriving DecidableEq, Repr

/-- Meaning key `(appId, executor, responseClass, parametersHash)` matching
    `AVARequestAllocation._meaningKey`. -/
structure MeaningKey where
  appId : Nat
  executor : Nat
  responseClass : Nat
  parametersHash : Nat
  deriving DecidableEq, Repr

/-- Allocation request state matching `AVARequestAllocation.StoredRequestRecord`. -/
structure AllocationRequest where
  id : Nat
  appId : Nat
  executor : Nat
  responseClass : Nat
  parametersHash : Nat
  validUntil : Nat
  creator : Nat
  allocator : Option Nat
  cancelled : Bool
  withdrawn : Bool
  superseded : Bool
  consumed : Bool
  completed : Bool
  effectHash : Option Nat
  splitMode : Bool
  supportLive : Bool
  deriving DecidableEq, Repr

/-- Derive the meaning key of an allocation request. -/
def AllocationRequest.meaningKey (r : AllocationRequest) : MeaningKey :=
  { appId := r.appId
    executor := r.executor
    responseClass := r.responseClass
    parametersHash := r.parametersHash }

/-- Split-execution fencing state matching `AVAExecutionLifecycle.Declaration`. -/
structure SplitDeclaration where
  executor : Nat
  codeHash : Nat
  configurationHash : Nat
  parametersHash : Nat
  latestAttemptId : Nat
  liveAttemptId : Nat
  latestReportId : Nat
  latestRecoveryId : Nat
  frozen : Bool
  completed : Bool
  deriving DecidableEq, Repr

/-- Split-execution attempt record matching `AVAExecutionLifecycle.Attempt`. -/
structure AttemptRecord where
  id : Nat
  requestId : Nat
  recoveryId : Nat
  retired : Bool
  completed : Bool
  effectHash : Option Nat
  deriving DecidableEq, Repr

/-- Append-only executor report matching `AVAExecutionLifecycle.AttemptReport`. -/
structure AttemptReport where
  id : Nat
  requestId : Nat
  attemptId : Nat
  kind : ReportKind
  receiptHash : Nat
  reporter : Nat
  deriving DecidableEq, Repr

/-- Single-use retry recovery authorisation matching `AVAExecutionLifecycle.Recovery`. -/
structure RecoveryRecord where
  id : Nat
  requestId : Nat
  expectedReportId : Nat
  actor : Nat
  used : Bool
  deriving DecidableEq, Repr

/-- Combined decision, request-allocation, and split-execution system state. -/
structure ExecState where
  now : Nat
  decisions : List DecisionRecord
  requests : Nat → Option AllocationRequest
  consumedMeaning : MeaningKey → Option Nat
  declarations : Nat → Option SplitDeclaration
  attempts : Nat → Option AttemptRecord
  reports : Nat → Option AttemptReport
  recoveries : Nat → Option RecoveryRecord
  recoveryByReport : Nat → Option Nat
  hasAuth : Nat → ExecAuthorityKey → Bool
  nextDecisionId : Nat
  nextAttemptId : Nat
  nextReportId : Nat
  nextRecoveryId : Nat

/-- Update a functional map at a single `DecidableEq` key. -/
def mapUpdate {α β : Type} [DecidableEq α] (f : α → β) (k : α) (v : β) : α → β :=
  fun x => if x = k then v else f x

/-- The request must be within its validity window. As in
    `AVARequestAllocation._requireActiveState`, expiry begins at equality with `validUntil`. -/
def isActiveRequestState (st : ExecState) (req : AllocationRequest) (expectConsumed : Bool) : Prop :=
  req.consumed = expectConsumed ∧
  req.cancelled = false ∧
  req.completed = false ∧
  st.now < req.validUntil ∧
  req.withdrawn = false ∧
  req.superseded = false

/-- Open-request predicate matching `AVARequestAllocation._requireOpen`. -/
def isOpenRequest (st : ExecState) (req : AllocationRequest) : Prop :=
  isActiveRequestState st req false ∧
  st.consumedMeaning req.meaningKey = none

/-- Modelled ordinary actions for decisions, allocation and split execution.
    Axiom 6 models correction and remedies. -/
inductive ExecAction where
  | advanceTime (dt : Nat)
  | chooseProcedural (decisionReqId : Nat) (kind : OptionKind) (actor : Nat)
  | chooseSubstantiveAndApprove (decisionReqId execReqId actor : Nat)
  | approveRequest (reqId actor : Nat)
  | declareSplitMode (reqId codeHash configHash : Nat)
  | consumeStandard (reqId responseClass parametersHash caller : Nat)
  | completeStandard (reqId effectHash caller : Nat)
  | consumeSplit (reqId responseClass parametersHash caller : Nat)
  | reportAttempt (reqId attemptId : Nat) (kind : ReportKind) (receiptHash caller : Nat)
  | authoriseRecovery (reqId expectedReportId actor : Nat)
  | consumeRecovery (reqId recoveryId caller : Nat)
  | completeAttempt (reqId attemptId effectHash caller : Nat)
  | loseSupport (reqId : Nat)
  deriving DecidableEq, Repr

/-- Record the report and retire its target if it is neither completed nor retired. A report other than
    `FailedNoEffect`, or any report on a completed attempt, freezes the declaration and retires
    any remaining live attempt. See `AVAExecutionLifecycle.report`. -/
def applyAttemptReport
    (st : ExecState) (reqId attemptId : Nat) (kind : ReportKind)
    (receiptHash caller : Nat) (decl : SplitDeclaration) (att : AttemptRecord) : ExecState :=
  let willRetire := !att.completed && !att.retired
  let willFreeze := (kind != .failedNoEffect) || att.completed
  let att' : AttemptRecord := if willRetire then { att with retired := true } else att
  let liveAfterRetire : Nat := if willRetire then 0 else decl.liveAttemptId
  let attemptsAfterTarget := mapUpdate st.attempts attemptId (some att')
  let attemptsFinal :=
    if willFreeze && liveAfterRetire != 0 then
      match attemptsAfterTarget liveAfterRetire with
      | some liveAtt =>
          mapUpdate attemptsAfterTarget liveAfterRetire (some { liveAtt with retired := true })
      | none => attemptsAfterTarget
    else
      attemptsAfterTarget
  let decl' : SplitDeclaration :=
    { decl with
      latestReportId := st.nextReportId
      frozen := decl.frozen || willFreeze
      liveAttemptId := if willFreeze then 0 else liveAfterRetire }
  { st with
    declarations := mapUpdate st.declarations reqId (some decl')
    attempts := attemptsFinal
    reports := mapUpdate st.reports st.nextReportId
      (some { id := st.nextReportId
              requestId := reqId
              attemptId := attemptId
              kind := kind
              receiptHash := receiptHash
              reporter := caller })
    nextReportId := st.nextReportId + 1 }

/-- Single-step ordinary execution transition relation (`AX5.1`, `AX5.2`, `AX5.3`). -/
inductive ExecStep : ExecState → ExecAction → ExecState → Prop where
  | advanceTime {st : ExecState} {dt : Nat} :
      ExecStep st (.advanceTime dt) { st with now := st.now + dt }
  | chooseProcedural {st : ExecState} {decisionReqId actor : Nat} {kind : OptionKind} :
      kind ≠ .substantive →
      st.hasAuth actor .chooseDecision = true →
      ExecStep st (.chooseProcedural decisionReqId kind actor)
        { st with
          decisions := st.decisions ++
            [{ id := st.nextDecisionId
               decisionRequestId := decisionReqId
               optionKind := kind
               actor := actor
               executionRequestId := 0 }]
          nextDecisionId := st.nextDecisionId + 1 }
  | chooseSubstantiveAndApprove {st : ExecState} {decisionReqId execReqId actor : Nat}
      {req : AllocationRequest} :
      st.hasAuth actor .chooseDecision = true →
      st.hasAuth actor .approveAllocation = true →
      st.requests execReqId = some req →
      isOpenRequest st req →
      req.allocator = none →
      req.supportLive = true →
      ExecStep st (.chooseSubstantiveAndApprove decisionReqId execReqId actor)
        { st with
          decisions := st.decisions ++
            [{ id := st.nextDecisionId
               decisionRequestId := decisionReqId
               optionKind := .substantive
               actor := actor
               executionRequestId := execReqId }]
          requests := mapUpdate st.requests execReqId (some { req with allocator := some actor })
          nextDecisionId := st.nextDecisionId + 1 }
  | approveRequest {st : ExecState} {reqId actor : Nat} {req : AllocationRequest} :
      st.hasAuth actor .approveAllocation = true →
      st.requests reqId = some req →
      isOpenRequest st req →
      req.allocator = none →
      req.supportLive = true →
      ExecStep st (.approveRequest reqId actor)
        { st with
          requests := mapUpdate st.requests reqId (some { req with allocator := some actor }) }
  | declareSplitMode {st : ExecState} {reqId codeHash configHash : Nat} {req : AllocationRequest} :
      st.requests reqId = some req →
      isOpenRequest st req →
      req.allocator = none →
      st.declarations reqId = none →
      configHash ≠ 0 →
      ExecStep st (.declareSplitMode reqId codeHash configHash)
        { st with
          requests := mapUpdate st.requests reqId (some { req with splitMode := true })
          declarations := mapUpdate st.declarations reqId
            (some { executor := req.executor
                    codeHash := codeHash
                    configurationHash := configHash
                    parametersHash := req.parametersHash
                    latestAttemptId := 0
                    liveAttemptId := 0
                    latestReportId := 0
                    latestRecoveryId := 0
                    frozen := false
                    completed := false }) }
  | consumeStandard {st : ExecState} {reqId responseClass parametersHash caller : Nat}
      {req : AllocationRequest} {alloc : Nat} :
      st.requests reqId = some req →
      req.splitMode = false →
      isOpenRequest st req →
      req.allocator = some alloc →
      req.supportLive = true →
      caller = req.executor →
      responseClass = req.responseClass →
      parametersHash = req.parametersHash →
      ExecStep st (.consumeStandard reqId responseClass parametersHash caller)
        { st with
          requests := mapUpdate st.requests reqId (some { req with consumed := true })
          consumedMeaning := mapUpdate st.consumedMeaning req.meaningKey (some reqId) }
  | completeStandard {st : ExecState} {reqId effectHash caller : Nat} {req : AllocationRequest} :
      st.requests reqId = some req →
      req.splitMode = false →
      caller = req.executor →
      req.consumed = true →
      req.completed = false →
      effectHash ≠ 0 →
      ExecStep st (.completeStandard reqId effectHash caller)
        { st with
          requests := mapUpdate st.requests reqId
            (some { req with completed := true, effectHash := some effectHash }) }
  | consumeSplit {st : ExecState} {reqId responseClass parametersHash caller : Nat}
      {req : AllocationRequest} {decl : SplitDeclaration} {alloc : Nat} :
      st.requests reqId = some req →
      req.splitMode = true →
      st.declarations reqId = some decl →
      decl.latestAttemptId = 0 →
      st.nextAttemptId ≠ 0 →
      isOpenRequest st req →
      req.allocator = some alloc →
      req.supportLive = true →
      caller = req.executor →
      responseClass = req.responseClass →
      parametersHash = req.parametersHash →
      ExecStep st (.consumeSplit reqId responseClass parametersHash caller)
        { st with
          requests := mapUpdate st.requests reqId (some { req with consumed := true })
          consumedMeaning := mapUpdate st.consumedMeaning req.meaningKey (some reqId)
          declarations := mapUpdate st.declarations reqId
            (some { decl with
                    latestAttemptId := st.nextAttemptId
                    liveAttemptId := st.nextAttemptId })
          attempts := mapUpdate st.attempts st.nextAttemptId
            (some { id := st.nextAttemptId
                    requestId := reqId
                    recoveryId := 0
                    retired := false
                    completed := false
                    effectHash := none })
          nextAttemptId := st.nextAttemptId + 1 }
  | reportAttempt {st : ExecState} {reqId attemptId receiptHash caller : Nat}
      {kind : ReportKind} {decl : SplitDeclaration} {att : AttemptRecord} :
      st.declarations reqId = some decl →
      st.attempts attemptId = some att →
      caller = decl.executor →
      att.requestId = reqId →
      kind ≠ .none →
      receiptHash ≠ 0 →
      st.nextReportId ≠ 0 →
      ExecStep st (.reportAttempt reqId attemptId kind receiptHash caller)
        (applyAttemptReport st reqId attemptId kind receiptHash caller decl att)
  | authoriseRecovery {st : ExecState} {reqId expectedReportId actor : Nat}
      {req : AllocationRequest} {decl : SplitDeclaration} {rep : AttemptReport} {alloc : Nat} :
      st.requests reqId = some req →
      req.allocator = some alloc →
      st.declarations reqId = some decl →
      st.reports expectedReportId = some rep →
      st.hasAuth actor .authoriseRecovery = true →
      decl.frozen = false →
      decl.completed = false →
      decl.liveAttemptId = 0 →
      decl.latestReportId = expectedReportId →
      rep.requestId = reqId →
      rep.attemptId = decl.latestAttemptId →
      rep.kind = .failedNoEffect →
      actor ≠ alloc →
      actor ≠ decl.executor →
      st.recoveryByReport expectedReportId = none →
      st.nextRecoveryId ≠ 0 →
      ExecStep st (.authoriseRecovery reqId expectedReportId actor)
        { st with
          declarations := mapUpdate st.declarations reqId
            (some { decl with latestRecoveryId := st.nextRecoveryId })
          recoveries := mapUpdate st.recoveries st.nextRecoveryId
            (some { id := st.nextRecoveryId
                    requestId := reqId
                    expectedReportId := expectedReportId
                    actor := actor
                    used := false })
          recoveryByReport := mapUpdate st.recoveryByReport expectedReportId (some st.nextRecoveryId)
          nextRecoveryId := st.nextRecoveryId + 1 }
  | consumeRecovery {st : ExecState} {reqId recoveryId caller : Nat}
      {req : AllocationRequest} {decl : SplitDeclaration}
      {rec : RecoveryRecord} {rep : AttemptReport} :
      st.requests reqId = some req →
      caller = req.executor →
      isActiveRequestState st req true →
      req.supportLive = true →
      st.declarations reqId = some decl →
      st.recoveries recoveryId = some rec →
      st.reports rec.expectedReportId = some rep →
      decl.frozen = false →
      decl.completed = false →
      decl.liveAttemptId = 0 →
      rec.used = false →
      rec.requestId = reqId →
      decl.latestRecoveryId = recoveryId →
      decl.latestReportId = rec.expectedReportId →
      decl.latestAttemptId = rep.attemptId →
      st.nextAttemptId ≠ 0 →
      ExecStep st (.consumeRecovery reqId recoveryId caller)
        { st with
          declarations := mapUpdate st.declarations reqId
            (some { decl with
                    latestAttemptId := st.nextAttemptId
                    liveAttemptId := st.nextAttemptId })
          recoveries := mapUpdate st.recoveries recoveryId (some { rec with used := true })
          attempts := mapUpdate st.attempts st.nextAttemptId
            (some { id := st.nextAttemptId
                    requestId := reqId
                    recoveryId := recoveryId
                    retired := false
                    completed := false
                    effectHash := none })
          nextAttemptId := st.nextAttemptId + 1 }
  | completeAttempt {st : ExecState} {reqId attemptId effectHash caller : Nat}
      {req : AllocationRequest} {decl : SplitDeclaration} {att : AttemptRecord} :
      st.requests reqId = some req →
      caller = req.executor →
      isActiveRequestState st req true →
      req.supportLive = true →
      st.declarations reqId = some decl →
      st.attempts attemptId = some att →
      decl.frozen = false →
      decl.completed = false →
      decl.liveAttemptId = attemptId →
      att.requestId = reqId →
      att.retired = false →
      att.completed = false →
      effectHash ≠ 0 →
      ExecStep st (.completeAttempt reqId attemptId effectHash caller)
        { st with
          requests := mapUpdate st.requests reqId
            (some { req with completed := true, effectHash := some effectHash })
          declarations := mapUpdate st.declarations reqId
            (some { decl with completed := true, liveAttemptId := 0 })
          attempts := mapUpdate st.attempts attemptId
            (some { att with completed := true, effectHash := some effectHash }) }
  | loseSupport {st : ExecState} {reqId : Nat} {req : AllocationRequest} :
      st.requests reqId = some req →
      ExecStep st (.loseSupport reqId)
        { st with
          requests := mapUpdate st.requests reqId (some { req with supportLive := false }) }

/-- Multi-step ordinary execution reachability (reflexive-transitive closure of `ExecStep`). -/
inductive ExecStar : ExecState → ExecState → Prop where
  | refl (st : ExecState) : ExecStar st st
  | tail {st₁ st₂ st₃ : ExecState} {act : ExecAction} :
      ExecStar st₁ st₂ → ExecStep st₂ act st₃ → ExecStar st₁ st₃

/-! ### Main Axiom 5 Theorems -/

/-- **Axiom 5a. Option choice (`AX5.1`, `SM-ALLOC`).**
    A procedural or substantive choice leaves the consumption flag, completion flag and
    recorded effect of any existing request unchanged. -/
theorem decision_cannot_consume_or_complete
    {st st' : ExecState} {reqId : Nat} {req : AllocationRequest}
    (hreq : st.requests reqId = some req) :
    (∀ decisionReqId kind actor,
      ExecStep st (.chooseProcedural decisionReqId kind actor) st' →
      st'.requests reqId = some req) ∧
    (∀ decisionReqId execReqId actor,
      ExecStep st (.chooseSubstantiveAndApprove decisionReqId execReqId actor) st' →
      ∃ req', st'.requests reqId = some req' ∧
        req'.consumed = req.consumed ∧
        req'.completed = req.completed ∧
        req'.effectHash = req.effectHash) := by
  constructor
  · intro _ _ _ hstep; cases hstep; exact hreq
  · intro _ execReqId actor hstep
    cases hstep with
    | chooseSubstantiveAndApprove _ _ hreq' _ _ _ =>
        by_cases heq : reqId = execReqId
        · subst heq; cases hreq.symm.trans hreq'
          exact ⟨{ req with allocator := some actor }, by simp [mapUpdate], rfl, rfl, rfl⟩
        · exact ⟨req, by simp [mapUpdate, heq, hreq], rfl, rfl, rfl⟩

/-- **Axiom 5a'. Consumption requirements (`AX5.2`).**
    Standard and split consumption require an approved, open request with live support and
    `st.now < req.validUntil`. The response class, parameter hash and executor must match,
    and neither the request nor its meaning key can have been consumed. -/
theorem consumption_requires_approval_live_support_window_and_binding
    {st st' : ExecState} {reqId responseClass parametersHash caller : Nat} :
    (ExecStep st (.consumeStandard reqId responseClass parametersHash caller) st' ∨
     ExecStep st (.consumeSplit reqId responseClass parametersHash caller) st') →
    ∃ req alloc,
      st.requests reqId = some req ∧
      req.allocator = some alloc ∧
      req.supportLive = true ∧
      st.now < req.validUntil ∧
      req.cancelled = false ∧
      req.withdrawn = false ∧
      req.superseded = false ∧
      req.consumed = false ∧
      req.completed = false ∧
      st.consumedMeaning req.meaningKey = none ∧
      caller = req.executor ∧
      responseClass = req.responseClass ∧
      parametersHash = req.parametersHash := by
  intro h
  rcases h with hstd | hspl
  · cases hstd with
    | consumeStandard hreq _ hopen halloc hsup hcall hrc hph =>
        rcases hopen with ⟨⟨hcons, hcan, hcomp, hlt, hwd, hsupd⟩, hmean⟩
        exact ⟨_, _, hreq, halloc, hsup, hlt, hcan, hwd, hsupd, hcons, hcomp, hmean, hcall, hrc, hph⟩
  · cases hspl with
    | consumeSplit hreq _ _ _ _ hopen halloc hsup hcall hrc hph =>
        rcases hopen with ⟨⟨hcons, hcan, hcomp, hlt, hwd, hsupd⟩, hmean⟩
        exact ⟨_, _, hreq, halloc, hsup, hlt, hcan, hwd, hsupd, hcons, hcomp, hmean, hcall, hrc, hph⟩

/-- Both standard and split consumption are blocked at and after
    `st.now = req.validUntil` (`AX5.2`). -/
theorem consume_impossible_at_or_after_expiry
    {st st' : ExecState} {reqId responseClass parametersHash caller : Nat}
    {req : AllocationRequest}
    (hreq : st.requests reqId = some req)
    (hexp : req.validUntil ≤ st.now) :
    ¬ ExecStep st (.consumeStandard reqId responseClass parametersHash caller) st' ∧
    ¬ ExecStep st (.consumeSplit reqId responseClass parametersHash caller) st' := by
  have hcontra :
      (ExecStep st (.consumeStandard reqId responseClass parametersHash caller) st' ∨
       ExecStep st (.consumeSplit reqId responseClass parametersHash caller) st') → False := by
    intro h
    rcases consumption_requires_approval_live_support_window_and_binding h with
      ⟨_, _, hreq', _, _, hlt, _⟩
    cases hreq.symm.trans hreq'
    omega
  exact ⟨fun h => hcontra (Or.inl h), fun h => hcontra (Or.inr h)⟩

private theorem mapUpdate_preserve {α β : Type} [DecidableEq α]
    {f : α → Option β} {k k' : α} {v v' v'' : β} {P : β → Prop}
    (hf : f k = some v) (hf' : f k' = some v') (hv : P v) (hv'' : v' = v → P v'') :
    ∃ w, mapUpdate f k' (some v'') k = some w ∧ P w := by
  simp only [mapUpdate]
  split
  · next heq => subst heq; cases hf'.symm.trans hf; exact ⟨v'', rfl, hv'' rfl⟩
  · exact ⟨v, hf, hv⟩

/-- A consumed request stays consumed after every `ExecStep` (`AX5.1`, `AX5.2`). -/
theorem consumed_preserved_step
    {st st' : ExecState} {act : ExecAction} {reqId : Nat} {req : AllocationRequest}
    (hstep : ExecStep st act st')
    (hreq : st.requests reqId = some req)
    (hcons : req.consumed = true) :
    ∃ req', st'.requests reqId = some req' ∧ req'.consumed = true := by
  cases hstep with
  | chooseSubstantiveAndApprove _ _ hreq' _ _ _
  | approveRequest _ hreq' _ _ _
  | declareSplitMode hreq' _ _ _ _
  | completeStandard hreq' _ _ _ _ _
  | completeAttempt hreq' _ _ _ _ _ _ _ _ _ _ _ _
  | loseSupport hreq' =>
      exact mapUpdate_preserve hreq hreq' hcons (fun h => h ▸ hcons)
  | consumeStandard hreq' _ _ _ _ _ _ _
  | consumeSplit hreq' _ _ _ _ _ _ _ _ _ _ =>
      exact mapUpdate_preserve hreq hreq' hcons (fun _ => rfl)
  | _ => exact ⟨req, hreq, hcons⟩

/-- A consumed request stays consumed along every `ExecStar` trace. -/
theorem consumed_preserved_star
    {st₁ st₂ : ExecState} (htrace : ExecStar st₁ st₂)
    {reqId : Nat} {req : AllocationRequest}
    (hreq : st₁.requests reqId = some req)
    (hcons : req.consumed = true) :
    ∃ req', st₂.requests reqId = some req' ∧ req'.consumed = true := by
  induction htrace with
  | refl => exact ⟨req, hreq, hcons⟩
  | tail _ hstep ih =>
      rcases ih with ⟨reqMid, hreqMid, hconsMid⟩
      exact consumed_preserved_step hstep hreqMid hconsMid

/-- **Axiom 5b. Single consumption (`AX5.1`, `AX5.2`).**
    After a request is consumed, both consumption actions are blocked for that request in
    every state reachable by `ExecStar`. -/
theorem no_double_consumption
    {st₁ st₂ st₃ : ExecState} (htrace : ExecStar st₁ st₂)
    {reqId responseClass parametersHash caller : Nat} {req : AllocationRequest}
    (hreq : st₁.requests reqId = some req)
    (hcons : req.consumed = true) :
    ¬ ExecStep st₂ (.consumeStandard reqId responseClass parametersHash caller) st₃ ∧
    ¬ ExecStep st₂ (.consumeSplit reqId responseClass parametersHash caller) st₃ := by
  rcases consumed_preserved_star htrace hreq hcons with ⟨_, hreq₂, hcons₂⟩
  have hcontra :
      (ExecStep st₂ (.consumeStandard reqId responseClass parametersHash caller) st₃ ∨
       ExecStep st₂ (.consumeSplit reqId responseClass parametersHash caller) st₃) → False := by
    intro h
    rcases consumption_requires_approval_live_support_window_and_binding h with
      ⟨_, _, hreq', _, _, _, _, _, _, hfalse, _⟩
    cases hreq₂.symm.trans hreq'
    rw [hcons₂] at hfalse; cases hfalse
  exact ⟨fun h => hcontra (Or.inl h), fun h => hcontra (Or.inr h)⟩

/-- Each consumed meaning key remains recorded along `ExecStar`. That blocks
    consumption of a second request with the same app, executor, response class and parameters. -/
theorem consumed_meaning_preserved_star
    {st₁ st₂ : ExecState} (htrace : ExecStar st₁ st₂)
    {mk : MeaningKey} {id : Nat}
    (hm : st₁.consumedMeaning mk = some id) :
    ∃ id', st₂.consumedMeaning mk = some id' := by
  induction htrace with
  | refl => exact ⟨id, hm⟩
  | tail _ hstep ih =>
      rcases ih with ⟨idMid, hMid⟩
      cases hstep with
      | consumeStandard | consumeSplit =>
          simp only [mapUpdate]
          split
          · exact ⟨_, rfl⟩
          · exact ⟨idMid, hMid⟩
      | _ => exact ⟨idMid, hMid⟩

/-- **Axiom 5c. Retry authorisation (`AX5.3`, `SM-SPLIT`).**
    In the model, `authoriseRecovery` is available exactly for a `FailedNoEffect` report if
    the request has an allocator and the split declaration is unfrozen, incomplete and has no
    live attempt. The reviewer must be authorised and distinct from the allocator and executor.
    The report must be the latest, belong to the same request and latest attempt, and have no
    recovery already recorded. The next recovery ID must be nonzero. -/
theorem split_retry_admissible_iff_failed_no_effect
    {st : ExecState} {reqId expectedReportId actor alloc : Nat}
    {req : AllocationRequest} {decl : SplitDeclaration} {rep : AttemptReport}
    (hreq : st.requests reqId = some req)
    (halloc : req.allocator = some alloc)
    (hdecl : st.declarations reqId = some decl)
    (hrep : st.reports expectedReportId = some rep)
    (hauth : st.hasAuth actor .authoriseRecovery = true)
    (hnotFrozen : decl.frozen = false)
    (hnotComp : decl.completed = false)
    (hnoLive : decl.liveAttemptId = 0)
    (hlatestRep : decl.latestReportId = expectedReportId)
    (hrepReq : rep.requestId = reqId)
    (hrepAtt : rep.attemptId = decl.latestAttemptId)
    (hneqAlloc : actor ≠ alloc)
    (hneqExec : actor ≠ decl.executor)
    (hunused : st.recoveryByReport expectedReportId = none)
    (hnextNz : st.nextRecoveryId ≠ 0) :
    (∃ st', ExecStep st (.authoriseRecovery reqId expectedReportId actor) st') ↔
      rep.kind = .failedNoEffect := by
  constructor
  · rintro ⟨_, hstep⟩
    cases hstep with
    | authoriseRecovery _ _ _ hrep' _ _ _ _ _ _ _ hkind _ _ _ _ =>
        cases hrep.symm.trans hrep'; exact hkind
  · intro hkind
    exact ⟨_, ExecStep.authoriseRecovery hreq halloc hdecl hrep hauth hnotFrozen hnotComp
      hnoLive hlatestRep hrepReq hrepAtt hkind hneqAlloc hneqExec hunused hnextNz⟩

private theorem isFreezingReportKind_ne_failedNoEffect
    {kind : ReportKind} (hkind : isFreezingReportKind kind = true) :
    (kind != .failedNoEffect) = true := by
  cases kind <;> simp [isFreezingReportKind] at hkind ⊢

/-- Any freezing report (`PartialEffect`, `OutcomeUnknown`, or `ContradictoryEffect`)
    immediately freezes the split declaration and clears `liveAttemptId`. -/
theorem freezing_report_sets_frozen
    {st st' : ExecState} {reqId attemptId receiptHash caller : Nat} {kind : ReportKind}
    (hkind : isFreezingReportKind kind = true)
    (hstep : ExecStep st (.reportAttempt reqId attemptId kind receiptHash caller) st') :
    ∃ decl', st'.declarations reqId = some decl' ∧
      decl'.frozen = true ∧ decl'.liveAttemptId = 0 := by
  cases hstep with
  | reportAttempt =>
      have hne := isFreezingReportKind_ne_failedNoEffect hkind
      exact ⟨_, by simp only [applyAttemptReport, mapUpdate, ↓reduceIte]; rfl,
        by simp [hne], by simp [hne]⟩

/-- If a freezing report targets an already-retired (or completed) attempt while another
    distinct attempt `live = decl.liveAttemptId ≠ 0` is live, `applyAttemptReport` also
    retires `attempts[live]` (`AVAExecutionLifecycle.report`). -/
theorem freezing_report_retires_distinct_live_attempt
    {st st' : ExecState} {reqId attemptId receiptHash caller : Nat} {kind : ReportKind}
    {decl : SplitDeclaration} {att liveAtt : AttemptRecord}
    (hkind : isFreezingReportKind kind = true)
    (hdecl : st.declarations reqId = some decl)
    (hatt : st.attempts attemptId = some att)
    (halready : att.retired = true ∨ att.completed = true)
    (hliveNz : decl.liveAttemptId ≠ 0)
    (hliveNe : decl.liveAttemptId ≠ attemptId)
    (hliveAtt : st.attempts decl.liveAttemptId = some liveAtt)
    (hstep : ExecStep st (.reportAttempt reqId attemptId kind receiptHash caller) st') :
    ∃ liveAtt', st'.attempts decl.liveAttemptId = some liveAtt' ∧ liveAtt'.retired = true := by
  cases hstep with
  | @reportAttempt _ _ _ _ _ decl₀ att₀ hdecl₀ hatt₀ _ _ _ _ _ =>
      cases hdecl.symm.trans hdecl₀; cases hatt.symm.trans hatt₀
      have hne := isFreezingReportKind_ne_failedNoEffect hkind
      have hnotRet : (!att.completed && !att.retired) = false := by
        rcases halready with h | h <;> simp [h]
      exact ⟨{ liveAtt with retired := true },
        by simp [applyAttemptReport, hne, hnotRet, hliveNz, hliveNe, hliveAtt, mapUpdate], rfl⟩

/-- A frozen split declaration stays frozen after any ordinary `ExecStep`. -/
theorem frozen_preserved_step
    {st st' : ExecState} {act : ExecAction} {reqId : Nat} {decl : SplitDeclaration}
    (hstep : ExecStep st act st')
    (hdecl : st.declarations reqId = some decl)
    (hfrozen : decl.frozen = true) :
    ∃ decl', st'.declarations reqId = some decl' ∧ decl'.frozen = true := by
  cases hstep with
  | declareSplitMode _ _ _ hnone _ =>
      simp only [mapUpdate]
      split
      · next heq => subst heq; rw [hdecl] at hnone; cases hnone
      · exact ⟨decl, hdecl, hfrozen⟩
  | consumeSplit _ _ hdecl' _ _ _ _ _ _ _ _ =>
      exact mapUpdate_preserve hdecl hdecl' hfrozen (fun h => h ▸ hfrozen)
  | reportAttempt hdecl' _ _ _ _ _ _ =>
      exact mapUpdate_preserve hdecl hdecl' hfrozen (fun h => by simp [h, hfrozen])
  | authoriseRecovery _ _ hdecl' _ _ hnotF _ _ _ _ _ _ _ _ _ _
  | consumeRecovery _ _ _ _ hdecl' _ _ hnotF _ _ _ _ _ _ _ _
  | completeAttempt _ _ _ _ hdecl' _ hnotF _ _ _ _ _ _ =>
      exact mapUpdate_preserve hdecl hdecl' hfrozen (fun h => by rw [h, hfrozen] at hnotF; cases hnotF)
  | _ => exact ⟨decl, hdecl, hfrozen⟩

/-- A frozen split declaration stays frozen along every `ExecStar` trace. -/
theorem frozen_preserved_star
    {st₁ st₂ : ExecState} (htrace : ExecStar st₁ st₂)
    {reqId : Nat} {decl : SplitDeclaration}
    (hdecl : st₁.declarations reqId = some decl)
    (hfrozen : decl.frozen = true) :
    ∃ decl', st₂.declarations reqId = some decl' ∧ decl'.frozen = true := by
  induction htrace with
  | refl => exact ⟨decl, hdecl, hfrozen⟩
  | tail _ hstep ih =>
      rcases ih with ⟨dMid, hdMid, hfMid⟩
      exact frozen_preserved_step hstep hdMid hfMid

/-- **Axiom 5c'. Recovery after a freezing report (`AX5.3`).**
    A `PartialEffect`, `OutcomeUnknown`, or `ContradictoryEffect` report blocks
    `authoriseRecovery`, `consumeRecovery`, and `completeAttempt` for the request in every
    later state reachable by ordinary execution. Correction and remedies are modelled in Axiom 6. -/
theorem uncertain_report_permanently_blocks_retry_and_completion
    {st₀ st₁ st₂ st₃ : ExecState}
    {reqId attemptId receiptHash caller : Nat} {kind : ReportKind}
    (hkind : isFreezingReportKind kind = true)
    (hrepStep : ExecStep st₀ (.reportAttempt reqId attemptId kind receiptHash caller) st₁)
    (htrace : ExecStar st₁ st₂) :
    (∀ expectedReportId actor,
      ¬ ExecStep st₂ (.authoriseRecovery reqId expectedReportId actor) st₃) ∧
    (∀ recoveryId c,
      ¬ ExecStep st₂ (.consumeRecovery reqId recoveryId c) st₃) ∧
    (∀ attId effHash c,
      ¬ ExecStep st₂ (.completeAttempt reqId attId effHash c) st₃) := by
  rcases freezing_report_sets_frozen hkind hrepStep with ⟨_, hdecl₁, hfrozen₁, _⟩
  rcases frozen_preserved_star htrace hdecl₁ hfrozen₁ with ⟨_, hdecl₂, hfrozen₂⟩
  have hcontra : ∀ {d : SplitDeclaration}, st₂.declarations reqId = some d → d.frozen = false → False := by
    intro d hd hf; cases hdecl₂.symm.trans hd; rw [hfrozen₂] at hf; cases hf
  refine ⟨?_, ?_, ?_⟩
  · intro _ _ hstep; cases hstep with | authoriseRecovery _ _ hd _ _ hf _ _ _ _ _ _ _ _ _ _ => exact hcontra hd hf
  · intro _ _ hstep; cases hstep with | consumeRecovery _ _ _ _ hd _ _ hf _ _ _ _ _ _ _ _ => exact hcontra hd hf
  · intro _ _ _ hstep; cases hstep with | completeAttempt _ _ _ _ hd _ hf _ _ _ _ _ _ => exact hcontra hd hf

/-! ### Concrete execution examples -/

/-- Base concrete request state (`reqId = 1`, `executor = 20`, `validUntil = 100`, `now = 10`). -/
def witnessSplitInit : ExecState :=
  { now := 10
    decisions := []
    requests := fun id =>
      if id = 1 then
        some { id := 1, appId := 1, executor := 20, responseClass := 7, parametersHash := 99,
               validUntil := 100, creator := 10, allocator := some 11, cancelled := false,
               withdrawn := false, superseded := false, consumed := false, completed := false,
               effectHash := none, splitMode := true, supportLive := true }
      else none
    consumedMeaning := fun _ => none
    declarations := fun id =>
      if id = 1 then
        some { executor := 20, codeHash := 555, configurationHash := 666, parametersHash := 99,
               latestAttemptId := 0, liveAttemptId := 0, latestReportId := 0,
               latestRecoveryId := 0, frozen := false, completed := false }
      else none
    attempts := fun _ => none
    reports := fun _ => none
    recoveries := fun _ => none
    recoveryByReport := fun _ => none
    hasAuth := fun actor key =>
      match actor, key with
      | 30, .authoriseRecovery => true
      | _, _ => false
    nextDecisionId := 1
    nextAttemptId := 1
    nextReportId := 1
    nextRecoveryId := 1 }

/-- This `FailedNoEffect` trace reaches completion through `consumeSplit`,
    `reportAttempt`, `authoriseRecovery`, `consumeRecovery`, and `completeAttempt`. -/
theorem witness_failed_no_effect_recovery_reaches_completion :
    ∃ stFinal reqFinal,
      ExecStar witnessSplitInit stFinal ∧
      stFinal.requests 1 = some reqFinal ∧
      reqFinal.completed = true ∧
      reqFinal.effectHash = some 777 := by
  let req₀ : AllocationRequest :=
    { id := 1, appId := 1, executor := 20, responseClass := 7, parametersHash := 99,
      validUntil := 100, creator := 10, allocator := some 11, cancelled := false,
      withdrawn := false, superseded := false, consumed := false, completed := false,
      effectHash := none, splitMode := true, supportLive := true }
  let decl₀ : SplitDeclaration :=
    { executor := 20, codeHash := 555, configurationHash := 666, parametersHash := 99,
      latestAttemptId := 0, liveAttemptId := 0, latestReportId := 0,
      latestRecoveryId := 0, frozen := false, completed := false }
  let req₁ : AllocationRequest := { req₀ with consumed := true }
  let decl₁ : SplitDeclaration := { decl₀ with latestAttemptId := 1, liveAttemptId := 1 }
  let att₁ : AttemptRecord :=
    { id := 1, requestId := 1, recoveryId := 0, retired := false, completed := false, effectHash := none }
  let st₁ : ExecState :=
    { witnessSplitInit with
      requests := mapUpdate witnessSplitInit.requests 1 (some req₁)
      consumedMeaning := mapUpdate witnessSplitInit.consumedMeaning req₀.meaningKey (some 1)
      declarations := mapUpdate witnessSplitInit.declarations 1 (some decl₁)
      attempts := mapUpdate witnessSplitInit.attempts 1 (some att₁)
      nextAttemptId := 2 }
  have hs1 : ExecStep witnessSplitInit (.consumeSplit 1 7 99 20) st₁ :=
    ExecStep.consumeSplit (req := req₀) (decl := decl₀) (alloc := 11)
      rfl rfl rfl rfl (by decide) ⟨⟨rfl, rfl, rfl, by decide, rfl, rfl⟩, rfl⟩ rfl rfl rfl rfl rfl
  let st₂ : ExecState := applyAttemptReport st₁ 1 1 .failedNoEffect 501 20 decl₁ att₁
  have hs2 : ExecStep st₁ (.reportAttempt 1 1 .failedNoEffect 501 20) st₂ :=
    ExecStep.reportAttempt (st := st₁) (decl := decl₁) (att := att₁)
      (by simp only [st₁, mapUpdate, ↓reduceIte]) (by simp only [st₁, mapUpdate, ↓reduceIte])
      rfl rfl (by decide) (by decide) (by decide)
  let decl₂ : SplitDeclaration := { decl₁ with latestReportId := 1, frozen := false, liveAttemptId := 0 }
  let rep₁ : AttemptReport :=
    { id := 1, requestId := 1, attemptId := 1, kind := .failedNoEffect, receiptHash := 501, reporter := 20 }
  let rec₁ : RecoveryRecord := { id := 1, requestId := 1, expectedReportId := 1, actor := 30, used := false }
  let decl₃ : SplitDeclaration := { decl₂ with latestRecoveryId := 1 }
  let st₃ : ExecState :=
    { st₂ with
      declarations := mapUpdate st₂.declarations 1 (some decl₃)
      recoveries := mapUpdate st₂.recoveries 1 (some rec₁)
      recoveryByReport := mapUpdate st₂.recoveryByReport 1 (some 1)
      nextRecoveryId := 2 }
  have hreq₁ : st₁.requests 1 = some req₁ := by simp only [st₁, mapUpdate, ↓reduceIte]
  have hrep₁ : st₂.reports 1 = some rep₁ := by simp [st₂, applyAttemptReport, rep₁, st₁, witnessSplitInit, mapUpdate]
  have hs3 : ExecStep st₂ (.authoriseRecovery 1 1 30) st₃ :=
    ExecStep.authoriseRecovery (st := st₂) (req := req₁) (decl := decl₂) (rep := rep₁) (alloc := 11)
      hreq₁ rfl (by simp only [st₂, applyAttemptReport, mapUpdate]; rfl)
      hrep₁ rfl rfl rfl rfl rfl rfl rfl rfl (by decide) (by decide) rfl (by decide)
  let att₂ : AttemptRecord :=
    { id := 2, requestId := 1, recoveryId := 1, retired := false, completed := false, effectHash := none }
  let decl₄ : SplitDeclaration := { decl₃ with latestAttemptId := 2, liveAttemptId := 2 }
  let st₄ : ExecState :=
    { st₃ with
      declarations := mapUpdate st₃.declarations 1 (some decl₄)
      recoveries := mapUpdate st₃.recoveries 1 (some { rec₁ with used := true })
      attempts := mapUpdate st₃.attempts 2 (some att₂)
      nextAttemptId := 3 }
  have hs4 : ExecStep st₃ (.consumeRecovery 1 1 20) st₄ :=
    ExecStep.consumeRecovery (st := st₃) (req := req₁) (decl := decl₃) (rec := rec₁) (rep := rep₁)
      hreq₁ rfl ⟨rfl, rfl, rfl, by decide, rfl, rfl⟩ rfl
      (by simp only [st₃, mapUpdate, ↓reduceIte]) (by simp only [st₃, mapUpdate, ↓reduceIte]) hrep₁
      rfl rfl rfl rfl rfl rfl rfl rfl (by decide)
  let reqFinal : AllocationRequest := { req₁ with completed := true, effectHash := some 777 }
  let st₅ : ExecState :=
    { st₄ with
      requests := mapUpdate st₄.requests 1 (some reqFinal)
      declarations := mapUpdate st₄.declarations 1 (some { decl₄ with completed := true, liveAttemptId := 0 })
      attempts := mapUpdate st₄.attempts 2 (some { att₂ with completed := true, effectHash := some 777 }) }
  have hs5 : ExecStep st₄ (.completeAttempt 1 2 777 20) st₅ :=
    ExecStep.completeAttempt (st := st₄) (req := req₁) (decl := decl₄) (att := att₂)
      hreq₁ rfl ⟨rfl, rfl, rfl, by decide, rfl, rfl⟩ rfl
      (by simp only [st₄, mapUpdate, ↓reduceIte]) (by simp only [st₄, mapUpdate, ↓reduceIte])
      rfl rfl rfl rfl rfl rfl (by decide)
  exact ⟨st₅, reqFinal,
    .tail (.tail (.tail (.tail (.tail (.refl _) hs1) hs2) hs3) hs4) hs5,
    by simp [st₅, mapUpdate], rfl, rfl⟩

/-- At `now = validUntil = 100`, split consumption is blocked. -/
theorem witness_exact_expiry_blocks_consume :
    let stExpired := { witnessSplitInit with now := 100 }
    ∀ st', ¬ ExecStep stExpired (.consumeSplit 1 7 99 20) st' := by
  intro stExpired st' hstep
  exact (consume_impossible_at_or_after_expiry (st := stExpired) (req := _) rfl (Nat.le_refl 100)).2 hstep

end AVAFormal.Axiom5
