/-!
# Hierarchical Delegation Invariants (`AVAHierarchicalDelegation.sol`)

Machine-checked Lean 4 formalization of bounded hierarchical sub-delegation in AVA Protocol
(`AX7.2`, `BND-3`), modeling `src/extensions/delegation/AVAHierarchicalDelegation.sol`:

- `MAX_DELEGATION_DEPTH = 4`
- `MandateInput`, `Mandate`, `StoredMandate`
- `grantRootMandate`, `grantSubMandate`, `consumeExecution` / `consumeSignedExecution`
  (`_validateL2Preconditions` + `_finalizeL2Consumption`), `revokeMandate` / `renounceMandate`,
  `freezeMandate`, `bumpPrincipalEpoch`
- `getMandateChain`, `isMandateActive`, `_isChainActive`

Lean checks the model theorems. `AVAFormal/AxiomAudit.lean` records their axiom dependencies.
-/

namespace AVAFormal.HierarchicalDelegation

/-- Maximum sub-delegation depth (`AVAHierarchicalDelegation.MAX_DELEGATION_DEPTH`). -/
def MAX_DELEGATION_DEPTH : Nat := 4

/-- Parameters supplied when granting a root or child mandate
    (`AVAHierarchicalDelegation.MandateInput`). -/
structure MandateInput where
  appId : Nat
  workflowKey : Nat
  principalSubjectId : Nat
  delegate : Nat
  scopeHash : Nat
  exactCallHash : Nat
  validAfter : Nat
  validUntil : Nat
  maxUses : Nat
  allowOffchainReceipts : Bool
  allowSubDelegation : Bool
  maxSubDelegationDepth : Nat
  deriving DecidableEq, Repr

/-- Mandate record including the root lineage and the local grant terms. Corresponds to
    `AVAHierarchicalDelegation.Mandate`, assembled from `StoredMandate` and its root record. -/
structure Mandate where
  id : Nat
  parentMandateId : Nat
  rootMandateId : Nat
  appId : Nat
  workflowKey : Nat
  principalSubjectId : Nat
  scopeHash : Nat
  exactCallHash : Nat
  rootPrincipalAccount : Nat
  granter : Nat
  delegate : Nat
  principalEpoch : Nat
  validAfter : Nat
  validUntil : Nat
  maxUses : Nat
  usedCount : Nat
  depth : Nat
  maxSubDelegationDepth : Nat
  allowSubDelegation : Bool
  allowOffchainReceipts : Bool
  revoked : Bool
  frozen : Bool
  deriving DecidableEq, Repr

/-- Modelled delegation state with an append-only log of the mandate used for each L2
    execution. The log is used to count executions per subtree. -/
structure DelegationState where
  now : Nat
  mandates : Nat → Option Mandate
  principalEpoch : Nat → Nat
  nextMandateId : Nat
  executionLog : List Nat

/-- Initial model state with no mandates or executions and `nextMandateId = 1`. -/
def emptyState : DelegationState :=
  { now := 0
    mandates := fun _ => none
    principalEpoch := fun _ => 0
    nextMandateId := 1
    executionLog := [] }

/-- Update a functional map at a single `Nat` key. -/
def natUpdate {α : Type} (f : Nat → α) (k : Nat) (v : α) : Nat → α :=
  fun x => if x = k then v else f x

/-- Walk from the starting mandate toward the root, following parent IDs within
    the supplied budget. See `AVAHierarchicalDelegation.getMandateChain`. -/
def chainIdsAux (mandates : Nat → Option Mandate) : Nat → Nat → List Nat
  | 0, _ => []
  | fuel + 1, currId =>
      match mandates currId with
      | none => []
      | some m =>
          if m.parentMandateId = 0 then [currId]
          else currId :: chainIdsAux mandates fuel m.parentMandateId

/-- Up to `MAX_DELEGATION_DEPTH + 1` mandate IDs from `mId` toward the root. -/
def chainIds (st : DelegationState) (mId : Nat) : List Nat :=
  chainIdsAux st.mandates (MAX_DELEGATION_DEPTH + 1) mId

/-- Count recorded L2 executions whose mandate chain includes `mId`. -/
def subtreeExecutionCount (st : DelegationState) (mId : Nat) : Nat :=
  (st.executionLog.filter (fun leafId => decide (mId ∈ chainIds st leafId))).length

/-- Check validity, revocation, freeze and mandate mode along a bounded ancestor chain.
    For L2, check each mandate's remaining quota. At the root, compare its recorded epoch with
    the principal's current epoch. See `AVAHierarchicalDelegation._isChainActive`. -/
def checkChainActive (st : DelegationState) (offchain : Bool) : Nat → Nat → Bool
  | 0, _ => false
  | fuel + 1, currId =>
      match st.mandates currId with
      | none => false
      | some node =>
          if node.revoked || node.frozen || (node.allowOffchainReceipts != offchain) ||
             decide (st.now < node.validAfter) || decide (node.validUntil ≤ st.now) then
            false
          else if !offchain && decide (node.maxUses ≤ node.usedCount) then
            false
          else if node.parentMandateId == 0 then
            (node.depth == 0) &&
            (node.principalEpoch == st.principalEpoch node.rootPrincipalAccount)
          else
            checkChainActive st offchain fuel node.parentMandateId

/-- Check whether the starting mandate and its ancestor chain are active. -/
def isChainActive (st : DelegationState) (startId : Nat) : Bool :=
  match st.mandates startId with
  | none => false
  | some first =>
      checkChainActive st first.allowOffchainReceipts (MAX_DELEGATION_DEPTH + 1) startId

/-- Reject a proposed delegate who already appears as a delegate or granter on the
    ancestor chain. In `AVAHierarchicalDelegation`, this is enforced by
    `_isAncestorGranter` together with `input.delegate == msg.sender` (not via `_isChainActive`). -/
def delegateUnusedOnChain (st : DelegationState) (forbid : Nat) : Nat → Nat → Bool
  | 0, _ => false
  | fuel + 1, currId =>
      match st.mandates currId with
      | none => false
      | some node =>
          if forbid == node.delegate || forbid == node.granter then false
          else if node.parentMandateId == 0 then true
          else delegateUnusedOnChain st forbid fuel node.parentMandateId

/-- Increment `usedCount` on every mandate along `leafId`'s ancestor chain
    (`AVAHierarchicalDelegation._finalizeL2Consumption`). -/
def bumpChainUsedCount (st : DelegationState) (leafId : Nat) : Nat → Option Mandate :=
  let chain := chainIds st leafId
  fun id =>
    match st.mandates id with
    | none => none
    | some m => if id ∈ chain then some { m with usedCount := m.usedCount + 1 } else some m

/-- `AncestorOf st a d` includes a stored mandate as its own ancestor and follows
    the parent chain of a stored descendant `d`. -/
inductive AncestorOf (st : DelegationState) : Nat → Nat → Prop where
  | refl {id : Nat} {m : Mandate} :
      st.mandates id = some m →
      AncestorOf st id id
  | step {a d : Nat} {m : Mandate} :
      st.mandates d = some m →
      m.parentMandateId ≠ 0 →
      AncestorOf st a m.parentMandateId →
      AncestorOf st a d

/-- Protocol actions modeled from `AVAHierarchicalDelegation.sol`. -/
inductive DelegAction where
  | advanceTime (dt : Nat)
  | createRootMandate (granter : Nat) (input : MandateInput)
  | subDelegate (caller parentId : Nat) (input : MandateInput)
  | executeDelegated (mandateId callHash : Nat)
  | revokeMandate (mandateId : Nat)
  | freezeMandate (mandateId : Nat)
  | bumpPrincipalEpoch (principal : Nat)
  deriving DecidableEq, Repr

/-- Modelled single-step relation for hierarchical delegation. -/
inductive DelegStep : DelegationState → DelegAction → DelegationState → Prop where
  | advanceTime {st : DelegationState} {dt : Nat} :
      DelegStep st (.advanceTime dt) { st with now := st.now + dt }
  | createRootMandate {st : DelegationState} {granter : Nat} {input : MandateInput} :
      1 ≤ st.nextMandateId →
      input.delegate ≠ granter →
      st.now < input.validUntil →
      input.validAfter < input.validUntil →
      (if input.allowSubDelegation then
        0 < input.maxSubDelegationDepth ∧ input.maxSubDelegationDepth ≤ MAX_DELEGATION_DEPTH
       else input.maxSubDelegationDepth = 0) →
      (if input.allowOffchainReceipts then
        input.maxUses = 0 ∧ input.exactCallHash = 0
       else 0 < input.maxUses) →
      DelegStep st (.createRootMandate granter input)
        { st with
          mandates := natUpdate st.mandates st.nextMandateId
            (some { id := st.nextMandateId
                    parentMandateId := 0
                    rootMandateId := st.nextMandateId
                    appId := input.appId
                    workflowKey := input.workflowKey
                    principalSubjectId := input.principalSubjectId
                    scopeHash := input.scopeHash
                    exactCallHash := input.exactCallHash
                    rootPrincipalAccount := granter
                    granter := granter
                    delegate := input.delegate
                    principalEpoch := st.principalEpoch granter
                    validAfter := input.validAfter
                    validUntil := input.validUntil
                    maxUses := input.maxUses
                    usedCount := 0
                    depth := 0
                    maxSubDelegationDepth := input.maxSubDelegationDepth
                    allowSubDelegation := input.allowSubDelegation
                    allowOffchainReceipts := input.allowOffchainReceipts
                    revoked := false
                    frozen := false })
          nextMandateId := st.nextMandateId + 1 }
  | subDelegate {st : DelegationState} {caller parentId : Nat} {input : MandateInput}
      {parent : Mandate} :
      parentId ≠ 0 →
      st.mandates parentId = some parent →
      caller = parent.delegate →
      parent.allowSubDelegation = true →
      0 < parent.maxSubDelegationDepth →
      input.maxSubDelegationDepth < parent.maxSubDelegationDepth →
      input.appId = parent.appId →
      input.principalSubjectId = parent.principalSubjectId →
      (parent.workflowKey ≠ 0 → input.workflowKey = parent.workflowKey) →
      (parent.scopeHash ≠ 0 → input.scopeHash = parent.scopeHash) →
      (parent.exactCallHash ≠ 0 → input.exactCallHash = parent.exactCallHash) →
      (parent.allowOffchainReceipts = false → input.allowOffchainReceipts = false) →
      parent.validAfter ≤ input.validAfter →
      input.validUntil ≤ parent.validUntil →
      parent.depth + 1 ≤ MAX_DELEGATION_DEPTH →
      (input.allowOffchainReceipts = false →
        parent.usedCount < parent.maxUses ∧ input.maxUses ≤ parent.maxUses - parent.usedCount) →
      input.delegate ≠ parent.rootPrincipalAccount →
      input.delegate ≠ caller →
      st.now < input.validUntil →
      input.validAfter < input.validUntil →
      (if input.allowSubDelegation then
        0 < input.maxSubDelegationDepth ∧
        (parent.depth + 1) + input.maxSubDelegationDepth ≤ MAX_DELEGATION_DEPTH
       else input.maxSubDelegationDepth = 0) →
      (if input.allowOffchainReceipts then
        input.maxUses = 0 ∧ input.exactCallHash = 0
       else 0 < input.maxUses) →
      isChainActive st parentId = true →
      delegateUnusedOnChain st input.delegate (MAX_DELEGATION_DEPTH + 1) parentId = true →
      DelegStep st (.subDelegate caller parentId input)
        { st with
          mandates := natUpdate st.mandates st.nextMandateId
            (some { id := st.nextMandateId
                    parentMandateId := parentId
                    rootMandateId := parent.rootMandateId
                    appId := parent.appId
                    workflowKey := input.workflowKey
                    principalSubjectId := parent.principalSubjectId
                    scopeHash := input.scopeHash
                    exactCallHash := input.exactCallHash
                    rootPrincipalAccount := parent.rootPrincipalAccount
                    granter := caller
                    delegate := input.delegate
                    principalEpoch := parent.principalEpoch
                    validAfter := input.validAfter
                    validUntil := input.validUntil
                    maxUses := input.maxUses
                    usedCount := 0
                    depth := parent.depth + 1
                    maxSubDelegationDepth := input.maxSubDelegationDepth
                    allowSubDelegation := input.allowSubDelegation
                    allowOffchainReceipts := input.allowOffchainReceipts
                    revoked := false
                    frozen := false })
          nextMandateId := st.nextMandateId + 1 }
  | executeDelegated {st : DelegationState} {mandateId callHash : Nat} {leaf : Mandate} :
      st.mandates mandateId = some leaf →
      leaf.allowOffchainReceipts = false →
      isChainActive st mandateId = true →
      (leaf.exactCallHash ≠ 0 → callHash = leaf.exactCallHash) →
      DelegStep st (.executeDelegated mandateId callHash)
        { st with
          mandates := bumpChainUsedCount st mandateId
          executionLog := st.executionLog ++ [mandateId] }
  | revokeMandate {st : DelegationState} {mandateId : Nat} {m : Mandate} :
      st.mandates mandateId = some m →
      m.revoked = false →
      DelegStep st (.revokeMandate mandateId)
        { st with mandates := natUpdate st.mandates mandateId (some { m with revoked := true }) }
  | freezeMandate {st : DelegationState} {mandateId : Nat} {m : Mandate} :
      st.mandates mandateId = some m →
      m.frozen = false →
      DelegStep st (.freezeMandate mandateId)
        { st with mandates := natUpdate st.mandates mandateId (some { m with frozen := true }) }
  | bumpPrincipalEpoch {st : DelegationState} {principal : Nat} :
      DelegStep st (.bumpPrincipalEpoch principal)
        { st with
          principalEpoch := natUpdate st.principalEpoch principal (st.principalEpoch principal + 1) }

/-- Multi-step reflexive-transitive closure of `DelegStep`. -/
inductive DelegTrace : DelegationState → DelegationState → Prop where
  | refl (st : DelegationState) : DelegTrace st st
  | tail {st₁ st₂ st₃ : DelegationState} {act : DelegAction} :
      DelegTrace st₁ st₂ → DelegStep st₂ act st₃ → DelegTrace st₁ st₃

/-- State invariant for traces of the delegation model. -/
structure WellFormed (st : DelegationState) : Prop where
  nextId_pos : 1 ≤ st.nextMandateId
  ids_bounded : ∀ id m, st.mandates id = some m →
    1 ≤ id ∧ id < st.nextMandateId ∧ m.id = id
  root_fields : ∀ id m, st.mandates id = some m → m.parentMandateId = 0 →
    m.depth = 0 ∧ m.rootMandateId = id ∧ m.maxSubDelegationDepth ≤ MAX_DELEGATION_DEPTH
  child_parent : ∀ id m, st.mandates id = some m → m.parentMandateId ≠ 0 →
    ∃ p, st.mandates m.parentMandateId = some p ∧
      m.parentMandateId < id ∧
      m.depth = p.depth + 1 ∧
      m.depth ≤ MAX_DELEGATION_DEPTH ∧
      m.maxSubDelegationDepth < p.maxSubDelegationDepth ∧
      m.rootMandateId = p.rootMandateId ∧
      m.rootPrincipalAccount = p.rootPrincipalAccount ∧
      m.principalSubjectId = p.principalSubjectId ∧
      m.principalEpoch = p.principalEpoch ∧
      m.appId = p.appId ∧
      p.validAfter ≤ m.validAfter ∧
      m.validUntil ≤ p.validUntil ∧
      (p.workflowKey ≠ 0 → m.workflowKey = p.workflowKey) ∧
      (p.scopeHash ≠ 0 → m.scopeHash = p.scopeHash) ∧
      (p.exactCallHash ≠ 0 → m.exactCallHash = p.exactCallHash) ∧
      (p.allowOffchainReceipts = false → m.allowOffchainReceipts = false) ∧
      (0 < p.maxUses → m.maxUses ≤ p.maxUses)
  depth_bound : ∀ id m, st.mandates id = some m → m.depth ≤ MAX_DELEGATION_DEPTH
  l1_zero_uses : ∀ id m, st.mandates id = some m →
    m.allowOffchainReceipts = true → m.maxUses = 0
  l2_pos_uses : ∀ id m, st.mandates id = some m →
    m.allowOffchainReceipts = false → 0 < m.maxUses
  quota_bound : ∀ id m, st.mandates id = some m →
    m.allowOffchainReceipts = false → m.usedCount ≤ m.maxUses
  exec_log_accounting : ∀ id m, st.mandates id = some m →
    m.allowOffchainReceipts = false →
    subtreeExecutionCount st id = m.usedCount
  exec_log_valid : ∀ leafId, leafId ∈ st.executionLog →
    ∃ leaf, st.mandates leafId = some leaf ∧ leaf.allowOffchainReceipts = false
  epoch_monotone : ∀ id m, st.mandates id = some m →
    m.principalEpoch ≤ st.principalEpoch m.rootPrincipalAccount

/-! ### Internal Structural Helpers -/

private theorem emptyState_wellFormed : WellFormed emptyState :=
  { nextId_pos := Nat.le_refl 1
    ids_bounded := fun _ _ h => by cases h
    root_fields := fun _ _ h _ => by cases h
    child_parent := fun _ _ h _ => by cases h
    depth_bound := fun _ _ h => by cases h
    l1_zero_uses := fun _ _ h _ => by cases h
    l2_pos_uses := fun _ _ h _ => by cases h
    quota_bound := fun _ _ h _ => by cases h
    exec_log_accounting := fun _ _ h _ => by cases h
    exec_log_valid := fun _ h => by cases h
    epoch_monotone := fun _ _ h => by cases h }

private theorem parentMandateId_eq_zero_iff_depth_zero
    {st : DelegationState} (wf : WellFormed st) {id : Nat} {m : Mandate}
    (hm : st.mandates id = some m) :
    m.parentMandateId = 0 ↔ m.depth = 0 := by
  constructor
  · intro h0; exact (wf.root_fields id m hm h0).1
  · intro hd0
    if h : m.parentMandateId = 0 then
      exact h
    else
      rcases wf.child_parent id m hm h with ⟨_, _, _, hdp, _⟩; omega

private theorem chainIdsAux_eq_of_parent_eq
    {st₁ st₂ : DelegationState}
    (hpres : ∀ id m, st₁.mandates id = some m →
      ∃ m', st₂.mandates id = some m' ∧ m'.parentMandateId = m.parentMandateId) :
    ∀ (fuel id : Nat),
      (∃ m, st₁.mandates id = some m) →
      (∀ x mx, st₁.mandates x = some mx → mx.parentMandateId ≠ 0 →
        ∃ p, st₁.mandates mx.parentMandateId = some p) →
      chainIdsAux st₂.mandates fuel id = chainIdsAux st₁.mandates fuel id := by
  intro fuel
  induction fuel with
  | zero => intro _ _ _; rfl
  | succ f ih =>
      intro id ⟨m, hm⟩ hclosed
      rcases hpres id m hm with ⟨m', hm', hpar⟩
      simp only [chainIdsAux, hm, hm', hpar]
      split
      · rfl
      · next hne => rw [ih m.parentMandateId (hclosed id m hm hne) hclosed]

private theorem chainIds_eq_of_parent_eq
    {st₁ st₂ : DelegationState} (wf : WellFormed st₁)
    (hpres : ∀ id m, st₁.mandates id = some m →
      ∃ m', st₂.mandates id = some m' ∧ m'.parentMandateId = m.parentMandateId)
    {id : Nat} {m : Mandate} (hm : st₁.mandates id = some m) :
    chainIds st₂ id = chainIds st₁ id :=
  chainIdsAux_eq_of_parent_eq hpres (MAX_DELEGATION_DEPTH + 1) id ⟨m, hm⟩
    (fun x mx hmx hne => let ⟨p, hp, _⟩ := wf.child_parent x mx hmx hne; ⟨p, hp⟩)

private theorem filter_chainIds_eq_of_parent_eq
    {st₁ st₂ : DelegationState} (wf : WellFormed st₁)
    (hpres : ∀ id m, st₁.mandates id = some m →
      ∃ m', st₂.mandates id = some m' ∧ m'.parentMandateId = m.parentMandateId)
    (id : Nat) :
    st₁.executionLog.filter (fun x => decide (id ∈ chainIds st₂ x)) =
    st₁.executionLog.filter (fun x => decide (id ∈ chainIds st₁ x)) := by
  refine List.filter_congr fun x hx => ?_
  rcases wf.exec_log_valid x hx with ⟨mx, hmx, _⟩
  rw [chainIds_eq_of_parent_eq wf hpres hmx]

private theorem chainIdsAux_props
    {st : DelegationState} (wf : WellFormed st) :
    ∀ (d : Nat) (id : Nat) (m : Mandate) (fuel : Nat),
      st.mandates id = some m →
      m.depth = d →
      d + 1 ≤ fuel →
      let c := chainIdsAux st.mandates fuel id
      c.length = d + 1 ∧
      c.Pairwise (· > ·) ∧
      (∀ x ∈ c, x ≤ id) ∧
      c.getLast? = some m.rootMandateId ∧
      (∀ a, a ∈ c ↔ AncestorOf st a id) := by
  intro d
  induction d with
  | zero =>
      intro id m fuel hm hdepth hfuel
      cases fuel with
      | zero => omega
      | succ f =>
          have hpar0 : m.parentMandateId = 0 :=
            (parentMandateId_eq_zero_iff_depth_zero wf hm).mpr hdepth
          have hroot := (wf.root_fields id m hm hpar0).2.1
          simp only [chainIdsAux, hm, hpar0, ↓reduceIte]
          refine ⟨rfl, List.pairwise_singleton _ _, ?_, by simp [hroot], ?_⟩
          · intro x hx; simp only [List.mem_singleton] at hx; omega
          · intro a
            constructor
            · intro ha; simp only [List.mem_singleton] at ha; subst ha; exact AncestorOf.refl hm
            · intro hanc
              cases hanc with
              | refl => simp
              | step hm' hne _ =>
                  rw [hm] at hm'; injection hm' with heq; subst heq
                  exact absurd hpar0 hne
  | succ k ih =>
      intro id m fuel hm hdepth hfuel
      cases fuel with
      | zero => omega
      | succ f =>
          have hparNe : m.parentMandateId ≠ 0 := by
            intro h0; have := (parentMandateId_eq_zero_iff_depth_zero wf hm).mp h0; omega
          rcases wf.child_parent id m hm hparNe with
            ⟨p, hp, hlt, hdp, _, _, hrootEq, _⟩
          rcases ih m.parentMandateId p f hp (by omega) (by omega) with
            ⟨hlen, hpair, hle, hlast, hiff⟩
          simp only [chainIdsAux, hm, hparNe, ↓reduceIte]
          have htlNe : chainIdsAux st.mandates f m.parentMandateId ≠ [] := by
            intro hnil; rw [hnil] at hlen; cases hlen
          refine ⟨by simp [hlen], ?_, ?_, ?_, ?_⟩
          · refine List.pairwise_cons.mpr ⟨fun x hx => ?_, hpair⟩
            have := hle x hx; omega
          · intro x hx
            rcases List.mem_cons.mp hx with rfl | hxtl
            · exact Nat.le_refl x
            · exact Nat.le_trans (hle x hxtl) (Nat.le_of_lt hlt)
          · rw [List.getLast?_cons_of_ne_nil htlNe, hlast, hrootEq]
          · intro a
            constructor
            · intro ha
              rcases List.mem_cons.mp ha with rfl | hatl
              · exact AncestorOf.refl hm
              · exact AncestorOf.step hm hparNe ((hiff a).mp hatl)
            · intro hanc
              cases hanc with
              | refl => exact List.mem_cons_self
              | step hm' _ hsub =>
                  rw [hm] at hm'; injection hm' with heq; subst heq
                  exact List.mem_cons_of_mem _ ((hiff a).mpr hsub)

private theorem checkChainActive_mem_valid
    {st : DelegationState} {offchain : Bool} :
    ∀ (fuel id : Nat),
      checkChainActive st offchain fuel id = true →
      ∀ a ∈ chainIdsAux st.mandates fuel id,
        ∃ ma, st.mandates a = some ma ∧
          ma.revoked = false ∧
          ma.frozen = false ∧
          ma.allowOffchainReceipts = offchain ∧
          ma.validAfter ≤ st.now ∧
          st.now < ma.validUntil ∧
          (offchain = false → ma.usedCount < ma.maxUses) ∧
          (ma.parentMandateId = 0 →
            ma.depth = 0 ∧ ma.principalEpoch = st.principalEpoch ma.rootPrincipalAccount) := by
  intro fuel
  induction fuel with
  | zero => intro id h; simp [checkChainActive] at h
  | succ f ih =>
      intro id hact a ha
      simp only [checkChainActive] at hact
      simp only [chainIdsAux] at ha
      cases hm : st.mandates id with
      | none => simp [hm] at hact
      | some node =>
          simp only [hm] at hact ha
          split at hact
          · cases hact
          · rename_i hnotbad
            split at hact
            · cases hact
            · rename_i hnotused
              have hrev : node.revoked = false := by
                cases hr : node.revoked <;> simp [hr] at hnotbad ⊢
              have hfrz : node.frozen = false := by
                cases hf : node.frozen <;> simp [hrev, hf] at hnotbad ⊢
              have hoff : node.allowOffchainReceipts = offchain := by
                cases ho : node.allowOffchainReceipts <;> cases offchain <;>
                  simp [hrev, hfrz, ho] at hnotbad ⊢
              have hwin : node.validAfter ≤ st.now ∧ st.now < node.validUntil := by
                simp only [hrev, hfrz, hoff, bne_self_eq_false, Bool.false_or, Bool.or_eq_true,
                  decide_eq_true_eq, not_or] at hnotbad
                omega
              have hquota : offchain = false → node.usedCount < node.maxUses := by
                intro hof; subst hof
                simp only [Bool.not_false, Bool.true_and, decide_eq_true_eq] at hnotused
                omega
              if hpar0 : node.parentMandateId = 0 then
                simp only [hpar0, ↓reduceIte, List.mem_singleton] at ha
                subst ha
                simp only [hpar0, beq_self_eq_true, ↓reduceIte, Bool.and_eq_true,
                  beq_iff_eq] at hact
                exact ⟨node, hm, hrev, hfrz, hoff, hwin.1, hwin.2, hquota, fun _ => hact⟩
              else
                have hparBeq : (node.parentMandateId == 0) = false := beq_false_of_ne hpar0
                simp only [hparBeq, Bool.false_eq_true, ↓reduceIte] at hact
                simp only [hpar0, ↓reduceIte, List.mem_cons] at ha
                rcases ha with rfl | hatl
                · exact ⟨node, hm, hrev, hfrz, hoff, hwin.1, hwin.2, hquota,
                    fun h => absurd h hpar0⟩
                · exact ih node.parentMandateId hact a hatl

private theorem root_is_ancestor
    {st : DelegationState} (wf : WellFormed st) :
    ∀ (d : Nat) (id : Nat) (m : Mandate),
      st.mandates id = some m →
      m.depth = d →
      AncestorOf st m.rootMandateId id ∧
      ∃ r, st.mandates m.rootMandateId = some r ∧
        r.parentMandateId = 0 ∧
        r.rootPrincipalAccount = m.rootPrincipalAccount ∧
        r.principalEpoch = m.principalEpoch := by
  intro d
  induction d with
  | zero =>
      intro id m hm hd
      have hpar0 : m.parentMandateId = 0 :=
        (parentMandateId_eq_zero_iff_depth_zero wf hm).mpr hd
      rw [(wf.root_fields id m hm hpar0).2.1]
      exact ⟨AncestorOf.refl hm, m, hm, hpar0, rfl, rfl⟩
  | succ k ih =>
      intro id m hm hd
      have hparNe : m.parentMandateId ≠ 0 := by
        intro h0; have := (parentMandateId_eq_zero_iff_depth_zero wf hm).mp h0; omega
      rcases wf.child_parent id m hm hparNe with
        ⟨p, hp, _, hdp, _, _, hrootEq, hrootAccEq, _, hEpochEq, _⟩
      rcases ih m.parentMandateId p hp (by omega) with ⟨hanc, r, hr, hr0, hrAcc, hrEp⟩
      rw [hrootEq]
      exact ⟨AncestorOf.step hm hparNe hanc, r, hr, hr0,
        hrAcc.trans hrootAccEq.symm, hrEp.trans hEpochEq.symm⟩

private theorem inactive_chain_blocks_actions
    {st : DelegationState} {d : Nat} (hnotAct : isChainActive st d = false) :
    isChainActive st d = false ∧
    (∀ callHash st', ¬ DelegStep st (.executeDelegated d callHash) st') ∧
    (∀ caller input st', ¬ DelegStep st (.subDelegate caller d input) st') := by
  refine ⟨hnotAct, ?_, ?_⟩
  · intro _ _ hstep
    cases hstep with
    | executeDelegated _ _ hact _ => rw [hnotAct] at hact; cases hact
  · intro _ _ _ hstep
    cases hstep with
    | subDelegate _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hact _ =>
        rw [hnotAct] at hact; cases hact

/-! ### 1. Inductive Well-Formedness Preservation -/

private theorem wellFormed_of_flag_update
    {st : DelegationState} (wf : WellFormed st) {targetId : Nat} {m0 : Mandate}
    (hm0 : st.mandates targetId = some m0) (rev frz : Bool) :
    WellFormed { st with
      mandates := natUpdate st.mandates targetId (some { m0 with revoked := rev, frozen := frz }) } := by
  let m1 : Mandate := { m0 with revoked := rev, frozen := frz }
  let st' : DelegationState := { st with mandates := natUpdate st.mandates targetId (some m1) }
  have hpres : ∀ id m, st.mandates id = some m →
      ∃ m', st'.mandates id = some m' ∧ m'.parentMandateId = m.parentMandateId := by
    intro id m hm
    if heq : id = targetId then
      subst heq; rw [hm0] at hm; injection hm with hm; subst hm
      exact ⟨m1, by simp [st', natUpdate], rfl⟩
    else
      exact ⟨m, by simp [st', natUpdate, heq, hm], rfl⟩
  refine
    { nextId_pos := wf.nextId_pos
      ids_bounded := fun id m hm => by
        simp only [natUpdate] at hm; split at hm
        · next heq => subst heq; injection hm with hm; subst hm; exact wf.ids_bounded id m0 hm0
        · exact wf.ids_bounded id m hm
      root_fields := fun id m hm h0 => by
        simp only [natUpdate] at hm; split at hm
        · next heq => subst heq; injection hm with hm; subst hm; exact wf.root_fields id m0 hm0 h0
        · exact wf.root_fields id m hm h0
      child_parent := fun id m hm hne => by
        simp only [natUpdate] at hm; split at hm
        · next heq =>
            subst heq; injection hm with hm; subst hm
            rcases wf.child_parent id m0 hm0 hne with ⟨p, hp, hlt, hrest⟩
            exact ⟨p, by simp [natUpdate, Nat.ne_of_lt hlt, hp], hlt, hrest⟩
        · rcases wf.child_parent id m hm hne with ⟨p, hp, hrest⟩
          if hpEq : m.parentMandateId = targetId then
            rw [hpEq] at hp; rw [hm0] at hp; injection hp with hp; subst hp
            exact ⟨m1, by simp [natUpdate, hpEq, m1], hrest⟩
          else
            exact ⟨p, by simp [natUpdate, hpEq, hp], hrest⟩
      depth_bound := fun id m hm => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact wf.depth_bound targetId m0 hm0
        · exact wf.depth_bound id m hm
      l1_zero_uses := fun id m hm hl1 => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact wf.l1_zero_uses targetId m0 hm0 hl1
        · exact wf.l1_zero_uses id m hm hl1
      l2_pos_uses := fun id m hm hl2 => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact wf.l2_pos_uses targetId m0 hm0 hl2
        · exact wf.l2_pos_uses id m hm hl2
      quota_bound := fun id m hm hl2 => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact wf.quota_bound targetId m0 hm0 hl2
        · exact wf.quota_bound id m hm hl2
      exec_log_accounting := fun id m hm hl2 => by
        have hcongr := filter_chainIds_eq_of_parent_eq wf hpres id
        change (st.executionLog.filter (fun x => decide (id ∈ chainIds st' x))).length = m.usedCount
        rw [hcongr]
        simp only [natUpdate] at hm; split at hm
        · next heq =>
            subst heq; injection hm with hm; subst hm
            exact wf.exec_log_accounting id m0 hm0 hl2
        · exact wf.exec_log_accounting id m hm hl2
      exec_log_valid := fun x hx => by
        rcases wf.exec_log_valid x hx with ⟨mx, hmx, hl2⟩
        if heq : x = targetId then
          subst heq; rw [hm0] at hmx; injection hmx with hmx; subst hmx
          exact ⟨m1, by simp [natUpdate, m1], hl2⟩
        else
          exact ⟨mx, by simp [natUpdate, heq, hmx], hl2⟩
      epoch_monotone := fun id m hm => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact wf.epoch_monotone targetId m0 hm0
        · exact wf.epoch_monotone id m hm }

private theorem wellFormed_of_insert_fresh
    {st : DelegationState} (wf : WellFormed st) (mNew : Mandate)
    (hid : mNew.id = st.nextMandateId)
    (hused : mNew.usedCount = 0)
    (hdepth : mNew.depth ≤ MAX_DELEGATION_DEPTH)
    (hroot : mNew.parentMandateId = 0 →
      mNew.depth = 0 ∧ mNew.rootMandateId = st.nextMandateId ∧
      mNew.maxSubDelegationDepth ≤ MAX_DELEGATION_DEPTH)
    (hchild : mNew.parentMandateId ≠ 0 →
      ∃ p, st.mandates mNew.parentMandateId = some p ∧
        mNew.parentMandateId < st.nextMandateId ∧
        mNew.depth = p.depth + 1 ∧
        mNew.depth ≤ MAX_DELEGATION_DEPTH ∧
        mNew.maxSubDelegationDepth < p.maxSubDelegationDepth ∧
        mNew.rootMandateId = p.rootMandateId ∧
        mNew.rootPrincipalAccount = p.rootPrincipalAccount ∧
        mNew.principalSubjectId = p.principalSubjectId ∧
        mNew.principalEpoch = p.principalEpoch ∧
        mNew.appId = p.appId ∧
        p.validAfter ≤ mNew.validAfter ∧
        mNew.validUntil ≤ p.validUntil ∧
        (p.workflowKey ≠ 0 → mNew.workflowKey = p.workflowKey) ∧
        (p.scopeHash ≠ 0 → mNew.scopeHash = p.scopeHash) ∧
        (p.exactCallHash ≠ 0 → mNew.exactCallHash = p.exactCallHash) ∧
        (p.allowOffchainReceipts = false → mNew.allowOffchainReceipts = false) ∧
        (0 < p.maxUses → mNew.maxUses ≤ p.maxUses))
    (hl1 : mNew.allowOffchainReceipts = true → mNew.maxUses = 0)
    (hl2 : mNew.allowOffchainReceipts = false → 0 < mNew.maxUses)
    (hepoch : mNew.principalEpoch ≤ st.principalEpoch mNew.rootPrincipalAccount) :
    WellFormed { st with
      mandates := natUpdate st.mandates st.nextMandateId (some mNew)
      nextMandateId := st.nextMandateId + 1 } := by
  let st' : DelegationState :=
    { st with
      mandates := natUpdate st.mandates st.nextMandateId (some mNew)
      nextMandateId := st.nextMandateId + 1 }
  have hpres : ∀ id m, st.mandates id = some m →
      ∃ m', st'.mandates id = some m' ∧ m'.parentMandateId = m.parentMandateId := by
    intro id m hm
    exact ⟨m, by simp [st', natUpdate, Nat.ne_of_lt (wf.ids_bounded id m hm).2.1, hm], rfl⟩
  refine
    { nextId_pos := Nat.le_trans wf.nextId_pos (Nat.le_succ _)
      ids_bounded := fun id m hm => by
        simp only [natUpdate] at hm; split at hm
        · next heq =>
            subst heq; injection hm with hm; subst hm
            exact ⟨wf.nextId_pos, Nat.lt_succ_self _, hid⟩
        · have hb := wf.ids_bounded id m hm
          exact ⟨hb.1, Nat.lt_succ_of_lt hb.2.1, hb.2.2⟩
      root_fields := fun id m hm hpar0 => by
        simp only [natUpdate] at hm; split at hm
        · next heq => subst heq; injection hm with hm; subst hm; exact hroot hpar0
        · exact wf.root_fields id m hm hpar0
      child_parent := fun id m hm hparNe => by
        simp only [natUpdate] at hm; split at hm
        · next heq =>
            subst heq; injection hm with hm; subst hm
            rcases hchild hparNe with ⟨p, hp, hlt, hrest⟩
            exact ⟨p, by simp [natUpdate, Nat.ne_of_lt hlt, hp], hlt, hrest⟩
        · rcases wf.child_parent id m hm hparNe with ⟨p, hp, hrest⟩
          exact ⟨p, by simp [natUpdate, Nat.ne_of_lt (wf.ids_bounded _ p hp).2.1, hp], hrest⟩
      depth_bound := fun id m hm => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact hdepth
        · exact wf.depth_bound id m hm
      l1_zero_uses := fun id m hm h => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact hl1 h
        · exact wf.l1_zero_uses id m hm h
      l2_pos_uses := fun id m hm h => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact hl2 h
        · exact wf.l2_pos_uses id m hm h
      quota_bound := fun id m hm h => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; rw [hused]; exact Nat.zero_le _
        · exact wf.quota_bound id m hm h
      exec_log_accounting := fun id m hm h => by
        simp only [natUpdate] at hm; split at hm
        · next heq =>
            subst heq; injection hm with hm; subst hm
            have hfilt : st.executionLog.filter
                (fun leafId => decide (st.nextMandateId ∈ chainIds st' leafId)) = [] := by
              refine List.filter_eq_nil_iff.mpr fun leafId hmem => ?_
              rcases wf.exec_log_valid leafId hmem with ⟨leaf, hleaf, _⟩
              rw [chainIds_eq_of_parent_eq wf hpres hleaf]
              have hprops := chainIdsAux_props wf leaf.depth leafId leaf
                (MAX_DELEGATION_DEPTH + 1) hleaf rfl
                (by have := wf.depth_bound leafId leaf hleaf; omega)
              have hleafLt := (wf.ids_bounded leafId leaf hleaf).2.1
              simp only [decide_eq_true_eq]
              intro hin; have := hprops.2.2.1 st.nextMandateId hin; omega
            simp [subtreeExecutionCount, st', hfilt, hused]
        · have hcongr := filter_chainIds_eq_of_parent_eq wf hpres id
          simpa [subtreeExecutionCount, st', hcongr] using wf.exec_log_accounting id m hm h
      exec_log_valid := fun leafId hmem => by
        rcases wf.exec_log_valid leafId hmem with ⟨leaf, hleaf, h⟩
        exact ⟨leaf, by simp [natUpdate, Nat.ne_of_lt (wf.ids_bounded leafId leaf hleaf).2.1, hleaf], h⟩
      epoch_monotone := fun id m hm => by
        simp only [natUpdate] at hm; split at hm
        · injection hm with hm; subst hm; exact hepoch
        · exact wf.epoch_monotone id m hm }

private theorem offchain_quota_bounds
    {allowOffchain : Bool} {maxUses exactCallHash : Nat}
    (hoff : if allowOffchain then maxUses = 0 ∧ exactCallHash = 0 else 0 < maxUses) :
    (allowOffchain = true → maxUses = 0) ∧ (allowOffchain = false → 0 < maxUses) := by
  cases allowOffchain
  · simp only [Bool.false_eq_true, ↓reduceIte] at hoff
    exact ⟨fun h => Bool.noConfusion h, fun _ => hoff⟩
  · simp only [↓reduceIte] at hoff
    exact ⟨fun _ => hoff.1, fun h => Bool.noConfusion h⟩

/-- Every valid `DelegStep` preserves `WellFormed`. -/
theorem delegStep_preserves_wellFormed
    {st st' : DelegationState} {act : DelegAction}
    (wf : WellFormed st) (hstep : DelegStep st act st') :
    WellFormed st' := by
  cases hstep with
  | advanceTime =>
      exact { wf with }
  | @createRootMandate granter input _ _ _ _ hsub hoff =>
      refine wellFormed_of_insert_fresh wf _ rfl rfl (Nat.zero_le _) ?_ ?_ ?_ ?_ (Nat.le_refl _)
      · intro _; refine ⟨rfl, rfl, ?_⟩
        split at hsub
        · exact hsub.2
        · rw [hsub]; exact Nat.zero_le _
      · intro hne; exact absurd rfl hne
      · exact (offchain_quota_bounds hoff).1
      · exact (offchain_quota_bounds hoff).2
  | @subDelegate caller parentId input parent hparNe hpar _ _ _ hmaxSubLt happ hsubj
      hwf hscope hexact hoffMono hva hvu hdepthLe hquota _ _ _ _ _ hoff _ _ =>
      have hparLt : parentId < st.nextMandateId := (wf.ids_bounded parentId parent hpar).2.1
      have hquotaNarrow : 0 < parent.maxUses → input.maxUses ≤ parent.maxUses := by
        intro hposMax
        have hpOff : parent.allowOffchainReceipts = false := by
          cases ho : parent.allowOffchainReceipts
          · rfl
          · have := wf.l1_zero_uses parentId parent hpar ho; omega
        have := (hquota (hoffMono hpOff)).2
        omega
      refine wellFormed_of_insert_fresh wf _ rfl rfl hdepthLe
        (fun h0 => absurd h0 hparNe) ?_ ?_ ?_ (wf.epoch_monotone parentId parent hpar)
      · intro _
        exact ⟨parent, hpar, hparLt, rfl, hdepthLe, hmaxSubLt, rfl, rfl, rfl, rfl, rfl,
          hva, hvu, hwf, hscope, hexact, hoffMono, hquotaNarrow⟩
      · exact (offchain_quota_bounds hoff).1
      · exact (offchain_quota_bounds hoff).2
  | @executeDelegated leafId callHash leaf hleaf hl2 hact _ =>
      let st' : DelegationState :=
        { st with
          mandates := bumpChainUsedCount st leafId
          executionLog := st.executionLog ++ [leafId] }
      have hlift : ∀ id m, st.mandates id = some m →
          ∃ m', st'.mandates id = some m' ∧
            m' = (if id ∈ chainIds st leafId then { m with usedCount := m.usedCount + 1 } else m) := by
        intro id m hm
        exact ⟨if id ∈ chainIds st leafId then { m with usedCount := m.usedCount + 1 } else m,
          by simp only [st', bumpChainUsedCount, hm]; split <;> rfl, rfl⟩
      have hpres : ∀ id m, st.mandates id = some m →
          ∃ m', st'.mandates id = some m' ∧ m'.parentMandateId = m.parentMandateId := by
        intro id m hm
        rcases hlift id m hm with ⟨m', hm', rfl⟩
        exact ⟨_, hm', by split <;> rfl⟩
      have hunpack : ∀ id m, st'.mandates id = some m →
          ∃ m₀, st.mandates id = some m₀ ∧
            m = (if id ∈ chainIds st leafId then { m₀ with usedCount := m₀.usedCount + 1 } else m₀) := by
        intro id m hm
        simp only [st', bumpChainUsedCount] at hm
        cases h0 : st.mandates id with
        | none => simp [h0] at hm
        | some m₀ =>
            simp only [h0] at hm
            split at hm <;> (rename_i hin; injection hm with heq; subst heq; exact ⟨m₀, rfl, by simp [hin]⟩)
      have hmemAct := checkChainActive_mem_valid (MAX_DELEGATION_DEPTH + 1) leafId
        (by simpa [isChainActive, hleaf, hl2] using hact)
      refine
        { nextId_pos := wf.nextId_pos
          ids_bounded := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split <;> exact wf.ids_bounded id m₀ hm₀
          root_fields := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split <;> exact wf.root_fields id m₀ hm₀
          child_parent := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split <;>
            · intro hparNe
              rcases wf.child_parent id m₀ hm₀ hparNe with ⟨p₀, hp₀, hrest⟩
              rcases hlift m₀.parentMandateId p₀ hp₀ with ⟨p', hp', rfl⟩
              exact ⟨_, hp', by split <;> exact hrest⟩
          depth_bound := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split <;> exact wf.depth_bound id m₀ hm₀
          l1_zero_uses := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split <;> exact wf.l1_zero_uses id m₀ hm₀
          l2_pos_uses := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split <;> exact wf.l2_pos_uses id m₀ hm₀
          quota_bound := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split
            · next hin =>
                intro _
                rcases hmemAct id hin with ⟨ma, hma, _, _, _, _, _, hlt, _⟩
                rw [hm₀] at hma; injection hma with heq; subst heq
                exact hlt rfl
            · exact wf.quota_bound id m₀ hm₀
          exec_log_accounting := fun id m hm hml2 => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            have hm₀l2 : m₀.allowOffchainReceipts = false := by
              split at hml2 <;> exact hml2
            have hprev := wf.exec_log_accounting id m₀ hm₀ hm₀l2
            have hcongr := filter_chainIds_eq_of_parent_eq wf hpres id
            have hleafChain := chainIds_eq_of_parent_eq wf hpres hleaf
            unfold subtreeExecutionCount at hprev ⊢
            change ((st.executionLog ++ [leafId]).filter (fun x => decide (id ∈ chainIds st' x))).length = _
            simp only [List.filter_append, List.length_append, hcongr, hprev,
              List.filter_cons, List.filter_nil, hleafChain]
            if hin : id ∈ chainIds st leafId then simp [hin] else simp [hin]
          exec_log_valid := fun x hx => by
            have ⟨mx, hmx, hmxl2⟩ : ∃ mx, st.mandates x = some mx ∧ mx.allowOffchainReceipts = false := by
              rcases List.mem_append.mp hx with hxold | hxnew
              · exact wf.exec_log_valid x hxold
              · simp only [List.mem_singleton] at hxnew; rw [hxnew]; exact ⟨leaf, hleaf, hl2⟩
            rcases hlift x mx hmx with ⟨mx', hmx', rfl⟩
            exact ⟨_, hmx', by split <;> exact hmxl2⟩
          epoch_monotone := fun id m hm => by
            rcases hunpack id m hm with ⟨m₀, hm₀, rfl⟩
            split <;> exact wf.epoch_monotone id m₀ hm₀ }
  | @revokeMandate targetId m0 hm0 _ =>
      exact wellFormed_of_flag_update wf hm0 true m0.frozen
  | @freezeMandate targetId m0 hm0 _ =>
      exact wellFormed_of_flag_update wf hm0 m0.revoked true
  | @bumpPrincipalEpoch principal =>
      exact
        { wf with
          epoch_monotone := fun id m hm => by
            have h := wf.epoch_monotone id m hm
            if heq : m.rootPrincipalAccount = principal then
              rw [heq] at h; simp only [natUpdate, heq, ↓reduceIte]; omega
            else
              simp only [natUpdate, heq, ↓reduceIte]; exact h }

/-- Multi-step preservation of `WellFormed` across arbitrary traces starting from `emptyState`. -/
theorem delegTrace_preserves_wellFormed
    {st : DelegationState} (htrace : DelegTrace emptyState st) :
    WellFormed st := by
  induction htrace with
  | refl => exact emptyState_wellFormed
  | tail _ hstep ih => exact delegStep_preserves_wellFormed ih hstep

/-! ### 2. Depth, chain termination and acyclicity -/

/-- In a well-formed state, a mandate has depth at most four. Its `chainIds` list
    contains exactly `m.depth + 1` strictly decreasing IDs and ends at `m.rootMandateId`. -/
theorem depth_bounded_and_chain_terminates
    {st : DelegationState} (wf : WellFormed st) {id : Nat} {m : Mandate}
    (hm : st.mandates id = some m) :
    m.depth ≤ MAX_DELEGATION_DEPTH ∧
    (chainIds st id).length = m.depth + 1 ∧
    (chainIds st id).Pairwise (· > ·) ∧
    (chainIds st id).getLast? = some m.rootMandateId := by
  have hdb := wf.depth_bound id m hm
  have hp := chainIdsAux_props wf m.depth id m (MAX_DELEGATION_DEPTH + 1) hm rfl (by omega)
  exact ⟨hdb, hp.1, hp.2.1, hp.2.2.2.1⟩

private theorem ancestor_left_exists
    {st : DelegationState} {a d : Nat} (h : AncestorOf st a d) :
    ∃ ma, st.mandates a = some ma := by
  induction h with
  | refl hm => exact ⟨_, hm⟩
  | step _ _ _ ih => exact ih

/-- In a well-formed state, each non-root mandate has a lower parent ID. For a proper
    ancestor `a` of `d`, the ID and depth increase from `a` to `d`, and the remaining
    sub-delegation depth decreases. If each of two mandates is an ancestor of the other, they are the same mandate. -/
theorem strict_parent_order_and_dag_acyclicity
    {st : DelegationState} (wf : WellFormed st) :
    (∀ id m, st.mandates id = some m → m.parentMandateId < id) ∧
    (∀ a d ma md,
      st.mandates a = some ma →
      st.mandates d = some md →
      AncestorOf st a d →
      a ≠ d →
      a < d ∧ ma.depth < md.depth ∧ md.maxSubDelegationDepth < ma.maxSubDelegationDepth) ∧
    (∀ a d, AncestorOf st a d → AncestorOf st d a → a = d) := by
  have hparLt : ∀ id m, st.mandates id = some m → m.parentMandateId < id := by
    intro id m hm
    if h0 : m.parentMandateId = 0 then
      have := (wf.ids_bounded id m hm).1; omega
    else
      rcases wf.child_parent id m hm h0 with ⟨_, _, hlt, _⟩; exact hlt
  have hstrict : ∀ a d ma md,
      st.mandates a = some ma →
      st.mandates d = some md →
      AncestorOf st a d →
      a ≠ d →
      a < d ∧ ma.depth < md.depth ∧ md.maxSubDelegationDepth < ma.maxSubDelegationDepth := by
    intro a d ma md hma hmd hanc hne
    induction hanc generalizing md with
    | refl => exact absurd rfl hne
    | step hm' hparNe _ ih =>
        rw [hmd] at hm'; injection hm' with heq; subst heq
        rcases wf.child_parent _ md hmd hparNe with ⟨p, hp, hplt, hdp, _, hmaxSub, _⟩
        if hap : a = md.parentMandateId then
          subst hap; rw [hma] at hp; injection hp with heq; subst heq
          exact ⟨hplt, by omega, hmaxSub⟩
        else
          rcases ih p hp hap with ⟨hlt1, hdep1, hsub1⟩
          exact ⟨Nat.lt_trans hlt1 hplt, by omega, Nat.lt_trans hmaxSub hsub1⟩
  refine ⟨hparLt, hstrict, fun a d had hda => ?_⟩
  if h : a = d then
    exact h
  else
    rcases ancestor_left_exists had with ⟨ma, hma⟩
    rcases ancestor_left_exists hda with ⟨md, hmd⟩
    have h1 := (hstrict a d ma md hma hmd had h).1
    have h2 := (hstrict d a md ma hmd hma hda (Ne.symm h)).1
    omega

/-! ### 3. Narrowing across sub-delegation chains -/

/-- In a well-formed state, descendants retain the root mandate, root principal, subject,
    epoch and application and preserve any nonzero ancestor `workflowKey`, `scopeHash` or
    `exactCallHash`. Their validity window and remaining sub-delegation depth stay within
    the ancestor's limits. An L2 ancestor bounds `maxUses`, and a descendant can enable
    off-chain receipts only if the ancestor allows them. -/
theorem ancestor_monotonic_narrowing
    {st : DelegationState} (wf : WellFormed st) {a d : Nat} {ma md : Mandate}
    (hma : st.mandates a = some ma)
    (hmd : st.mandates d = some md)
    (hanc : AncestorOf st a d) :
    md.rootMandateId = ma.rootMandateId ∧
    md.rootPrincipalAccount = ma.rootPrincipalAccount ∧
    md.principalSubjectId = ma.principalSubjectId ∧
    md.principalEpoch = ma.principalEpoch ∧
    md.appId = ma.appId ∧
    ma.validAfter ≤ md.validAfter ∧
    md.validUntil ≤ ma.validUntil ∧
    (ma.workflowKey ≠ 0 → md.workflowKey = ma.workflowKey) ∧
    (ma.scopeHash ≠ 0 → md.scopeHash = ma.scopeHash) ∧
    (ma.exactCallHash ≠ 0 → md.exactCallHash = ma.exactCallHash) ∧
    (ma.allowOffchainReceipts = false → md.allowOffchainReceipts = false) ∧
    (0 < ma.maxUses → md.maxUses ≤ ma.maxUses) ∧
    md.maxSubDelegationDepth ≤ ma.maxSubDelegationDepth := by
  induction hanc generalizing md with
  | refl =>
      rw [hma] at hmd; injection hmd with heq; subst heq
      exact ⟨rfl, rfl, rfl, rfl, rfl, Nat.le_refl _, Nat.le_refl _,
        fun _ => rfl, fun _ => rfl, fun _ => rfl, id, fun _ => Nat.le_refl _, Nat.le_refl _⟩
  | step hm' hparNe _ ih =>
      rw [hmd] at hm'; injection hm' with heq; subst heq
      rcases wf.child_parent _ md hmd hparNe with
        ⟨p, hp, _, _, _, hmaxSub, hroot, hrootAcc, hsubj, hepoch, happ,
         hva, hvu, hwf, hscope, hexact, hoff, hmaxUses⟩
      rcases ih hp with
        ⟨hr1, hra1, hs1, hep1, ha1, hva1, hvu1, hwf1, hsc1, hex1, hoff1, hmu1, hms1⟩
      refine ⟨hroot.trans hr1, hrootAcc.trans hra1, hsubj.trans hs1, hepoch.trans hep1,
        happ.trans ha1, Nat.le_trans hva1 hva, Nat.le_trans hvu hvu1, ?_, ?_, ?_, ?_, ?_, by omega⟩
      · intro hnz; have hpEq := hwf1 hnz; exact (hwf (by rw [hpEq]; exact hnz)).trans hpEq
      · intro hnz; have hpEq := hsc1 hnz; exact (hscope (by rw [hpEq]; exact hnz)).trans hpEq
      · intro hnz; have hpEq := hex1 hnz; exact (hexact (by rw [hpEq]; exact hnz)).trans hpEq
      · intro hfalse; exact hoff (hoff1 hfalse)
      · intro hpos
        have haOff : ma.allowOffchainReceipts = false := by
          cases ho : ma.allowOffchainReceipts
          · rfl
          · have := wf.l1_zero_uses _ ma hma ho; omega
        exact Nat.le_trans (hmaxUses (wf.l2_pos_uses _ p hp (hoff1 haOff))) (hmu1 hpos)

/-! ### 4. Execution quotas across a subtree -/

/-- Exact equivalence between the inductive `AncestorOf` relation and membership in the
    bounded `chainIds` walk in any well-formed state. -/
theorem ancestor_iff_mem_chainIds
    {st : DelegationState} (wf : WellFormed st) {a d : Nat} {md : Mandate}
    (hmd : st.mandates d = some md) :
    AncestorOf st a d ↔ a ∈ chainIds st d := by
  have hdb := wf.depth_bound d md hmd
  exact ((chainIdsAux_props wf md.depth d md (MAX_DELEGATION_DEPTH + 1) hmd rfl (by omega)).2.2.2.2 a).symm

/-- For each L2 mandate on a trace from `emptyState`, the execution count across its
    subtree equals its `usedCount` and stays within `maxUses`, regardless of the number of grants. -/
theorem subtree_quota_conservation
    {st : DelegationState} (htrace : DelegTrace emptyState st)
    {a : Nat} {ma : Mandate}
    (hma : st.mandates a = some ma)
    (hl2 : ma.allowOffchainReceipts = false) :
    subtreeExecutionCount st a = ma.usedCount ∧
    subtreeExecutionCount st a ≤ ma.maxUses := by
  have wf := delegTrace_preserves_wellFormed htrace
  have hacc := wf.exec_log_accounting a ma hma hl2
  exact ⟨hacc, hacc ▸ wf.quota_bound a ma hma hl2⟩

private theorem ancestor_active_of_isChainActive
    {st : DelegationState} (wf : WellFormed st) {a d : Nat} {ma md : Mandate}
    (hma : st.mandates a = some ma)
    (hmd : st.mandates d = some md)
    (hanc : AncestorOf st a d)
    (hact : isChainActive st d = true) :
    ma.revoked = false ∧
    ma.frozen = false ∧
    (ma.allowOffchainReceipts = false → ma.usedCount < ma.maxUses) ∧
    (ma.parentMandateId = 0 → ma.principalEpoch = st.principalEpoch ma.rootPrincipalAccount) := by
  have hmem : a ∈ chainIds st d := (ancestor_iff_mem_chainIds wf hmd).mp hanc
  simp only [isChainActive, hmd] at hact
  rcases checkChainActive_mem_valid (MAX_DELEGATION_DEPTH + 1) d hact a hmem with
    ⟨ma', hma', hrev, hfrz, hoff, _, _, hlt, hrootCheck⟩
  rw [hma] at hma'; injection hma' with heq; subst heq
  exact ⟨hrev, hfrz, fun hl2 => hlt (by rw [← hoff, hl2]), fun hpar0 => (hrootCheck hpar0).2⟩

/-- In a well-formed state, an L2 ancestor with `ma.maxUses ≤ ma.usedCount` makes
    `isChainActive st d = false` for its descendants and blocks execution and sub-delegation. -/
theorem exhausted_ancestor_blocks_descendant_execution
    {st : DelegationState} (wf : WellFormed st) {a d : Nat} {ma md : Mandate}
    (hma : st.mandates a = some ma)
    (hmd : st.mandates d = some md)
    (hanc : AncestorOf st a d)
    (hl2 : ma.allowOffchainReceipts = false)
    (hexh : ma.maxUses ≤ ma.usedCount) :
    isChainActive st d = false ∧
    (∀ callHash st', ¬ DelegStep st (.executeDelegated d callHash) st') ∧
    (∀ caller input st', ¬ DelegStep st (.subDelegate caller d input) st') := by
  refine inactive_chain_blocks_actions ?_
  cases hact : isChainActive st d with
  | false => rfl
  | true =>
      exfalso
      have hlt := (ancestor_active_of_isChainActive wf hma hmd hanc hact).2.2.1 hl2
      omega

/-! ### 5. Persistent mandate invalidation -/

private theorem delegStep_preserves_invalidation
    {st st' : DelegationState} {act : DelegAction}
    (wf : WellFormed st) (hstep : DelegStep st act st') :
    (∀ id m, st.mandates id = some m →
      ∃ m', st'.mandates id = some m' ∧
        m'.parentMandateId = m.parentMandateId ∧
        m'.rootMandateId = m.rootMandateId ∧
        m'.rootPrincipalAccount = m.rootPrincipalAccount ∧
        m'.principalEpoch = m.principalEpoch ∧
        (m.revoked = true → m'.revoked = true) ∧
        (m.frozen = true → m'.frozen = true)) ∧
    (∀ acct, st.principalEpoch acct ≤ st'.principalEpoch acct) := by
  cases hstep with
  | advanceTime =>
      exact ⟨fun _ m hm => ⟨m, hm, rfl, rfl, rfl, rfl, id, id⟩, fun _ => Nat.le_refl _⟩
  | createRootMandate | subDelegate =>
      refine ⟨fun mid m hm => ?_, fun _ => Nat.le_refl _⟩
      exact ⟨m, by simp [natUpdate, Nat.ne_of_lt (wf.ids_bounded mid m hm).2.1, hm],
        rfl, rfl, rfl, rfl, id, id⟩
  | @executeDelegated leafId _ _ _ _ _ _ =>
      refine ⟨fun mid m hm => ?_, fun _ => Nat.le_refl _⟩
      if hin : mid ∈ chainIds st leafId then
        exact ⟨{ m with usedCount := m.usedCount + 1 },
          by simp [bumpChainUsedCount, hm, hin], rfl, rfl, rfl, rfl, id, id⟩
      else
        exact ⟨m, by simp [bumpChainUsedCount, hm, hin], rfl, rfl, rfl, rfl, id, id⟩
  | @revokeMandate targetId m0 hm0 _ =>
      refine ⟨fun mid m hm => ?_, fun _ => Nat.le_refl _⟩
      if heq : mid = targetId then
        subst heq; rw [hm0] at hm; injection hm with hm; subst hm
        exact ⟨{ m0 with revoked := true }, by simp [natUpdate], rfl, rfl, rfl, rfl,
          fun _ => rfl, id⟩
      else
        exact ⟨m, by simp [natUpdate, heq, hm], rfl, rfl, rfl, rfl, id, id⟩
  | @freezeMandate targetId m0 hm0 _ =>
      refine ⟨fun mid m hm => ?_, fun _ => Nat.le_refl _⟩
      if heq : mid = targetId then
        subst heq; rw [hm0] at hm; injection hm with hm; subst hm
        exact ⟨{ m0 with frozen := true }, by simp [natUpdate], rfl, rfl, rfl, rfl,
          id, fun _ => rfl⟩
      else
        exact ⟨m, by simp [natUpdate, heq, hm], rfl, rfl, rfl, rfl, id, id⟩
  | @bumpPrincipalEpoch principal =>
      refine ⟨fun _ m hm => ⟨m, hm, rfl, rfl, rfl, rfl, id, id⟩, fun acct => ?_⟩
      if heq : acct = principal then
        simp only [natUpdate, heq, ↓reduceIte]; omega
      else
        simp only [natUpdate, heq, ↓reduceIte]; exact Nat.le_refl _

/-- Persistence of mandate lineage, revocation/freeze flags, and epoch monotonicity across
    arbitrary multi-step `DelegTrace` sequences. -/
theorem invalidation_persists_trace
    {st₁ st₂ : DelegationState} (wf₁ : WellFormed st₁) (htrace : DelegTrace st₁ st₂) :
    WellFormed st₂ ∧
    (∀ id m, st₁.mandates id = some m →
      ∃ m', st₂.mandates id = some m' ∧
        m'.parentMandateId = m.parentMandateId ∧
        m'.rootMandateId = m.rootMandateId ∧
        m'.rootPrincipalAccount = m.rootPrincipalAccount ∧
        m'.principalEpoch = m.principalEpoch ∧
        (m.revoked = true → m'.revoked = true) ∧
        (m.frozen = true → m'.frozen = true)) ∧
    (∀ acct, st₁.principalEpoch acct ≤ st₂.principalEpoch acct) ∧
    (∀ a d, AncestorOf st₁ a d → AncestorOf st₂ a d) := by
  have hcore :
      WellFormed st₂ ∧
      (∀ id m, st₁.mandates id = some m →
        ∃ m', st₂.mandates id = some m' ∧
          m'.parentMandateId = m.parentMandateId ∧
          m'.rootMandateId = m.rootMandateId ∧
          m'.rootPrincipalAccount = m.rootPrincipalAccount ∧
          m'.principalEpoch = m.principalEpoch ∧
          (m.revoked = true → m'.revoked = true) ∧
          (m.frozen = true → m'.frozen = true)) ∧
      (∀ acct, st₁.principalEpoch acct ≤ st₂.principalEpoch acct) := by
    induction htrace with
    | refl =>
        exact ⟨wf₁, fun _ m hm => ⟨m, hm, rfl, rfl, rfl, rfl, id, id⟩, fun _ => Nat.le_refl _⟩
    | tail _ hstep ih =>
        rcases ih with ⟨wfMid, hpresMid, hepMid⟩
        rcases delegStep_preserves_invalidation wfMid hstep with ⟨hpresStep, hepStep⟩
        refine ⟨delegStep_preserves_wellFormed wfMid hstep, fun id m hm => ?_,
          fun acct => Nat.le_trans (hepMid acct) (hepStep acct)⟩
        rcases hpresMid id m hm with ⟨m1, hm1, hp1, hr1, hra1, hep1, hrev1, hfrz1⟩
        rcases hpresStep id m1 hm1 with ⟨m2, hm2, hp2, hr2, hra2, hep2, hrev2, hfrz2⟩
        exact ⟨m2, hm2, hp2.trans hp1, hr2.trans hr1, hra2.trans hra1, hep2.trans hep1,
          fun h => hrev2 (hrev1 h), fun h => hfrz2 (hfrz1 h)⟩
  rcases hcore with ⟨wf₂, hpres, hep⟩
  refine ⟨wf₂, hpres, hep, fun a d hanc => ?_⟩
  induction hanc with
  | refl hm => rcases hpres _ _ hm with ⟨_, hm', _⟩; exact AncestorOf.refl hm'
  | step hm hne _ ih =>
      rcases hpres _ _ hm with ⟨_, hm', hpar, _⟩
      exact AncestorOf.step hm' (by rw [hpar]; exact hne) (by rw [hpar]; exact ih)

/-- From a well-formed state with a revoked or frozen ancestor, its existing
    descendants remain inactive in every reachable state. Both execution and sub-delegation
    stay blocked for those mandates. -/
theorem revoked_or_frozen_ancestor_permanently_blocks_subtree
    {st₁ st₂ : DelegationState} (wf₁ : WellFormed st₁) (htrace : DelegTrace st₁ st₂)
    {a d : Nat} {ma md : Mandate}
    (hma : st₁.mandates a = some ma)
    (hmd : st₁.mandates d = some md)
    (hanc : AncestorOf st₁ a d)
    (hinv : ma.revoked = true ∨ ma.frozen = true) :
    isChainActive st₂ d = false ∧
    (∀ callHash st₃, ¬ DelegStep st₂ (.executeDelegated d callHash) st₃) ∧
    (∀ caller input st₃, ¬ DelegStep st₂ (.subDelegate caller d input) st₃) := by
  rcases invalidation_persists_trace wf₁ htrace with ⟨wf₂, hpres, _, hancPres⟩
  rcases hpres a ma hma with ⟨ma₂, hma₂, _, _, _, _, hrev₂, hfrz₂⟩
  rcases hpres d md hmd with ⟨md₂, hmd₂, _⟩
  refine inactive_chain_blocks_actions ?_
  cases hact : isChainActive st₂ d with
  | false => rfl
  | true =>
      exfalso
      rcases ancestor_active_of_isChainActive wf₂ hma₂ hmd₂ (hancPres a d hanc) hact with
        ⟨hrFalse, hfFalse, _⟩
      rcases hinv with hr | hf
      · rw [hrev₂ hr] at hrFalse; cases hrFalse
      · rw [hfrz₂ hf] at hfFalse; cases hfFalse

/-- If the root principal's current epoch exceeds a mandate's recorded epoch in a
    well-formed state, that mandate stays inactive in every reachable state. Both execution
    and sub-delegation remain blocked. -/
theorem epoch_bump_permanently_blocks_subtree
    {st₁ st₂ : DelegationState} (wf₁ : WellFormed st₁) (htrace : DelegTrace st₁ st₂)
    {d : Nat} {md : Mandate}
    (hmd : st₁.mandates d = some md)
    (hbump : md.principalEpoch < st₁.principalEpoch md.rootPrincipalAccount) :
    isChainActive st₂ d = false ∧
    (∀ callHash st₃, ¬ DelegStep st₂ (.executeDelegated d callHash) st₃) ∧
    (∀ caller input st₃, ¬ DelegStep st₂ (.subDelegate caller d input) st₃) := by
  rcases invalidation_persists_trace wf₁ htrace with ⟨wf₂, hpres, hep, _⟩
  rcases hpres d md hmd with ⟨md₂, hmd₂, _, _, hrootAccEq, hepEq, _⟩
  refine inactive_chain_blocks_actions ?_
  cases hact : isChainActive st₂ d with
  | false => rfl
  | true =>
      exfalso
      rcases root_is_ancestor wf₂ md₂.depth d md₂ hmd₂ rfl with
        ⟨hrootAnc, r, hr, hrPar0, hrAcc, hrEp⟩
      have hmatch := (ancestor_active_of_isChainActive wf₂ hr hmd₂ hrootAnc hact).2.2.2 hrPar0
      have hge := hep md.rootPrincipalAccount
      rw [hrEp, hepEq, hrAcc, hrootAccEq] at hmatch
      omega

/-! ### 6. Concrete delegation examples -/

private def mkRootMandate (st : DelegationState) (granter : Nat) (input : MandateInput) : Mandate :=
  { id := st.nextMandateId, parentMandateId := 0, rootMandateId := st.nextMandateId
    appId := input.appId, workflowKey := input.workflowKey
    principalSubjectId := input.principalSubjectId, scopeHash := input.scopeHash
    exactCallHash := input.exactCallHash, rootPrincipalAccount := granter
    granter := granter, delegate := input.delegate
    principalEpoch := st.principalEpoch granter
    validAfter := input.validAfter, validUntil := input.validUntil
    maxUses := input.maxUses, usedCount := 0, depth := 0
    maxSubDelegationDepth := input.maxSubDelegationDepth
    allowSubDelegation := input.allowSubDelegation
    allowOffchainReceipts := input.allowOffchainReceipts
    revoked := false, frozen := false }

private def mkChildMandate (st : DelegationState) (caller parentId : Nat)
    (parent : Mandate) (input : MandateInput) : Mandate :=
  { id := st.nextMandateId, parentMandateId := parentId
    rootMandateId := parent.rootMandateId, appId := parent.appId
    workflowKey := input.workflowKey, principalSubjectId := parent.principalSubjectId
    scopeHash := input.scopeHash, exactCallHash := input.exactCallHash
    rootPrincipalAccount := parent.rootPrincipalAccount, granter := caller
    delegate := input.delegate, principalEpoch := parent.principalEpoch
    validAfter := input.validAfter, validUntil := input.validUntil
    maxUses := input.maxUses, usedCount := 0, depth := parent.depth + 1
    maxSubDelegationDepth := input.maxSubDelegationDepth
    allowSubDelegation := input.allowSubDelegation
    allowOffchainReceipts := input.allowOffchainReceipts
    revoked := false, frozen := false }

/-- Root `1` has quota two and grants two child mandates with quota two each. Child
    `2` grants grandchild `4`, which retains the parent's workflow `42`, narrows its validity
    window and adds exact call hash `777`. One execution through `4` and one through sibling
    `3` exhaust the root's quota, blocking both even with local quota available. -/
theorem witness_multi_hop_narrowing_and_quota_conservation :
    ∃ st,
      DelegTrace emptyState st ∧
      subtreeExecutionCount st 1 = 2 ∧
      (∀ callHash st', ¬ DelegStep st (.executeDelegated 4 callHash) st') ∧
      (∀ callHash st', ¬ DelegStep st (.executeDelegated 3 callHash) st') := by
  let inRoot : MandateInput :=
    { appId := 1, workflowKey := 0, principalSubjectId := 100, delegate := 20
      scopeHash := 0, exactCallHash := 0, validAfter := 0, validUntil := 100
      maxUses := 2, allowOffchainReceipts := false, allowSubDelegation := true
      maxSubDelegationDepth := 3 }
  let inA : MandateInput :=
    { appId := 1, workflowKey := 42, principalSubjectId := 100, delegate := 30
      scopeHash := 500, exactCallHash := 0, validAfter := 10, validUntil := 80
      maxUses := 2, allowOffchainReceipts := false, allowSubDelegation := true
      maxSubDelegationDepth := 2 }
  let inB : MandateInput :=
    { appId := 1, workflowKey := 99, principalSubjectId := 100, delegate := 31
      scopeHash := 501, exactCallHash := 0, validAfter := 10, validUntil := 70
      maxUses := 2, allowOffchainReceipts := false, allowSubDelegation := false
      maxSubDelegationDepth := 0 }
  let inC : MandateInput :=
    { appId := 1, workflowKey := 42, principalSubjectId := 100, delegate := 40
      scopeHash := 500, exactCallHash := 777, validAfter := 20, validUntil := 60
      maxUses := 2, allowOffchainReceipts := false, allowSubDelegation := false
      maxSubDelegationDepth := 0 }
  let mRoot := mkRootMandate emptyState 10 inRoot
  let st1 : DelegationState :=
    { emptyState with mandates := natUpdate emptyState.mandates 1 (some mRoot), nextMandateId := 2 }
  have h1 : DelegStep emptyState (.createRootMandate 10 inRoot) st1 := by
    apply DelegStep.createRootMandate <;> decide
  let st2 : DelegationState := { st1 with now := 20 }
  have h2 : DelegStep st1 (.advanceTime 20) st2 := DelegStep.advanceTime
  let mA := mkChildMandate st2 20 1 mRoot inA
  let st3 : DelegationState :=
    { st2 with mandates := natUpdate st2.mandates 2 (some mA), nextMandateId := 3 }
  have h3 : DelegStep st2 (.subDelegate 20 1 inA) st3 := by
    apply DelegStep.subDelegate (parent := mRoot) <;> first | rfl | decide
  let mB := mkChildMandate st3 20 1 mRoot inB
  let st4 : DelegationState :=
    { st3 with mandates := natUpdate st3.mandates 3 (some mB), nextMandateId := 4 }
  have h4 : DelegStep st3 (.subDelegate 20 1 inB) st4 := by
    apply DelegStep.subDelegate (parent := mRoot) <;> first | rfl | decide
  let mC := mkChildMandate st4 30 2 mA inC
  let st5 : DelegationState :=
    { st4 with mandates := natUpdate st4.mandates 4 (some mC), nextMandateId := 5 }
  have h5 : DelegStep st4 (.subDelegate 30 2 inC) st5 := by
    apply DelegStep.subDelegate (parent := mA) <;> first | rfl | decide
  let st6 : DelegationState :=
    { st5 with mandates := bumpChainUsedCount st5 4, executionLog := st5.executionLog ++ [4] }
  have h6 : DelegStep st5 (.executeDelegated 4 777) st6 := by
    apply DelegStep.executeDelegated (leaf := mC) <;> first | rfl | decide
  let st7 : DelegationState :=
    { st6 with mandates := bumpChainUsedCount st6 3, executionLog := st6.executionLog ++ [3] }
  have h7 : DelegStep st6 (.executeDelegated 3 888) st7 := by
    apply DelegStep.executeDelegated (leaf := mB) <;> first | rfl | decide
  have htrace : DelegTrace emptyState st7 :=
    DelegTrace.tail (DelegTrace.tail (DelegTrace.tail (DelegTrace.tail
      (DelegTrace.tail (DelegTrace.tail (DelegTrace.tail (DelegTrace.refl emptyState)
        h1) h2) h3) h4) h5) h6) h7
  exact ⟨st7, htrace, by decide,
    (inactive_chain_blocks_actions (d := 4) (by decide)).2.1,
    (inactive_chain_blocks_actions (d := 3) (by decide)).2.1⟩

/-- In the three-mandate chain `1 → 2 → 3`, revoking `2`, freezing `1`, or advancing
    the root principal's epoch each blocks mandate `3` immediately and on later model traces. -/
theorem witness_revoke_freeze_and_epoch_bump_block_descendant :
    ∃ stBase stRev stFrz stEp,
      DelegTrace emptyState stBase ∧
      DelegStep stBase (.revokeMandate 2) stRev ∧
      DelegStep stBase (.freezeMandate 1) stFrz ∧
      DelegStep stBase (.bumpPrincipalEpoch 10) stEp ∧
      (∀ st₂, DelegTrace stRev st₂ → isChainActive st₂ 3 = false) ∧
      (∀ st₂, DelegTrace stFrz st₂ → isChainActive st₂ 3 = false) ∧
      (∀ st₂, DelegTrace stEp st₂ → isChainActive st₂ 3 = false) := by
  let inRoot : MandateInput :=
    { appId := 1, workflowKey := 0, principalSubjectId := 100, delegate := 20
      scopeHash := 0, exactCallHash := 0, validAfter := 0, validUntil := 100
      maxUses := 5, allowOffchainReceipts := false, allowSubDelegation := true
      maxSubDelegationDepth := 3 }
  let inChild : MandateInput :=
    { appId := 1, workflowKey := 7, principalSubjectId := 100, delegate := 30
      scopeHash := 0, exactCallHash := 0, validAfter := 0, validUntil := 90
      maxUses := 5, allowOffchainReceipts := false, allowSubDelegation := true
      maxSubDelegationDepth := 2 }
  let inGrand : MandateInput :=
    { appId := 1, workflowKey := 7, principalSubjectId := 100, delegate := 40
      scopeHash := 0, exactCallHash := 0, validAfter := 0, validUntil := 80
      maxUses := 5, allowOffchainReceipts := false, allowSubDelegation := false
      maxSubDelegationDepth := 0 }
  let m1 := mkRootMandate emptyState 10 inRoot
  let st1 : DelegationState :=
    { emptyState with mandates := natUpdate emptyState.mandates 1 (some m1), nextMandateId := 2 }
  have h1 : DelegStep emptyState (.createRootMandate 10 inRoot) st1 := by
    apply DelegStep.createRootMandate <;> decide
  let m2 := mkChildMandate st1 20 1 m1 inChild
  let st2 : DelegationState :=
    { st1 with mandates := natUpdate st1.mandates 2 (some m2), nextMandateId := 3 }
  have h2 : DelegStep st1 (.subDelegate 20 1 inChild) st2 := by
    apply DelegStep.subDelegate (parent := m1) <;> first | rfl | decide
  let m3 := mkChildMandate st2 30 2 m2 inGrand
  let stBase : DelegationState :=
    { st2 with mandates := natUpdate st2.mandates 3 (some m3), nextMandateId := 4 }
  have h3 : DelegStep st2 (.subDelegate 30 2 inGrand) stBase := by
    apply DelegStep.subDelegate (parent := m2) <;> first | rfl | decide
  have hbase : DelegTrace emptyState stBase :=
    DelegTrace.tail (DelegTrace.tail (DelegTrace.tail (DelegTrace.refl emptyState) h1) h2) h3
  have wfBase := delegTrace_preserves_wellFormed hbase
  let stRev : DelegationState :=
    { stBase with mandates := natUpdate stBase.mandates 2 (some { m2 with revoked := true }) }
  have hRev : DelegStep stBase (.revokeMandate 2) stRev :=
    DelegStep.revokeMandate (by decide) rfl
  let stFrz : DelegationState :=
    { stBase with mandates := natUpdate stBase.mandates 1 (some { m1 with frozen := true }) }
  have hFrz : DelegStep stBase (.freezeMandate 1) stFrz :=
    DelegStep.freezeMandate (by decide) rfl
  let stEp : DelegationState :=
    { stBase with principalEpoch := natUpdate stBase.principalEpoch 10 (stBase.principalEpoch 10 + 1) }
  have hEp : DelegStep stBase (.bumpPrincipalEpoch 10) stEp := DelegStep.bumpPrincipalEpoch
  refine ⟨stBase, stRev, stFrz, stEp, hbase, hRev, hFrz, hEp, ?_, ?_, ?_⟩
  · intro st' ht
    have hm2 : stRev.mandates 2 = some { m2 with revoked := true } := by decide
    have hm3 : stRev.mandates 3 = some m3 := by decide
    exact (revoked_or_frozen_ancestor_permanently_blocks_subtree
      (delegStep_preserves_wellFormed wfBase hRev) ht hm2 hm3
      (AncestorOf.step hm3 (by decide) (AncestorOf.refl hm2)) (Or.inl rfl)).1
  · intro st' ht
    have hm1 : stFrz.mandates 1 = some { m1 with frozen := true } := by decide
    have hm2 : stFrz.mandates 2 = some m2 := by decide
    have hm3 : stFrz.mandates 3 = some m3 := by decide
    exact (revoked_or_frozen_ancestor_permanently_blocks_subtree
      (delegStep_preserves_wellFormed wfBase hFrz) ht hm1 hm3
      (AncestorOf.step hm3 (by decide) (AncestorOf.step hm2 (by decide) (AncestorOf.refl hm1)))
      (Or.inr rfl)).1
  · intro st' ht
    have hm3 : stEp.mandates 3 = some m3 := by decide
    exact (epoch_bump_permanently_blocks_subtree
      (delegStep_preserves_wellFormed wfBase hEp) ht hm3 (by decide)).1

end AVAFormal.HierarchicalDelegation
