# AVA Protocol — Lean 4 Formal Verification

The Lean 4 library contains machine-checked invariants and concrete traces for five abstract state machines covering AVA Protocol Axioms 4, 5 and 6, Hierarchical Delegation, and Commitment Fulfillment. The manifest maps those results to specification clauses and Solidity symbols. Contract and integration tests exercise the implementation.

## Toolchain & Reproducibility

Use `leanprover/lean4:v4.36.0`, pinned in [lean-toolchain](lean-toolchain). Once the toolchain is installed, the build runs offline with the Lean standard library.

From the repository root, build the models and check the exact axiom lists for all 78 exported theorems with `#guard_msgs in #print axioms`.

```bash
(cd formal/lean && lake build)
```

From the repository root, check for unfinished proofs, custom axioms, `unsafe`/`opaque`/`partial`/`implemented_by`/`extern` escapes, and exact axiom-list coverage across all exported theorems:

```bash
node scripts/verify_lean_axioms.mjs
```

## Module Layout

| File | What Lean checks | Normative Clauses |
| --- | --- | --- |
| [AVAFormal.lean](AVAFormal.lean) | Imports the five models and axiom checks | All clauses below |
| [AVAFormal/Axiom4Dependencies.lean](AVAFormal/Axiom4Dependencies.lean) | Pinned source dependencies, transitive invalidation, fan-out and traversal bounds, preservation of other state records and the transition-log prefix, and a trace to fresh verification | `AX4.1`, `AX4.2`, `AX4.3`, `SM-ATTRIB`, `SM-VERIFY` |
| [AVAFormal/Axiom5ExecutionSeparation.lean](AVAFormal/Axiom5ExecutionSeparation.lean) | Separation of choice, approval, consumption and completion, a strict expiry boundary, consumption once per meaning key, conditional recovery for `FailedNoEffect`, and persistent freezing in the modelled execution paths after `PartialEffect`, `OutcomeUnknown` or `ContradictoryEffect` | `AX5.1`, `AX5.2`, `AX5.3`, `SM-ALLOC`, `SM-SPLIT` |
| [AVAFormal/Axiom6CorrectionPersistence.lean](AVAFormal/Axiom6CorrectionPersistence.lean) | Preservation of existing records under fresh-slot and single-supersession conditions, independent review after case registration, reviewer conflict rules, no merits finding at screening or neutral closure, and separate compensation authorisation, funding and payout | `AX6.1`, `AX6.2`, `AX6.3`, `AX6.4`, `SM-CORR` |
| [AVAFormal/HierarchicalDelegation.lean](AVAFormal/HierarchicalDelegation.lean) | Bounded depth, acyclicity, narrowing of mandate terms, preserved root lineage, exact L2 subtree quotas, and persistent invalidation after revocation, freeze or a principal epoch increase | `AX7.2`, `BND-3` |
| [AVAFormal/CommitmentFulfillment.lean](AVAFormal/CommitmentFulfillment.lean) | Permission revocation epochs and Rule U interruption, cross-track single-dispatch exclusion, formal exclusion epoch bumps, append-only produced corrections, three-state 64-hop notice derivation, causal `transitionId` window binding, append-only notice voiding, and Portable Rule v1 priority, fail-closed `emptyFacts`, and monotonicity | `AX1.2`, `AX4.3`, `AX5.2`, `AX5.4`, `AX6.1`, `SM-TIME` |
| [AVAFormal/AxiomAudit.lean](AVAFormal/AxiomAudit.lean) | Exact axiom lists and separate `#print axioms` output for all 78 exported theorems, including concrete witnesses | Standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`) |

## Key Model Boundaries

See [§6 of the Lean traceability manifest](../../docs/spec/lean-traceability.md#6-abstraction--audit-assumptions-boundary) for full model-to-contract details; key boundaries include:

1. **Dependency traversal** ([§6.6](../../docs/spec/lean-traceability.md#6-abstraction--audit-assumptions-boundary)): Lean counts every edge visit, whereas Solidity expands each shared ancestor object once.
2. **Execution recovery** ([§6.4](../../docs/spec/lean-traceability.md#6-abstraction--audit-assumptions-boundary)): Solidity also checks expiry, decision evidence, and policy at authorisation, freezes on declaration-level completion, and rejects stale `FailedNoEffect` reports on earlier retired attempts.
3. **Case registration and reviewer authority** ([§6.1–§6.2](../../docs/spec/lean-traceability.md#6-abstraction--audit-assumptions-boundary)): Independent review theorems start from a registered case with fixed reviewer authority; on-chain screening checks policies and admins can revoke `ACTION_REVIEW_CORRECTION`.
4. **Review evidence and history** ([§6.3](../../docs/spec/lean-traceability.md#6-abstraction--audit-assumptions-boundary)): Preservation proofs rely on fresh slots, single supersession, and append-only model lists, whereas Solidity also permits unsuperseded finding reuse and updates primary records in place alongside history.
5. **Commitment fulfillment** ([§6.14, §6.16](../../docs/spec/lean-traceability.md#6-abstraction--audit-assumptions-boundary)): [`CommitmentFulfillment.lean`](AVAFormal/CommitmentFulfillment.lean) uses unbounded `Nat` values and abstract reads without on-chain integer bounds, access controls, constructor probes, or dispatch-guard timestamp checks.

## Traceability & Audit Boundary

- [Model-to-Contract Traceability Manifest](../../docs/spec/lean-traceability.md) links individual theorems, specification clauses and Solidity symbols.
- [Model assumptions and implementation boundaries](../../docs/spec/lean-traceability.md#6-abstraction--audit-assumptions-boundary) details the conditions for interpreting the proofs and reviewing the implementation.
- [AVA Protocol Specification](../../docs/spec/protocol-spec.md) defines the normative requirements.
- [Protocol Traceability Matrix](../../docs/spec/traceability-matrix.md) links those requirements to contract and integration tests.
