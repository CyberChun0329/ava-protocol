# AVA Protocol — Lean 4 Formal Verification

The Lean 4 library contains machine-checked invariants and concrete traces for four abstract state machines covering AVA Protocol Axioms 4, 5 and 6 and Hierarchical Delegation. The manifest maps those results to specification clauses and Solidity symbols. Contract and integration tests exercise the implementation.

## Toolchain & Reproducibility

Use `leanprover/lean4:v4.36.0`, pinned in [lean-toolchain](lean-toolchain). Once the toolchain is installed, the build runs offline with the Lean standard library.

From the repository root, build the models and check the exact axiom lists for all 57 exported theorems with `#guard_msgs in #print axioms`.

```bash
(cd formal/lean && lake build)
```

From the repository root, check for unfinished proofs and custom axioms. A clean tree gives no matches (grep exit code 1).

```bash
grep -rnE '\bsorry\b|\badmit\b|^[[:space:]]*(private[[:space:]]+|protected[[:space:]]+|noncomputable[[:space:]]+)*axiom\b' formal/lean/AVAFormal.lean formal/lean/AVAFormal
```

## Module Layout

| File | What Lean checks | Normative Clauses |
| --- | --- | --- |
| [AVAFormal.lean](AVAFormal.lean) | Imports the four models and axiom checks | All clauses below |
| [AVAFormal/Axiom4Dependencies.lean](AVAFormal/Axiom4Dependencies.lean) | Pinned source dependencies, transitive invalidation, fan-out and traversal bounds, preservation of other state records and the transition-log prefix, and a trace to fresh verification | `AX4.1`, `AX4.2`, `AX4.3`, `SM-ATTRIB`, `SM-VERIFY` |
| [AVAFormal/Axiom5ExecutionSeparation.lean](AVAFormal/Axiom5ExecutionSeparation.lean) | Separation of choice, approval, consumption and completion, a strict expiry boundary, consumption once per meaning key, conditional recovery for `FailedNoEffect`, and persistent freezing in the modelled execution paths after `PartialEffect`, `OutcomeUnknown` or `ContradictoryEffect` | `AX5.1`, `AX5.2`, `AX5.3`, `SM-ALLOC`, `SM-SPLIT` |
| [AVAFormal/Axiom6CorrectionPersistence.lean](AVAFormal/Axiom6CorrectionPersistence.lean) | Preservation of existing records under fresh-slot and single-supersession conditions, independent review after case registration, reviewer conflict rules, no merits finding at screening or neutral closure, and separate compensation authorisation, funding and payout | `AX6.1`, `AX6.2`, `AX6.3`, `AX6.4`, `SM-CORR` |
| [AVAFormal/HierarchicalDelegation.lean](AVAFormal/HierarchicalDelegation.lean) | Bounded depth, acyclicity, narrowing of mandate terms, preserved root lineage, exact L2 subtree quotas, and persistent invalidation after revocation, freeze or a principal epoch increase | `AX7.2`, `BND-3` |
| [AVAFormal/AxiomAudit.lean](AVAFormal/AxiomAudit.lean) | Exact axiom lists and separate `#print axioms` output for all 57 exported theorems, including concrete witnesses | Standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`) |

## Key Model Boundaries

1. **Dependency traversal.** Lean counts every edge visit. Solidity expands a shared ancestor object once, which can reduce the edge count on a shared graph.
2. **Execution recovery.** The `FailedNoEffect` authorisation theorem assumes an eligible split declaration and a matching latest report with no prior recovery. The reviewer must be authorised and independent of the allocator and executor. Solidity also checks the decision evidence and policy. It rechecks the relevant conditions at recovery consumption and completion of the recovered attempt.
3. **Case registration and reviewer authority.** The independent review theorems start from a pending registered case and assume fixed reviewer authority. [`AVAChallengeExtension.screenChallenge`](../../src/extensions/challenge/AVAChallengeExtension.sol#L389-L448) checks policy before registering a source case. In [`AVAAuthorityMatrix`](../../src/core/AVAAuthorityMatrix.sol), application and root administrators can revoke `ACTION_REVIEW_CORRECTION`. [Network profiles](../../docs/trust-tiers.md) describes operational custody.
4. **Review evidence and history.** Substantive outcomes use registered review evidence. `EvidenceUnavailable` and `TargetChanged` take one step with zero evidence ID and no merits finding. Record preservation assumes unused slots and at most one supersession per finding. [`AVACorrectionRegistry.sol`](../../src/core/AVACorrectionRegistry.sol) uses counters and a supersession check. The history-prefix lemmas and `realised_effect_never_erased` follow from the model’s append-only lists and read-only effect fields. Contract review and implementation tests address how Solidity stores and updates records.

## Traceability & Audit Boundary

- [Model-to-Contract Traceability Manifest](../../docs/spec/lean-traceability.md) links individual theorems, specification clauses and Solidity symbols.
- [Model assumptions and implementation boundaries](../../docs/spec/lean-traceability.md#5-abstraction--audit-assumptions-boundary) details the conditions for interpreting the proofs and reviewing the implementation.
- [AVA Protocol Specification](../../docs/spec/protocol-spec.md) defines the normative requirements.
- [Protocol Traceability Matrix](../../docs/spec/traceability-matrix.md) links those requirements to contract and integration tests.
