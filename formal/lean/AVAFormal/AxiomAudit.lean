import AVAFormal.Axiom4Dependencies
import AVAFormal.Axiom5ExecutionSeparation
import AVAFormal.Axiom6CorrectionPersistence
import AVAFormal.HierarchicalDelegation
import AVAFormal.CommitmentFulfillment

/-!
# Axiom Dependency Audit

Dual-layer kernel axiom verification for every public theorem and concrete non-vacuity witness
across AVA Protocol Axioms 4, 5, and 6, Hierarchical Delegation, and Commitment Fulfillment
(78/78 exported theorems):

1. **Build-Time Hard Lock (`#guard_msgs`)**: Every exported theorem is locked with an exact
   `#guard_msgs in #print axioms` assertion so `lake build` fails closed immediately if any
   theorem gains an unfinished proof hole, a custom declaration, or any unexpected axiom
   dependency.
2. **Machine-Readable CI Output (`#print axioms`)**: The second section emits bare `#print axioms`
   diagnostics for external CI log parsing (`lake env lean AVAFormal/AxiomAudit.lean`).

Expected axioms: ONLY standard Lean 4 kernel axioms (`propext`, `Classical.choice`, `Quot.sound`)
or no axioms at all. No unfinished proof holes or custom declarations are permitted.
-/

/-! ## Section 1: Build-Time Hard `#guard_msgs` Axiom Locks (78/78 Theorems) -/

-- Axiom 4: Recognised-State & Causal Dependency DAG (15 theorems)

/-- info: 'AVAFormal.Axiom4.checkWorklist_mem_valid' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.checkWorklist_mem_valid

/-- info: 'AVAFormal.Axiom4.dependsOn_in_passing_worklist' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.dependsOn_in_passing_worklist

/--
info: 'AVAFormal.Axiom4.transitive_upstream_loss_forces_not_current' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.Axiom4.transitive_upstream_loss_forces_not_current

/-- info: 'AVAFormal.Axiom4.chain_consumes_fuel' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.chain_consumes_fuel

/-- info: 'AVAFormal.Axiom4.traversal_bound_overflow_fails_closed' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.traversal_bound_overflow_fails_closed

/-- info: 'AVAFormal.Axiom4.live_reliance_blocked_when_not_current' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.live_reliance_blocked_when_not_current

/-- info: 'AVAFormal.Axiom4.kernelStep_preserves_history_prefix' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.kernelStep_preserves_history_prefix

/-- info: 'AVAFormal.Axiom4.kernelTrace_preserves_history_prefix' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.kernelTrace_preserves_history_prefix

/--
info: 'AVAFormal.Axiom4.upstream_transition_never_mutates_descendants' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.Axiom4.upstream_transition_never_mutates_descendants

/-- info: 'AVAFormal.Axiom4.checkWorklist_frame' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.checkWorklist_frame

/--
info: 'AVAFormal.Axiom4.fresh_reverification_restores_live_reliance' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.Axiom4.fresh_reverification_restores_live_reliance

/-- info: 'AVAFormal.Axiom4.witness_valid_chain_is_current' does not depend on any axioms -/
#guard_msgs in #print axioms AVAFormal.Axiom4.witness_valid_chain_is_current

/--
info: 'AVAFormal.Axiom4.witness_voiding_root_breaks_leaf_without_mutating_history' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.Axiom4.witness_voiding_root_breaks_leaf_without_mutating_history

/-- info: 'AVAFormal.Axiom4.witnessDeepChain_has_chain' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.witnessDeepChain_has_chain

/-- info: 'AVAFormal.Axiom4.witness_65_hop_chain_fails_closed' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom4.witness_65_hop_chain_fails_closed

-- Axiom 5: Decision, Allocation & Fenced-Execution Separation (15 theorems)

/-- info: 'AVAFormal.Axiom5.decision_cannot_consume_or_complete' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.decision_cannot_consume_or_complete

/-- info: 'AVAFormal.Axiom5.consumption_requires_approval_live_support_window_and_binding' does not depend on any axioms -/
#guard_msgs in #print axioms AVAFormal.Axiom5.consumption_requires_approval_live_support_window_and_binding

/-- info: 'AVAFormal.Axiom5.consume_impossible_at_or_after_expiry' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.consume_impossible_at_or_after_expiry

/-- info: 'AVAFormal.Axiom5.consumed_preserved_step' depends on axioms: [Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.consumed_preserved_step

/-- info: 'AVAFormal.Axiom5.consumed_preserved_star' depends on axioms: [Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.consumed_preserved_star

/-- info: 'AVAFormal.Axiom5.no_double_consumption' depends on axioms: [Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.no_double_consumption

/-- info: 'AVAFormal.Axiom5.consumed_meaning_preserved_star' depends on axioms: [Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.consumed_meaning_preserved_star

/-- info: 'AVAFormal.Axiom5.split_retry_admissible_iff_failed_no_effect' does not depend on any axioms -/
#guard_msgs in #print axioms AVAFormal.Axiom5.split_retry_admissible_iff_failed_no_effect

/-- info: 'AVAFormal.Axiom5.freezing_report_sets_frozen' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.freezing_report_sets_frozen

/--
info: 'AVAFormal.Axiom5.freezing_report_retires_distinct_live_attempt' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.Axiom5.freezing_report_retires_distinct_live_attempt

/-- info: 'AVAFormal.Axiom5.frozen_preserved_step' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.frozen_preserved_step

/-- info: 'AVAFormal.Axiom5.frozen_preserved_star' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.frozen_preserved_star

/-- info: 'AVAFormal.Axiom5.uncertain_report_permanently_blocks_retry_and_completion' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.uncertain_report_permanently_blocks_retry_and_completion

/--
info: 'AVAFormal.Axiom5.witness_failed_no_effect_recovery_reaches_completion' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.Axiom5.witness_failed_no_effect_recovery_reaches_completion

/-- info: 'AVAFormal.Axiom5.witness_exact_expiry_blocks_consume' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.Axiom5.witness_exact_expiry_blocks_consume

-- Axiom 6: Corrigible Persistence & Non-Rewriting History (14 theorems)

/-- info: 'AVAFormal.Axiom6.corrStep_preserves_history_prefix' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.corrStep_preserves_history_prefix

/-- info: 'AVAFormal.Axiom6.corrTrace_preserves_history_prefix' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.corrTrace_preserves_history_prefix

/-- info: 'AVAFormal.Axiom6.realised_effect_never_erased' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.realised_effect_never_erased

/-- info: 'AVAFormal.Axiom6.corrStep_preserves_existing_records' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.corrStep_preserves_existing_records

/-- info: 'AVAFormal.Axiom6.corrTrace_preserves_existing_records' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.corrTrace_preserves_existing_records

/-- info: 'AVAFormal.Axiom6.obstructive_domain_blocks_ordinary_transitions' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.obstructive_domain_blocks_ordinary_transitions

/-- info: 'AVAFormal.Axiom6.affirmed_and_targetChanged_mutually_exclusive_non_procedure' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.affirmed_and_targetChanged_mutually_exclusive_non_procedure

/-- info: 'AVAFormal.Axiom6.independent_source_repair_reachable_under_total_obstruction' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.independent_source_repair_reachable_under_total_obstruction

/--
info: 'AVAFormal.Axiom6.independent_non_compensate_review_reachable_under_obstruction' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.Axiom6.independent_non_compensate_review_reachable_under_obstruction

/-- info: 'AVAFormal.Axiom6.conflicted_actor_excluded_from_independent_review' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.conflicted_actor_excluded_from_independent_review

/-- info: 'AVAFormal.Axiom6.compensation_authority_and_settlement_barrier' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.compensation_authority_and_settlement_barrier

/-- info: 'AVAFormal.Axiom6.screening_and_neutral_outcomes_record_no_merits_finding' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.screening_and_neutral_outcomes_record_no_merits_finding

/-- info: 'AVAFormal.Axiom6.witness_independent_repair_beats_captured_domain' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.witness_independent_repair_beats_captured_domain

/-- info: 'AVAFormal.Axiom6.witness_compensation_barrier_and_separate_settlement' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.Axiom6.witness_compensation_barrier_and_separate_settlement

-- Hierarchical Delegation: Bounded Sub-Delegation Invariants (13 theorems)

/--
info: 'AVAFormal.HierarchicalDelegation.delegStep_preserves_wellFormed' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.delegStep_preserves_wellFormed

/--
info: 'AVAFormal.HierarchicalDelegation.delegTrace_preserves_wellFormed' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.delegTrace_preserves_wellFormed

/--
info: 'AVAFormal.HierarchicalDelegation.depth_bounded_and_chain_terminates' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.depth_bounded_and_chain_terminates

/--
info: 'AVAFormal.HierarchicalDelegation.strict_parent_order_and_dag_acyclicity' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.strict_parent_order_and_dag_acyclicity

/--
info: 'AVAFormal.HierarchicalDelegation.ancestor_monotonic_narrowing' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.ancestor_monotonic_narrowing

/-- info: 'AVAFormal.HierarchicalDelegation.ancestor_iff_mem_chainIds' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.ancestor_iff_mem_chainIds

/-- info: 'AVAFormal.HierarchicalDelegation.subtree_quota_conservation' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.subtree_quota_conservation

/--
info: 'AVAFormal.HierarchicalDelegation.exhausted_ancestor_blocks_descendant_execution' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.exhausted_ancestor_blocks_descendant_execution

/--
info: 'AVAFormal.HierarchicalDelegation.invalidation_persists_trace' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.invalidation_persists_trace

/--
info: 'AVAFormal.HierarchicalDelegation.revoked_or_frozen_ancestor_permanently_blocks_subtree' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.revoked_or_frozen_ancestor_permanently_blocks_subtree

/--
info: 'AVAFormal.HierarchicalDelegation.epoch_bump_permanently_blocks_subtree' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.epoch_bump_permanently_blocks_subtree

/--
info: 'AVAFormal.HierarchicalDelegation.witness_multi_hop_narrowing_and_quota_conservation' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.witness_multi_hop_narrowing_and_quota_conservation

/--
info: 'AVAFormal.HierarchicalDelegation.witness_revoke_freeze_and_epoch_bump_block_descendant' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.HierarchicalDelegation.witness_revoke_freeze_and_epoch_bump_block_descendant

-- Commitment Fulfillment: Revocation Epochs, Dispatch Track Guard, Notice Derivation & Portable Rule v1 (21 theorems)

/-- info: 'AVAFormal.CommitmentFulfillment.permStep_epoch_semantics' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.permStep_epoch_semantics

/-- info: 'AVAFormal.CommitmentFulfillment.permTrace_epoch_monotone' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.permTrace_epoch_monotone

/-- info: 'AVAFormal.CommitmentFulfillment.revocation_break_permanently_blocks_rule_u' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.revocation_break_permanently_blocks_rule_u

/--
info: 'AVAFormal.CommitmentFulfillment.dispatchStep_preserves_wellFormed' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.dispatchStep_preserves_wellFormed

/--
info: 'AVAFormal.CommitmentFulfillment.dispatchTrace_preserves_wellFormed' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.dispatchTrace_preserves_wellFormed

/--
info: 'AVAFormal.CommitmentFulfillment.dispatch_epoch_monotone_and_exclusion_blocks_stale_replay' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.dispatch_epoch_monotone_and_exclusion_blocks_stale_replay

/--
info: 'AVAFormal.CommitmentFulfillment.cross_track_single_dispatch_and_production_exclusion' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.cross_track_single_dispatch_and_production_exclusion

/--
info: 'AVAFormal.CommitmentFulfillment.produced_corrections_preserve_original_record_and_history' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.produced_corrections_preserve_original_record_and_history

/-- info: 'AVAFormal.CommitmentFulfillment.derivation_three_state_exclusive_and_exhaustive' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.derivation_three_state_exclusive_and_exhaustive

/--
info: 'AVAFormal.CommitmentFulfillment.notice_derivation_exceeding_64_hops_fails_closed_unknown' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.notice_derivation_exceeding_64_hops_fails_closed_unknown

/--
info: 'AVAFormal.CommitmentFulfillment.notice_derivation_non_narrowing_from_vested_fails_closed_unknown' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.notice_derivation_non_narrowing_from_vested_fails_closed_unknown

/--
info: 'AVAFormal.CommitmentFulfillment.causal_transition_window_resolves_equal_timestamps_deterministically' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.causal_transition_window_resolves_equal_timestamps_deterministically

/--
info: 'AVAFormal.CommitmentFulfillment.noticeTrace_preserves_original_records_and_corrections' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.noticeTrace_preserves_original_records_and_corrections

/--
info: 'AVAFormal.CommitmentFulfillment.voidNotice_preserves_original_record_and_stops_delivery' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.voidNotice_preserves_original_record_and_stops_delivery

/-- info: 'AVAFormal.CommitmentFulfillment.evaluateRule_strict_priority_1_to_15' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.evaluateRule_strict_priority_1_to_15

/-- info: 'AVAFormal.CommitmentFulfillment.evaluateRule_emptyFacts_fails_closed' depends on axioms: [propext] -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.evaluateRule_emptyFacts_fails_closed

/-- info: 'AVAFormal.CommitmentFulfillment.evaluateRule_monotone_approval_and_assessment' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.evaluateRule_monotone_approval_and_assessment

/-- info: 'AVAFormal.CommitmentFulfillment.witness_revocation_epoch_blocks_rule_u_after_restore' does not depend on any axioms -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.witness_revocation_epoch_blocks_rule_u_after_restore

/--
info: 'AVAFormal.CommitmentFulfillment.witness_dispatch_guard_exclusion_epoch_and_append_only_correction' depends on axioms: [propext,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.witness_dispatch_guard_exclusion_epoch_and_append_only_correction

/--
info: 'AVAFormal.CommitmentFulfillment.witness_notice_three_state_causal_window_and_voiding' depends on axioms: [propext,
 Classical.choice,
 Quot.sound]
-/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.witness_notice_three_state_causal_window_and_voiding

/-- info: 'AVAFormal.CommitmentFulfillment.witness_portable_rule_priority_fail_closed_and_monotonicity' does not depend on any axioms -/
#guard_msgs in #print axioms AVAFormal.CommitmentFulfillment.witness_portable_rule_priority_fail_closed_and_monotonicity

/-! ## Section 2: Machine-Readable `#print axioms` Output for CI Verification (78/78 Theorems) -/

-- Axiom 4: Recognised-State & Causal Dependency DAG (15 theorems)
#print axioms AVAFormal.Axiom4.checkWorklist_mem_valid
#print axioms AVAFormal.Axiom4.dependsOn_in_passing_worklist
#print axioms AVAFormal.Axiom4.transitive_upstream_loss_forces_not_current
#print axioms AVAFormal.Axiom4.chain_consumes_fuel
#print axioms AVAFormal.Axiom4.traversal_bound_overflow_fails_closed
#print axioms AVAFormal.Axiom4.live_reliance_blocked_when_not_current
#print axioms AVAFormal.Axiom4.kernelStep_preserves_history_prefix
#print axioms AVAFormal.Axiom4.kernelTrace_preserves_history_prefix
#print axioms AVAFormal.Axiom4.upstream_transition_never_mutates_descendants
#print axioms AVAFormal.Axiom4.checkWorklist_frame
#print axioms AVAFormal.Axiom4.fresh_reverification_restores_live_reliance
#print axioms AVAFormal.Axiom4.witness_valid_chain_is_current
#print axioms AVAFormal.Axiom4.witness_voiding_root_breaks_leaf_without_mutating_history
#print axioms AVAFormal.Axiom4.witnessDeepChain_has_chain
#print axioms AVAFormal.Axiom4.witness_65_hop_chain_fails_closed

-- Axiom 5: Decision, Allocation & Fenced-Execution Separation (15 theorems)
#print axioms AVAFormal.Axiom5.decision_cannot_consume_or_complete
#print axioms AVAFormal.Axiom5.consumption_requires_approval_live_support_window_and_binding
#print axioms AVAFormal.Axiom5.consume_impossible_at_or_after_expiry
#print axioms AVAFormal.Axiom5.consumed_preserved_step
#print axioms AVAFormal.Axiom5.consumed_preserved_star
#print axioms AVAFormal.Axiom5.no_double_consumption
#print axioms AVAFormal.Axiom5.consumed_meaning_preserved_star
#print axioms AVAFormal.Axiom5.split_retry_admissible_iff_failed_no_effect
#print axioms AVAFormal.Axiom5.freezing_report_sets_frozen
#print axioms AVAFormal.Axiom5.freezing_report_retires_distinct_live_attempt
#print axioms AVAFormal.Axiom5.frozen_preserved_step
#print axioms AVAFormal.Axiom5.frozen_preserved_star
#print axioms AVAFormal.Axiom5.uncertain_report_permanently_blocks_retry_and_completion
#print axioms AVAFormal.Axiom5.witness_failed_no_effect_recovery_reaches_completion
#print axioms AVAFormal.Axiom5.witness_exact_expiry_blocks_consume

-- Axiom 6: Corrigible Persistence & Non-Rewriting History (14 theorems)
#print axioms AVAFormal.Axiom6.corrStep_preserves_history_prefix
#print axioms AVAFormal.Axiom6.corrTrace_preserves_history_prefix
#print axioms AVAFormal.Axiom6.realised_effect_never_erased
#print axioms AVAFormal.Axiom6.corrStep_preserves_existing_records
#print axioms AVAFormal.Axiom6.corrTrace_preserves_existing_records
#print axioms AVAFormal.Axiom6.obstructive_domain_blocks_ordinary_transitions
#print axioms AVAFormal.Axiom6.affirmed_and_targetChanged_mutually_exclusive_non_procedure
#print axioms AVAFormal.Axiom6.independent_source_repair_reachable_under_total_obstruction
#print axioms AVAFormal.Axiom6.independent_non_compensate_review_reachable_under_obstruction
#print axioms AVAFormal.Axiom6.conflicted_actor_excluded_from_independent_review
#print axioms AVAFormal.Axiom6.compensation_authority_and_settlement_barrier
#print axioms AVAFormal.Axiom6.screening_and_neutral_outcomes_record_no_merits_finding
#print axioms AVAFormal.Axiom6.witness_independent_repair_beats_captured_domain
#print axioms AVAFormal.Axiom6.witness_compensation_barrier_and_separate_settlement

-- Hierarchical Delegation: Bounded Sub-Delegation Invariants (13 theorems)
#print axioms AVAFormal.HierarchicalDelegation.delegStep_preserves_wellFormed
#print axioms AVAFormal.HierarchicalDelegation.delegTrace_preserves_wellFormed
#print axioms AVAFormal.HierarchicalDelegation.depth_bounded_and_chain_terminates
#print axioms AVAFormal.HierarchicalDelegation.strict_parent_order_and_dag_acyclicity
#print axioms AVAFormal.HierarchicalDelegation.ancestor_monotonic_narrowing
#print axioms AVAFormal.HierarchicalDelegation.ancestor_iff_mem_chainIds
#print axioms AVAFormal.HierarchicalDelegation.subtree_quota_conservation
#print axioms AVAFormal.HierarchicalDelegation.exhausted_ancestor_blocks_descendant_execution
#print axioms AVAFormal.HierarchicalDelegation.invalidation_persists_trace
#print axioms AVAFormal.HierarchicalDelegation.revoked_or_frozen_ancestor_permanently_blocks_subtree
#print axioms AVAFormal.HierarchicalDelegation.epoch_bump_permanently_blocks_subtree
#print axioms AVAFormal.HierarchicalDelegation.witness_multi_hop_narrowing_and_quota_conservation
#print axioms AVAFormal.HierarchicalDelegation.witness_revoke_freeze_and_epoch_bump_block_descendant

-- Commitment Fulfillment: Revocation Epochs, Dispatch Track Guard, Notice Derivation & Portable Rule v1 (21 theorems)
#print axioms AVAFormal.CommitmentFulfillment.permStep_epoch_semantics
#print axioms AVAFormal.CommitmentFulfillment.permTrace_epoch_monotone
#print axioms AVAFormal.CommitmentFulfillment.revocation_break_permanently_blocks_rule_u
#print axioms AVAFormal.CommitmentFulfillment.dispatchStep_preserves_wellFormed
#print axioms AVAFormal.CommitmentFulfillment.dispatchTrace_preserves_wellFormed
#print axioms AVAFormal.CommitmentFulfillment.dispatch_epoch_monotone_and_exclusion_blocks_stale_replay
#print axioms AVAFormal.CommitmentFulfillment.cross_track_single_dispatch_and_production_exclusion
#print axioms AVAFormal.CommitmentFulfillment.produced_corrections_preserve_original_record_and_history
#print axioms AVAFormal.CommitmentFulfillment.derivation_three_state_exclusive_and_exhaustive
#print axioms AVAFormal.CommitmentFulfillment.notice_derivation_exceeding_64_hops_fails_closed_unknown
#print axioms AVAFormal.CommitmentFulfillment.notice_derivation_non_narrowing_from_vested_fails_closed_unknown
#print axioms AVAFormal.CommitmentFulfillment.causal_transition_window_resolves_equal_timestamps_deterministically
#print axioms AVAFormal.CommitmentFulfillment.noticeTrace_preserves_original_records_and_corrections
#print axioms AVAFormal.CommitmentFulfillment.voidNotice_preserves_original_record_and_stops_delivery
#print axioms AVAFormal.CommitmentFulfillment.evaluateRule_strict_priority_1_to_15
#print axioms AVAFormal.CommitmentFulfillment.evaluateRule_emptyFacts_fails_closed
#print axioms AVAFormal.CommitmentFulfillment.evaluateRule_monotone_approval_and_assessment
#print axioms AVAFormal.CommitmentFulfillment.witness_revocation_epoch_blocks_rule_u_after_restore
#print axioms AVAFormal.CommitmentFulfillment.witness_dispatch_guard_exclusion_epoch_and_append_only_correction
#print axioms AVAFormal.CommitmentFulfillment.witness_notice_three_state_causal_window_and_voiding
#print axioms AVAFormal.CommitmentFulfillment.witness_portable_rule_priority_fail_closed_and_monotonicity
