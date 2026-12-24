# Can an earlier approval still be fulfilled?

A manager approved an order for a replacement part. The supplier has yet to ship it. The manager then loses purchasing authority. May the supplier ship the part? Who must be told if the original inspection changes?

Answer those questions separately. The **recognised state** records what the inspector accepted for a particular purpose. The approval identifies the action the manager authorised. The order records what the organisation owes. Keep the original state and transition IDs, the decision, its terms and the evidence of authority at selection.

This guide describes the optional batch extension. The [WorkOrder example](../examples/independent-app/README.md) uses the [standard request path](governance.md#authority-after-approval), which has its own execution policy. Installing the SDK leaves that policy in place.

## Choose what must still hold

Assume the same subject remains active, the order is within its time window and all other checks pass. Only the role's permission changes.

| Rule | Permission revoked | Permission restored before settlement |
| --- | --- | --- |
| Standing (`S`) | Proceed | Proceed |
| Live (`L`) | Stop | Proceed |
| Uninterrupted (`U`) | Stop | Stop |

**Standing** retains the approval at selection. Set `requireActiveSubjectOnS` if the original subject must still match and remain active. **Live** checks that subject and its current permission. **Uninterrupted** also compares the current revocation epoch with the epoch at selection.

Use [`readPermissionState`](../packages/ava-sdk/README.md#check-the-installation) for the same application, role and action at both points. A change from allowed to denied increments the epoch. Restoring access leaves it unchanged. A role can keep its permission while the person holding it changes, so check subject identity separately.

**Decide when to check the assessment.** With `at_selection`, an earlier order can survive a later change to the inspection. With `at_execution`, the exact original occurrence must still be current and vested at settlement, with its evidence still available and its recorded dependencies still current. A second inspection with the same conclusion has a different history. Neither option grants permission to place a fresh order.

**Check for a stay.** A stay pauses fulfilment of an obligation, its case or its enclosing scope. Restoring the manager's role leaves the stay in force. The batch checks its time window at settlement, including both endpoints. A pause does not extend the deadline.

[Try the rules offline](../packages/ava-sdk/README.md#try-a-rule-without-a-chain) · [Read the rule definitions](../src/extensions/commitment/AVACommitmentRuleLib.sol)

## Settle a batch

Use this path for orders that share a rule configuration and can settle together. If one enabled order fails a check, the transaction reverts. Keep the standard path for work that needs an individual Core record from the outset.

1. **Configure the installation.** Use a matching 0.2.0 Core installation and [dispatch guard](../src/extensions/commitment/AVADispatchTrackGuard.sol). At deployment, `AVABatchCommitmentExtension` probes `AVAAuthorityMatrix.permissionState`, `AVAGovernanceKernel.fetchSourceStateTuple`, `AVACoreRulePackageRegistry.hasVerifiedPackageDrift`, and `AVADispatchTrackGuard.effectiveProducedRecord` (and optional `AVANoticeObligationExtension` probes `AVAGovernanceKernel.getRecognisedStateReference` and `AVAGovernanceKernel.getRecognisedStateTransitionLink`), reverting with `InvalidCoreBinding` if any required probe or binding fails (such as a zero-ID probe not reverting with `UnknownReference(0)`). Verify deployed bytecode and bindings separately (see [migration guide](migration-guide.md)). Bind the [batch contract](../src/extensions/commitment/AVABatchCommitmentExtension.sol) to the application, workflow, rule package and disclosure policy, register its route with the dispatch guard, authorise the bridge subject to register evidence, register governed objects, form recognised states and advance them to challengeable, and configure notice producers and windows if needed. The [contract tests](../test/CommitmentExtensions.t.sol) show the wiring.
2. **Prepare the orders.** Give each obligation a stable ID across routes. Preserve the selected terms, expected effect, original actor and subject, permission epoch, assessment occurrence, scopes and deadlines. The batch authoriser attests to the supplied formation facts. The application must establish that they match the original decision. Public transaction data can reveal the inputs.
3. **Submit and verify.** The signature binds the package, batch data and expected handoff epochs. It leaves the approval and assessment settings open to change before inclusion. `settleBatch` checks the authoriser, signature, active package and order conditions under the rule active at settlement. Resume any deferred origins emitted via `BatchNoticeMaterializationDeferred` with `tryMaterializeNoticesForOrigin`, and size batches against measured gas rather than wire or auto-notice caps (see [optional batch costs](performance-benchmarks.md#optional-batch-costs)). Check the canonical receipt and the recorded rule configuration. Keep the payload, item index and inclusion proof available for review.
4. **Review an item.** `materializeLeaf` uses an inclusion proof to create a challengeable recognised state for one item. It checks the attempt and effective produced state against the guard, enforces the batch's recorded challenge window when nonzero, and pins `(originStateId, originTransitionId)` in `AVARecognitionDependencies` whenever the origin assessment is live and verifiable (`dependencyPinned` in `LeafMaterialized`). Unavailable or malformed origin reads (`OriginReadFailed`), failed rule-module reads, and unexpected evidence-policy errors revert so the caller can retry. If the origin is confirmed stale or missing (`UnknownReference`), an origin or ancestor rule package has verified identity or application-ID drift (`hasVerifiedPackageDrift`), or Core dependency traversal (`MAX_TRAVERSAL = 64`) is full, `materializeLeaf` registers an unpinned leaf (`dependencyPinned = false`) so review and challengeability remain available. The bridge registers this record; preserve the original actor's evidence separately so a reviewer can [challenge the assessment](governance.md#correction-and-history).

**Before changing rules**, account for signed batches that have yet to settle. If a specific setting must hold, keep it in force through settlement or let the pending signatures expire first. Checking the receipt reveals which rule applied after the fact.

**Before replacing a package**, [protect open review windows](migration-guide.md#keep-batch-items-open-to-review). Materialising an item creates new Core records and requires the bound package to remain active.

## Did the part ship?

Settlement records a dispatch. The supplier's receipt establishes shipment under the application's own evidence rules. All routes that can produce the effect must honour the same guard. If a stay can still intervene before shipment, enforce it at that last control point too.

| What the operator knows | Next action |
| --- | --- |
| The route was claimed but nothing was dispatched | Release the claim for handoff. Read the new handoff epoch before signing again. |
| A dispatch occurred and the outcome is unknown | Reconcile with the supplier using the original obligation ID. Keep other routes blocked. |
| An authorised review rules out any effect from the dispatched attempt | Record formal exclusion with its reason before handing off. An old signature carries the previous epoch. |
| Shipment is confirmed | Record the effect hash and actual occurrence time with `markObligationProduced`. Original records remain immutable; if a produced report must later be amended, disputed, or voided and reopened, an authorised administrator or resolver appends a correction via `recordProducedCorrection` while `effectiveProducedRecord` reports the current effective state. |

See [external effects](spec/external-effects.md) for the assumptions behind recovery and duplicate prevention.

## Does anyone still need notice?

An order may remain payable even when the earlier assessment no longer supports new work. In that case the original decision maker may still need to know about the change.

A set bit in `BatchSettled.noticeMask` flags an item for review. Check the [notice ledger](../src/extensions/commitment/AVANoticeObligationExtension.sol) by obligation ID. Automatic recording needs a configured extension, an authorised producer and an applicable window. If the record is absent, inspect the source transition and its policy before deciding whether notice is due.

Use `noticeWindowForTransition` to find the policy in force at the change, even when two changes share a timestamp. On-chain derivation walks the origin state's own per-state transition chain (`AVAGovernanceKernel.getRecognisedStateTransitionLink`) up to 64 transitions on that state, so unrelated activity in other states or applications cannot displace or starve notice derivation.

Derivation returns one of three states:

| Status | Condition | Operator action |
| --- | --- | --- |
| `DERIVATION_NOT_TRIGGERED` | Verified invalid inputs, wrong-application state, confirmed `UnknownReference`, or a complete scan showing no narrowing transition. | No notice obligation is derived. |
| `DERIVATION_TRIGGERED` | A narrowing transition is found on the origin state's chain within 64 hops. | Materialise or inspect the notice record and follow its deadline. |
| `DERIVATION_UNKNOWN` | Unexpected Kernel read revert or malformed response, non-narrowing transition away from `Vested@originTransitionId` (such as `Restored`, `Frozen`, or `Challengeable`), or a chain exceeding 64 transitions on that state. | Keep unresolved until an independent history check settles it. |

If review establishes a notice duty after `DERIVATION_UNKNOWN`, an authorised administrator or resolver can call `recordNoticeObligation` (or `materializeNoticeForTransition` when an earlier valid narrowing transition is known) with the original trigger time, deadline and recipient hash, then read the record back; subsequent retries do not duplicate an existing obligation. The application handles indirect dependencies and delivery.

Keep the trigger time, due time, actual delivery time and closure time separate. If the manager was notified on Monday and the operator recorded it on Tuesday, Monday determines whether delivery was timely. Use `deliverNoticeWithProof` with Monday's delivery time and the evidence reference; the contract records Tuesday's block time as the closure time.

Initial records in `notices` are never overwritten. To amend or void a recorded notice or delivery, an authorised administrator or resolver appends a correction via `recordNoticeCorrection`, and `getNoticeState` / `effectiveNotice` report the latest effective state (`voided` and `latestCorrectionId`).

When evaluating notice status in `@ava-protocol/sdk`, pass `effectiveNotice(obligationId)` (or map the 11-value `getNoticeState` tuple including `closed`, `voided`, `dueAt`, and `latestCorrectionId`) to [`evaluateNoticeLifecycle`](../packages/ava-sdk/README.md#batch-settlement-and-notice-records):

- `evaluateNoticeLifecycle` requires explicit `exists`, `voided`, closure status, positive `triggeredAt`, and `dueAt` on existing records. Insufficient information (including invalid time bounds on closed or voided records) returns `state: 'unknown'`, `status: 'insufficient_info'`, and `nextAction: 'retry_read'`.
- A complete, open, unvoided notice with `dueAt < triggeredAt` and no confirmed or recorded delivery cannot be deferred. If `effectUnknown: true`, check whether delivery already occurred (`investigate_unknown_outcome`) before attempting another delivery. Otherwise, deliver now (`deliver_now`). See [batch settlement and notice records](../packages/ava-sdk/README.md#batch-settlement-and-notice-records) for the full input and output rules.
- Confirmed `voided` records return `state: 'voided'`, `status: 'voided'`, `owed: false`, and `nextAction: 'none'` (preserving effective `triggeredAt`, `dueAt`, and `latestCorrectionId`), unless `effectUnknown: true` is also set without a recorded delivery, which returns `state: 'unknown'`, `status: 'delivery_outcome_unknown'`, and `nextAction: 'investigate_unknown_outcome'`.
- Confirmed but unrecorded deliveries (`deliveryConfirmed: true`, `deliveryRecorded: false`, no positive `closedAt`) return `status: 'delivery_confirmed_unrecorded'` and `nextAction: 'reconcile_closure'`.
