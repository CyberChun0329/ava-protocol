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

### Prepare and settle

1. **Connect the contracts.** Use a matching 0.3.0 Core and [dispatch guard](../src/extensions/commitment/AVADispatchTrackGuard.sol). Deployment checks the [required interfaces](migration-guide.md#check-batch-and-notice-compatibility) and reverts with `InvalidCoreBinding` on a mismatch. Verify the deployed code and bindings separately.
2. **Set permissions.** Bind the [batch contract](../src/extensions/commitment/AVABatchCommitmentExtension.sol) to the application, workflow, rule package and disclosure policy. Register its route with the guard. Authorise the bridge to register evidence and objects, form recognised states and advance them to `Challengeable`. For automatic notices, configure producers and windows. See the [setup in the contract tests](../test/CommitmentExtensions.t.sol).
3. **Prepare each order.** Keep one obligation ID across routes. Preserve the original actor and subject, permission epoch, assessment occurrence, terms, scopes, deadlines and expected effect. The application checks these facts against the original decision. The batch authoriser attests to them. Transaction inputs can become public.
4. **Check the settlement.** The signature binds the package, batch data and expected handoff epochs. `settleBatch` checks the authoriser, signature, active package and orders under the rules in force at settlement. Check the configuration in the canonical receipt. Keep the payload, item index and inclusion proof.
5. **Resume deferred notices.** For each origin flagged by `BatchNoticeMaterializationDeferred`, call `tryMaterializeNoticesForOrigin`. Use [measured gas](performance-benchmarks.md#optional-batch-costs) to choose a practical batch size.

### Review one item

A reviewer can use `materializeLeaf` to create a challengeable recognised state for a single item. The contract verifies the inclusion proof, checks the attempt and effective production record against the guard, and enforces the recorded challenge window when nonzero. Inspect `dependencyPinned` in `LeafMaterialized`.

| Origin check | Result |
| --- | --- |
| The assessment is live and verifiable. | The contract pins `(originStateId, originTransitionId)` in `AVARecognitionDependencies`. |
| The origin is confirmed stale or missing (`UnknownReference`), a source or ancestor package has verified identity or application drift (`hasVerifiedPackageDrift`), or adding this dependency would exceed the 64-edge traversal limit. | The item remains open to review with `dependencyPinned = false`. The record alone cannot establish that the original assessment is current. |
| The origin read fails or returns malformed data (`OriginReadFailed`), a rule module cannot be read, or an evidence policy reports an unexpected error. | The transaction reverts. Resolve the read failure and retry. |

The bridge registers the item. Keep the original actor’s evidence so the reviewer can [challenge the assessment](governance.md#correction-and-history).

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

Use `noticeWindowForTransition` to find the policy at the change, even when two changes share a timestamp. The notice ledger follows up to 64 transitions of the origin state by reading one kernel link at a time with `getRecognisedStateTransitionLink`. Other states and applications do not use that allowance.

| Derivation | What it means | Next step |
| --- | --- | --- |
| `DERIVATION_TRIGGERED` | There is an effective notice record or a verified narrowing transition. | Check `recorded`, `owed` and `windowConfigured` before acting. |
| `DERIVATION_NOT_TRIGGERED` | This input establishes no duty. Examples include a confirmed missing or mismatched origin, an invalid trigger, an unchanged valid assessment or a voided notice. | Check that you supplied the intended occurrence and trigger. |
| `DERIVATION_UNKNOWN` | The history exceeds the search window, a read failed, or evidence, dependencies or an intervening transition leave the effect uncertain. | Keep the case open for an independent history check. |

A freeze, restoration or return to `Challengeable` can leave the answer unknown. An unchanged `Vested` reference can also be insufficient if its evidence or dependencies have become unusable. Where the binding supports `fetchSourceStateTuple`, the contract checks those conditions before reporting an unchanged assessment.

If `recorded` is true, check the existing record. A closed notice can still report `DERIVATION_TRIGGERED`. If the duty is unrecorded and `windowConfigured` is false, `dueAt = 0` means the deadline is unresolved. The duty can still be owed. Verify the applicable terms before recording a deadline.

For an unrecorded duty, choose the entry that matches the evidence.

- **Known narrowing transition and applicable window.** An authorised administrator, producer or resolver can call `materializeNoticeForTransition(obligationId, originStateId, originTransitionId, triggerTransitionId, recipientHash)`. The contract derives the deadline and rejects a missing window with `NoticeWindowNotConfigured`.
- **Duty established separately.** An authorised administrator or resolver can call `recordNoticeObligation(obligationId, triggeredAt, dueAt, recipientHash)` with the verified times.

Both entries reject a second record with `NoticeAlreadyRecorded`. If a submission result is unknown, read the record by obligation ID before retrying. The application handles indirect dependencies and delivery.

Keep the trigger time, due time, actual delivery time and closure time separate. If the manager was notified on Monday and the operator recorded it on Tuesday, Monday determines whether delivery was timely. Use `deliverNoticeWithProof` with Monday's delivery time and the evidence reference; the contract records Tuesday's block time as the closure time.

Initial notice bounds (`triggeredAt`, `dueAt`) in `notices` are never overwritten. A first pre-correction delivery updates delivery and closure fields in place on `notices`; `recordNoticeCorrection` and any post-correction delivery append an entry to `noticeCorrections` without modifying `notices` or prior corrections. `getNoticeState` and `effectiveNotice` report the latest effective state (`voided` and `latestCorrectionId`).

Pass `effectiveNotice(obligationId)` or the mapped `getNoticeState` tuple to [`evaluateNoticeLifecycle`](../packages/ava-sdk/README.md#batch-settlement-and-notice-records). The SDK guide explains how to map each field and interpret missing evidence.
