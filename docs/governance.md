# Governance records and entry points

A **recognised state** records an authorised verifier's conclusion about a subject and object under a rule and within a scope. It can provide a basis for an action. For each later use, check the current status, the request and the receiving rule.

| Question | Record | Meaning |
| --- | --- | --- |
| What did the verifier accept? | [`AVAGovernanceKernel`](../src/core/AVAGovernanceKernel.sol) | The state links the object, evidence, authority and rule package. A state ID together with a transition ID identifies the occurrence used. |
| What did an actor choose? | [`AVADecisionRegistry`](../src/extensions/decisions/AVADecisionRegistry.sol) | A choice from a declared set of substantive and procedural options. |
| What was authorised? | [`AVARequestAllocation`](../src/extensions/requests/AVARequestAllocation.sol) | Approval commits the executor, action, parameters, burden and expiry of a request. |
| What happened? | The request, executor receipt and, for split execution, [`AVAExecutionLifecycle`](../src/extensions/requests/AVAExecutionLifecycle.sol) | Consumption, attempts, reports and completion answer different questions. For an external effect, reconcile the receipt with the system that performed the action. |
| What did a review establish? | [`AVACorrectionRegistry`](../src/core/AVACorrectionRegistry.sol) and the contract that opened the case | A finding has a scope and basis. The disposition determines what the originating contract may change. |

## From inspection to a usable occurrence

A request cites both the **state ID** of the assessment and the **transition ID** it relied on. Together they identify one occurrence. The diagram shows one possible path through Verification.

```mermaid
flowchart TB
    P["Provisional"] -->|Make challengeable| C["Challengeable"]
    C -->|Vest| V["Vested"]
    V -->|Authorised correction| D["Downgraded"]
    D -->|Authorised restoration| R["Restored"]
```

WorkOrder combines the first two records in one transaction and vests separately. The lower two transitions illustrate a possible **state** correction. WorkOrder itself challenges the **effect** and keeps the state vested.

Suppose the same state was vested at transition 12 and restored at 15. A request citing 12 still points to 12. It cannot use 15 as a substitute. A new use must pass the [current support checks](spec/protocol-spec.md#22-verification-and-state-transitions-sm-verify), including scope and evidence.

## Decisions and execution

Attribution identifies a candidate claim. Verification records the authorised assessment. `formChallengeableState` records formation at `Provisional` and a separate transition to `Challengeable` in one call. Vesting has its own authority check.

**Allocation** records the response an authorised actor chooses under the applicable rule. For a substantive response, identify one or more recognised states that jointly support the proposed use. The request binds each state to its current transition. If one set of states fails the support check, another may still qualify. A procedural response, such as asking for more evidence, follows its own rule.

When using the optional decision registry, define a finite catalogue of responses and the evidence each requires. The registry filters those responses by policy and caller authority.

- A substantive `choose` requires a matching execution request. It calls `approveFromDecision` in the same transaction. The choice and approval have distinct records.
- A procedural choice takes no execution request.

For a single response, an application can approve a request directly without installing the decision registry. [WorkOrder](../examples/independent-app/README.md) uses this route to close an order. [Agent advice](decisions-agents.md) alone grants no authority.

### Authority after approval

For the optional batch path, see [which conditions survive approval](commitment-fulfillment.md). The following checks apply to the standard request path.

New approvals require current authority. Requests retain the original authority ID and its role. A replacement subject receives a different ID, even for the same account and role.

| Operation | Checks at that point |
| --- | --- |
| `consume` or `consumeSplit` | Check the executor, terms, time limit, support and approval. By default the original allocator must still have authority. The [approval policy](../src/extensions/requests/IAVAExecutionApprovalPolicy.sol) in the request's own package can retain the approval. It replaces only the allocator check. |
| Standard `complete` | The designated executor can record a nonzero effect hash once after consumption. A [later source correction](../test/RequestAllocation.t.sol) can coexist with this record. The call does not grant a fresh approval. |
| Split `consumeRecovery` or `completeAttempt` | Recheck the active request and live support, including the applicable approval policy. The lifecycle contract also checks the recovery or attempt. |

Activating a successor package [cannot add a retention policy to an earlier request](../test/RetainedAllocation.t.sol). The policy bound to that request can still evaluate current conditions.

Only a `FailedNoEffect` report can support a separately authorised recovery. `PartialEffect`, `OutcomeUnknown` and `ContradictoryEffect` block automatic retry. Follow the [external effects specification](spec/external-effects.md) to account for remaining obligations.

## Correction and history

Filing raises a question, and admission opens review. A finding on the merits requires evidence and an authorised assessment. A neutral disposition leaves the merits open.

### What survives a WorkOrder challenge?

```mermaid
sequenceDiagram
    participant L as Order ledger
    participant A as AVA
    Note over L,A: Manager approves closure
    L->>A: Consume approval
    L->>L: Close once
    L->>A: Record effect hash
    Note over L,A: Participant challenges effect
    Note over A: Reviewer records<br/>a limited finding
    Note over L,A: Original receipt retained
```

The ledger consumes the approval, closes the order and reports the effect in one transaction. A participant then files a challenge with new evidence. In this example the inspector also has authority to resolve the challenge and finds that the first inspection omitted a limitation. The original receipt still shows what happened. Compare [the saved records](getting-started-minimal.md#follow-one-order).

Choose the target of review before deciding what to change.

| Target | What a correction can do |
| --- | --- |
| Recognised state | Append a transition that changes whether later work can rely on the original assessment. |
| Allocation | Change the approval while retaining the recognition that supported it. |
| Effect | Establish a finding about what happened while preserving the original receipt. |

A correction alone moves no funds. Compensation requires separate authority, funding and payment.

## On-chain vs off-chain boundary

The [architecture](architecture.md) assigns checks to the contracts, SDK, application and deployment. Drafts can remain in application storage. Signed receipts can establish attribution under the selected signature policy. When a contract must enforce a decision, use its governed entry point and supply the required evidence. See [record storage and reliance](offchain-substrate.md).
