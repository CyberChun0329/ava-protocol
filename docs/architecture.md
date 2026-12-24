# AVA architecture

Start with an action other people will rely on. In [WorkOrder](../examples/independent-app/README.md), the executor must show that a specific inspection supports closing one order and that a manager approved exactly that closure.

[Meaning of a record](#what-a-recognised-state-means) · [Components](#choose-where-to-enforce-each-rule) · [Design checks](#seven-engineering-principles) · [Failure modes](#trust--failure-model)

## What a recognised state means

A **recognised state** records an assessment under a rule within a defined scope. Before relying on it, a later request must establish that the assessment still applies and covers the proposed response. In [WorkOrder](../examples/independent-app/README.md), accepting a repair report can support closing one order. Using it to certify the equipment would raise a different question.

**Attribution -> Verification -> Allocation** separates a claim, its assessment and the decision that assessment can support. These stages can occur at different times. A verification can stand on its own, and several recognised states can jointly support one decision.

| Question | Application responsibility | Protocol record |
| --- | --- | --- |
| Attribution. What claim is being assessed and for whom? | Identify the object, subject, evidence and proposed use. Define what the commitments mean. | [Evidence receipt](../src/core/AVAEvidenceRegistry.sol) and [governed object](../src/core/AVAGovernanceKernel.sol) |
| Verification. What can be accepted? | Supply the assessment criteria, authorised verifier and applicable evidence policy. | A `RecognisedStateRecord` with its status and transition history. Only eligible occurrences can support later use. |
| Allocation. Which response can this actor select? | Specify permitted responses, evidence burden and procedural alternatives. | A [decision](../src/extensions/decisions/AVADecisionRegistry.sol) where an option is selected, and a [request approval](../src/extensions/requests/AVARequestAllocation.sol) for an executable action. |

Execution consumes the approval according to its terms. A later review can separately address the recognition, the decision or an effect. The [governance guide](governance.md) explains when each check runs and which records remain available.

## Choose where to enforce each rule

The application can send a transaction directly or through the optional service. Both routes reach the same contracts. Arrows show one way to submit work. Reads can go directly to an RPC endpoint or through the service index.

```mermaid
flowchart TB
    App["Application<br/>Evidence and signers"] --> SDK["TypeScript SDK<br/>Build and verify calls"]
    SDK -->|Direct| EVM["EVM network"]
    SDK -->|Signed bytes| Service["Local Service<br/>Relay and index"]
    Service --> EVM
    EVM --> Core["Core<br/>Authority and states"]
    EVM --> Ext["Extensions<br/>Requests and review"]
    Ext -->|Check support| Core
    EVM --> Batch["Optional batch settlement"]
    Batch -->|Read permissions and assessments| Core
    Batch --> Guard["Dispatch guard"]
    Batch -->|When configured| Notices["Notice ledger"]
```

The [Agent SDK](../packages/ava-agent-sdk/README.md) can advise the application before signing. A policy that must hold for **every** caller belongs at the contract entry point, including calls that bypass the service.

- **Core contracts** record identities and permissions, versioned packages, evidence references, objects, assessments, dependencies and independent review cases. They enforce the checks at their own entry points.
- **Extensions** add particular operations, such as choosing among responses, consuming an approval, handling a challenge or accepting a delegated signature. Install the modules your application needs and verify their bindings.
- **Application** defines the domain rules, controls disclosure and chooses who signs. For an external action it must [control every route to the effect](spec/external-effects.md).
- **SDK and service** prepare calls, verify receipts and help applications read related records. The service can also store encrypted material. A transaction can attest only to what its contract checked and recorded.
- **Operators** choose the [chain, observers and finality rules](trust-tiers.md), associate accounts with responsible parties and maintain the access needed for correction.

### When an approval outlives a role

An application can use the [standard request path](governance.md#authority-after-approval) for individual actions. For a batch of commitments, it can install the [fulfilment extensions](commitment-fulfillment.md). A **permission epoch** counts revocations of one permission for one role in one application. The same current permission can have two different histories. A rule can use that difference to decide whether an earlier approval still holds.

| Where | What it establishes | What remains with the application |
| --- | --- | --- |
| SDK rule evaluator | The result for the facts supplied by the caller | Obtain those facts from a consistent source and identify missing information. |
| Batch settlement | The authorised batch passed the configured checks at settlement. | Keep the original decision, signed inputs and data needed to prove an item. |
| Dispatch guard | Participating routes agree on which attempt owns the obligation. | Require every producer to use the guard and reconcile external receipts. |
| Notice ledger | A notice was recorded, with separate times for delivery and closure when known. | Identify the recipient, send the notice and retain delivery evidence. |

The evaluator also runs offline. Recording a batch with these contracts requires an EVM deployment. A chain receipt alone cannot tell you whether a repair shop delivered a part.

## Seven engineering principles

The [specification](spec/protocol-spec.md#3-axiom-admission-rule--seven-core-axioms) calls these principles axioms. Each has a contract check within its scope. Some also depend on software or deployment conditions. The [traceability matrix](spec/traceability-matrix.md) identifies the source and tests for each clause.

| Principle | What to check | If Violated |
| --- | --- | --- |
| 1. Identity–Authority Decoupling | Identify the account, canonical subject, role and permitted action separately. | A new role holder may be credited with an earlier decision. |
| 2. Rule revisions | Pin a verified package. Once sealed, route revisions through its controller and retain the previous package. | A later policy may be mistaken for the rule under which a claim was accepted. |
| 3. Evidence and disclosure | Distinguish a commitment, current availability and permission to read the material. | A reader may mistake a stored hash for available evidence or permission to disclose it. |
| 4. Recognition and dependencies | Pin each source by state and transition. Check that the exact occurrence remains current. | A later restoration may be used as though it were the original assessment. |
| 5. Decision and effect | Record what was approved, when the approval was consumed and what the executor actually reported. | Retrying after an uncertain effect may duplicate it. |
| 6. Correction and history | Retain each earlier record and link the finding, disposition and any remedy to the correct target. | A changed status may hide an outstanding payment or a completed action. |
| 7. Tiered Substrate & Bounded-Actor Extension | Choose the record type and check the actor's authority at the point of use. | A signed statement or model recommendation may be treated as an executable approval. |

## Trust & Failure Model

**Live-authority gate vs. historical-checkpoint audit.** A valid signature at a historical block answers a question about that block. New decisions require current authority. [Authority after approval](governance.md#authority-after-approval) explains when a previously approved request can proceed after a role change.

**Canonical-block observation.** Pass one verified block reference through related reads and check the block hash again before relying on the result. If the block changed, discard the combined result. If an RPC read fails, the result remains unknown. Check [transaction identity and recovery](transaction-recovery.md) before considering any new submission.

**Missing evidence and uncertain effects.** A commitment alone cannot establish that evidence is available. An unavailable report can justify a procedural response where the rules permit one. In split execution, only `FailedNoEffect` can support an authorised recovery. Record an uncertain outcome and reconcile it before taking further action.

**Independent review.** A registered, pending case can use an independent path when ordinary policy hooks block resolution. Review still requires a bound origin, a currently authorised reviewer without a prohibited conflict, and the evidence or other conditions for the selected disposition. For independent repair, `applyAuthorisedCorrection` can void an eligible source only during that review and at the expected transition.

## Four boundaries outside Core

The [protocol specification](spec/protocol-spec.md#4-extension-boundaries-and-release-checks) assigns four responsibilities to extensions and their callers. For example, Core calls the configured [transition guard](../src/core/interfaces/IAVATransitionGuard.sol) to check a transition. The application sets the deadline and arranges for a caller to act on it.

| Concern | Where the work happens |
| --- | --- |
| `BND-1` Liveness, Timers & SLA Escalation | [Guards, leases and keepers](liveness-extensions.md) implement deadlines and escalation. A caller must trigger each on-chain step. |
| `BND-2` Cross-kernel reliance | [Source attestations and evidence policies](cross-kernel-recognition.md) bind an origin and a freshness window. Recent synchronisation with a source does not establish inclusion of a particular record in its latest checkpoint. |
| `BND-3` Delegation | [`AVADelegationRegistry` and `AVADelegatedAccount`](agent-delegation.md) implement single-hop mandates. [Hierarchical delegation](hierarchical-delegation.md) adds bounded subdelegation. [Agent advice](decisions-agents.md) is separate from permission to sign or act. |
| `BND-4` Multi-Triad Workflow Algebra & Agent Space Runtime | The [workflow SDK](workflow-runtime.md) evaluates dependencies, branches and quorum rules. The host decides when to run eligible work and must honour pauses. |

**Next step.** [Follow one order](getting-started-minimal.md#follow-one-order) to see the checks in a receipt. When designing an application, choose [where to keep each record](offchain-substrate.md) and [which controls to install](patterns/README.md). For a review, follow a clause from the [specification](spec/protocol-spec.md) to the [Lean model and its assumptions](spec/lean-traceability.md).
