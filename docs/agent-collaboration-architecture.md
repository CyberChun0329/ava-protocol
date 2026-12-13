# Who controls an agent's actions?

Use AVA contracts to check authority and record governance actions. Run model calls, task routing and escalation in the application. The application defines who is accountable, which decisions require review and which effects agents may request.

## 1. What AVA checks and what your application decides

| Capability | AVA components | Application responsibility |
| --- | --- | --- |
| **Identity and roles** | `AVAIdentityRegistry` binds an account, application and role to a subject. `AVAAuthorityMatrix` checks the account's permission for a role and action within the application. | Define roles, assign accountable subjects and select the people, groups or accounts that act for them. [Network profiles](trust-tiers.md) |
| **Separation of duties** | Core and extension interfaces allow policy modules to check authority, verification, transitions and allocation. | Define and enforce conflict, independence and recusal rules in the applicable modules. [Application patterns](patterns/README.md) |
| **Delegation** | The optional v1 extension provides single-hop delegation. The optional v2 extension adds bounded sub-delegation, inherited policy checks and shared L2 quota across each branch. Both validate L1 signatures without consuming an on-chain quota. | Opt in per action. Set the duration, depth where applicable and L2 use limits. Respond to compromised or retired keys by revoking mandates or bumping the principal epoch. [Single-hop delegation](agent-delegation.md), [Hierarchical delegation](hierarchical-delegation.md) |
| **Bounded model evaluation** | `@ava-protocol/agent-sdk` assesses declared predicates, choices and scores, records abstentions and prepares assessments for L1 signing. The optional `AVAOffchainAnchorExtension` can anchor a batch and materialize an eligible receipt. `AVAEvidenceRegistry.registerSignedEvidence` handles signed evidence registration. | Select providers, disclosure rules, thresholds and escalation paths. Decide which assessment results to rely on and when to obtain a signature, anchor a batch or materialize a receipt. [AI decision agents](decisions-agents.md) |
| **Quorum and dependencies** | `AVAGovernanceKernel.registerGovernedObjectWithDependencies` pins upstream recognition and transition IDs. `AVARecognitionDependencies` limits direct dependencies to 16 and bounds traversals at 64. | Define the quorum and who can contribute to it. Use a rule module to check independence and required support. Handle unusable upstream dependencies in the application. [Application patterns](patterns/README.md) |
| **Deadlines and leases** | Optional `AVALivenessGuard`, `AVALeasePolicy` and `AVAKeeperGateway` support cutoff checks, bounded leases and authorized timeout triggers. | Choose expiry outcomes and lease limits. If using a timeline feed, define when it is trusted. Arrange for keepers to submit timeout calls. [Deadlines, leases and keepers](liveness-extensions.md) |
| **Workflow orchestration** | The SDK reconciles dependencies, receipt revocations and configured mandate status at a canonical snapshot and can pause downstream steps. | Define the workflow graph, approved responses to failure and human checkpoints. [Workflow coordination](workflow-runtime.md) |
| **External effects** | `AVARequestAllocation` and `AVAExecutionLifecycle` record approval and split-execution attempts. Only `FailedNoEffect` admits authorized retry after a failure report. `FencedExecutionAdapter` supports application integration. | Route external calls through a gateway that checks the live attempt before acting. Keep downstream credentials behind the gateway and deduplicate effects atomically by `idempotencyKey` (AX5.4). [External effects](spec/external-effects.md), [Transaction recovery](transaction-recovery.md) |
| **Cross-kernel reliance** | Optional `AVACrossKernelAnchor` and `AVACrossKernelEvidencePolicy` use anchored proofs, freshness bounds and upstream revocation. | Select anchorers and freshness requirements, and operate relayers. [Cross-kernel recognition](cross-kernel-recognition.md) |
| **Audit and correction** | Corrections, challenges, remedies and rule evolution have separate contract entry points. The SDK and local service expose bounded views of the current record and indexed history. | Choose independent reviewers, fund any required compensation escrow and account for absent or truncated indexed history. [AVA Protocol Specification](spec/protocol-spec.md) |

## 2. Responsibilities by layer

An assessment can stay in application storage (L0), become a signed receipt (L1) or inform an on-chain decision (L2). [Choose the record type](offchain-substrate.md) according to what other parties need to verify. To act on an on-chain decision, the agent needs authority for the specific action.

The deploying institution assigns real-world accountability (AX1.3), controls credentials and decides how to mediate downstream tools (AX5.4). The [AVA Protocol Specification](spec/protocol-spec.md) labels requirements by where they are enforced.

## 3. Record which agent acted

Applications can publish an [actor manifest](patterns/README.md#3-actor-provenance-encoding-convention) with fields such as `model`, `version`, `promptHash` and `toolsetHash`.

- Store a pointer to the manifest in `SubjectRecord.uri`. Use a new subject if the application treats a model or prompt rotation as a change of actor.
- Bind evidence and its provenance in `EvidenceRecord.commitment` and identify its type with `evidenceTypeHash`. At object registration, use `GovernedObjectInput.metadataHash` for the metadata commitment. For a [scoped witness](spec/protocol-spec.md#21-attribution--scoped-witness-commitment-sm-attrib), that field must hold the scope hash.
- Use `explainRequestOnChain` in the SDK for canonical state. Local-service `explainRequest` and `impactOfCorrection` can include indexed history and report query limitations. With no synced index, `GET /v1/requests/:id/explain` returns HTTP 200 with live fields, `truncated: true` and an `index_not_synced` limitation. `GET /v1/recognitions/:id/impact` returns HTTP 503 with `index_not_synced`.
