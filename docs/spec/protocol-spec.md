# AVA Protocol Specification

This specification defines the records an AVA implementation must keep and the checks at each point of use. The [traceability matrix](traceability-matrix.md) links each clause to the reference implementation and its tests.

## 1. Scope and conformance

### 1.1 Normative Keywords

`MUST`, `MUST NOT`, `SHOULD` and `MAY` have the meanings given in RFC 2119 and RFC 8174.

### 1.2 Enforcement-Layer Classification

Each clause identifies who can enforce it. A deployment claiming a guarantee must satisfy the conditions in every layer on which that guarantee depends.

| Tag | Who checks it |
| --- | --- |
| `Contract-Enforced` | The specified contract or library at the relevant entry point, using the supplied inputs, on-chain records and installed policies. |
| `Off-Chain-Enforced` | The specified SDK, agent evaluator, service or custody component when the application uses that operation. |
| `Deployment-Constraint` | The application or operator, through configuration, access controls and operating procedures. |
| `Design-Convention` | Implementers and maintainers, through interface design, build checks and review. |

### 1.3 Conformance Profiles

State which components are enabled and which actions depend on them. A clause applies to each operation its component provides.

- **Core.** Implementations MUST enforce the Core portions of Sections 2 and 3, including identity, authority, rule packages, evidence, governed objects, state transitions, dependencies and the independent review registry. The time and continuation helpers apply where called.
- **Extensions.** An installation MUST satisfy the additional clauses for the extensions it enables. For example, `SM-ALLOC` governs request approval and consumption in the request extension. Its option selection rules apply when the decision registry is used. `SM-SPLIT` applies to requests declared for split execution. Anchored receipts, delegated accounts and cross-kernel evidence each require their own modules.
- **Software and operations.** Each enabled runtime component MUST satisfy its `Off-Chain-Enforced` requirements. Operators MUST meet the applicable deployment constraints. An installation claiming control over external effects must also meet `AX5.4`.

## 2. Recognition, decisions and effects

**Attribution -> Verification -> Allocation** separates three responsibilities.

- Attribution identifies the subject, object and proposed claim.
- Verification assesses the claim. A resulting *recognised state* may support a later action within its scope.
- Allocation decides what response, if any, to authorise. That decision requires its own authority.

A workflow may end with verification. A decision may draw on several assessments.

A record of a state and its current eligibility for a particular use are separate facts. The state ID identifies a history. A state ID paired with a transition ID identifies the occurrence cited by a request. The application defines the meaning of the claim, permitted use and burden of evidence.

### 2.1 Attribution & Scoped Witness Commitment (`SM-ATTRIB`)

- **`SM-ATTRIB`** (`Contract-Enforced`): Registration MUST bind `appId`, `workflowKey`, `packageId`, `objectTypeKey`, `objectCommitment`, `subjectId`, `evidenceReceiptId`, `disclosurePolicyId`, `metadataHash` and `authorityId` to the governed object. The kernel requires current caller authority, an active subject, an active disclosure policy and a verified active package. Object commitments MUST be unique within the application.
- For scoped witnesses, the application MUST commit `RecognitionScope(claimHash, useHash, burdenHash)` in `metadataHash` with `AVARequestAllocation.recognitionScopeHash`. The request extension checks the commitment against the supplied scope. The application policy interprets the claim and decides whether it supports this request.

### 2.2 Verification and state transitions (`SM-VERIFY`)

- **`SM-VERIFY`** (`Contract-Enforced`): The kernel MUST allow at most one `RecognisedStateRecord` per `(governedObjectId, stage)`. It MUST enforce [the transition graph](../../src/core/AVACoreTransitionRules.sol) below. Installed policies may impose additional conditions. A record in a preliminary status does not by itself establish a conclusion usable for a substantive response.

| Transition kind | Entry point | Allowed `fromStatus -> toStatus` |
| --- | --- | --- |
| `InitialFormation` | `formRecognisedState` | `None -> {Draft, Registered, Provisional, Challengeable}` |
| `Generic` | `transitionRecognisedState` (or atomic step 2 of `formChallengeableState`) | `Draft -> Registered`, `Registered -> {Provisional, Challengeable}`, `Provisional -> Challengeable`, `Challengeable -> Frozen`, `Frozen -> Challengeable` |
| `Vesting` | `vestRecognisedState` | `{Registered, Provisional, Challengeable} -> Vested` |
| `ChallengeCorrection` | `requestSourceBoundTransition` | `{Challengeable, Vested, Restored} -> {Downgraded, Voided}` |
| `Restoration` | `requestSourceBoundTransition` | `{Downgraded, Voided} -> {Challengeable, Restored}`, `Vested -> Restored` |
| `AuthorisedRepair` | `applyAuthorisedCorrection` | `{Challengeable, Vested, Restored} -> Voided` |

Use the same transition kind to find the required authority or guard.

| Transition kind | Authority or guard |
| --- | --- |
| `InitialFormation` | `ACTION_FORM_RECOGNISED_STATE`. Validates active object subject, dependencies, and workflow policy |
| `Generic` | `ACTION_TRANSITION_RECOGNISED_STATE`. Combined `formChallengeableState` MUST still write both `InitialFormation` and `Generic` transition records |
| `Vesting` | Distinct `ACTION_VEST_RECOGNISED_STATE` authority |
| `ChallengeCorrection` | Pinned package requester + deciding actor's `ACTION_RESOLVE_CHALLENGE` authority |
| `Restoration` | Pinned package requester + deciding actor's `ACTION_APPLY_RESTORATION` authority |
| `AuthorisedRepair` | Active `AVACorrectionRegistry` review. Bypasses historical domain guard, policy, and hook |

The pinned package requester can also relay `Generic` and `Vesting` through `requestSourceBoundTransition`. The kernel MUST check the requester identity, the exact head transition and the deciding actor’s current authority for the supplied action. The direct calls use the action keys in the table.

Each formation or transition MUST append an immutable `RecognisedStateTransitionRecord` and advance `lastTransitionId`. The prior transitions remain readable.

For [request support](../../src/extensions/requests/AVARequestSupport.sol), each cited occurrence MUST match the current head of a `Stage.Verification` state in `Vested` or `Restored` status. Restoring a state advances the head. The earlier occurrence remains in history.

The request extension checks the application and workflow, source and receiving packages, active source subject, object and evidence bindings, evidence usability and current dependencies.

- An exact request binds the object commitment to the request and uses the primary source’s package.
- A scoped request checks each committed scope and applies the receiving policy to the proposed use.

### 2.3 Allocation and execution

- **`SM-ALLOC`** (`Contract-Enforced`): The implementation MUST distinguish an option choice, approval of a concrete request, consumption and recorded completion whenever those operations occur. They can share a transaction.

1. **Selection.** `AVADecisionRegistry.choose` checks a proposed option against the policy, actor and declared support pool. A substantive response MUST have an explicit, nonempty finite set of current occurrences supporting that request. A procedural option follows the applicable procedure. Rejecting one set of witnesses does not establish that no valid set exists.
2. **Approval.** `AVARequestAllocation.approve` approves a specific request directly. For a substantive choice, `choose` MUST require a matching execution request and call `approveFromDecision` in the same transaction. A procedural choice MUST supply a zero execution request ID. The decision and the approval remain distinct. A request ID or a commitment alone confers no approval.
3. **Consumption.** `consume` and `consumeSplit` MUST require a current, unconsumed approval, live support, `block.timestamp < validUntil` and matching executor, response class and parameters hash. Cancelled, withdrawn or superseded requests cannot be consumed. The default rule rechecks the allocator's authority. An execution approval policy in the request's own package replaces that check alone.
4. **Completion.** After standard consumption, `complete` accepts a nonzero effect hash once from the specified executor. It records the result without repeating the approval check. Split `completeAttempt` rechecks the active request and support before calling the adapter. A real-world effect also requires controls in the system that performs it (`AX5.4`).

Consumption also blocks a second request with the same meaning. Within one chain and allocation contract, the key is `(appId, executor, responseClass, parametersHash)`. A fresh witness, changed burden or later deadline cannot authorise another consumption of that key. Commit a distinct occurrence in the parameters for legitimately recurring work.

- **`SM-SPLIT`** (`Contract-Enforced`): [`AVAExecutionLifecycle`](../../src/extensions/requests/AVAExecutionLifecycle.sol) MUST bind the executor's code and configuration hashes and the parameters hash before split consumption. Only one attempt may be live at a time.

`consumeSplit` opens the first attempt. The executor can still report an outcome after losing live support or authority.

Ordinary recovery is possible only if the latest report concerns the latest attempt and records `FailedNoEffect`. `authoriseRecovery` requires a reviewer with separate authority, distinct from both allocator and executor, and valid evidence and policy checks. `consumeRecovery` rechecks live eligibility and consumes the authorisation once. See [recovery conditions](external-effects.md).

A `PartialEffect`, `OutcomeUnknown` or `ContradictoryEffect` report, or any report submitted once the declaration is completed, MUST freeze the declaration permanently and retire any live attempt. The freeze prevents further retries and completions. It preserves all prior reports and effects.

### 2.4 Correction and independent review

- **`SM-CORR`** (`Contract-Enforced`): An allegation, an admission decision, a finding and a disposition MUST remain distinguishable. Each path MUST preserve the earlier state, approval and effect history.

The source challenge extension provides screening. A request or effect challenge follows the request extension's own admission rules. A pending case registered by a bound origin can proceed through independent review while it remains unresolved. A successful ordinary resolution and an independent disposition cannot both resolve the same pending case.

A substantive disposition MUST record or reference a `RecognisedFinding` with a claim, use scope and burden. `EvidenceUnavailable` and `TargetChanged` have their own conditions and leave the merits open.

A finding about an effect does not by itself change the source assessment. A correction that changes a recognised state’s status MUST append the appropriate transition. A new assessment goes through its own formation checks.

`AVACorrectionRegistry.review` requires a current `ACTION_REVIEW_CORRECTION` grant, a matching target version and a reviewer distinct from the original actor, challenger and affected actor. `registerReviewEvidence` supplies evidence for this specific case.

Independent source repair bypasses historical transition guards, policy and hooks only during an active review that withdraws an eligible source at the expected transition.

An award of compensation requires separate remedy authority. `fundCompensation` and `claimCompensation` record funding and payment separately from the award.

### 2.5 Event-time ordering

- **`SM-TIME`** (`Contract-Enforced`): [`AVAEventTime`](../../src/core/AVAEventTime.sol) MUST distinguish ordering two points from ordering a record relative to a checkpoint.

| Comparison | Different seconds | Equal seconds |
| --- | --- | --- |
| `compareSeconds` | `Before` or `After` | `Unknown` |
| `comparePoints` | Seconds establish order even across timelines. | A shared, nonzero verified timeline permits comparison of the positions, including `SamePoint`. Otherwise return `Unknown`. |
| `compareRecordedCut` | Require a matching nonzero recording stream first. Use seconds only within that stream. | Require the same stream and nonzero ordinal and checkpoint. An ordinal below the next ordinal at the cut is `Before`. At or above it is `After`. Missing prerequisites give `Unknown`. |

The caller establishes timestamp provenance and the validity of positions. A missing point position requires a zero timeline because zero itself is a valid position. `compareVerified` and `afterRecordedCut` rely on the caller to supply a common domain. Log positions order writes. An external event's actual time needs separate evidence.

## 3. Axiom Admission Rule & Seven Core Axioms

### 3.1 Axiom Admission Rule

Each axiom identifies a constraint that a contract can check for the operation in question. The other clauses state which parts of the same guarantee depend on software, applications or operators. The [profiles](#13-conformance-profiles) determine which modules contribute those checks.

For example, a contract can verify the registered subject and the permissions of a delegated account. Identifying an **Accountable Root Subject** in the real world and separating operational duties are deployment responsibilities (`AX1.3`).

### 3.2 Axiom 1 — Identity–Authority Decoupling

| Clause ID | Layer | Normative Requirement |
| --- | --- | --- |
| `AX1.1` | `Contract-Enforced` | The registry MUST distinguish the account, subject, role and action. The canonical subject is keyed by `(account, appId, roleKey)`. A permission is keyed by `(appId, roleKey, actionKey)`. |
| `AX1.2` | `Contract-Enforced` | Deactivating a subject or revoking a permission MUST take effect at the next live authority check. Past records MUST retain the original attribution. Each `(appId, roleKey, actionKey)` permission slot MUST pack `allowed` (bit `0`) with a monotonic `uint64 revocationEpoch` (bits `8..71`) that increments strictly on `true -> false` transitions, preserves its epoch across no-op writes and `false -> true` grants or restores, reverts with `InvalidState` instead of wrapping at `type(uint64).max`, and exposes factual state via `permissionState` and `revocationEpochOf` without modifying `PermissionConfigured`. |
| `AX1.3` | `Deployment-Constraint` | Operators MUST link each root subject to an accountable person or institution and keep execution separate from block production and protocol administration. See [role separation](../trust-tiers.md). |

### 3.3 Axiom 2 — Sealed Rule-Package Versioning

| Clause ID | Layer | Normative Requirement |
| --- | --- | --- |
| `AX2.1` | `Contract-Enforced` | Every package MUST bind its version, module addresses and `moduleIdentityHash()` commitments. Verified lookups MUST check those bindings. |
| `AX2.2` | `Contract-Enforced` | After `sealGovernance`, the controller and its identity MUST remain fixed. Only that controller can supersede the active package. The registry checks the exact revision commitment, a version increment of one and the same `compatibilityKey`. |
| `AX2.3` | `Contract-Enforced` | The [recognised revision controller](../../src/extensions/governance/AVARecognisedRuleGovernance.sol) MUST require a recognised proposal and ratification. Activation MUST verify and inherit the correction requester, guard and post-transition hook bindings in the same transaction. [Revision procedure](../migration-guide.md) |

### 3.4 Axiom 3 — Evidence, Continuation & Disclosure Separation

| Clause ID | Layer | Normative Requirement |
| --- | --- | --- |
| `AX3.1` | `Contract-Enforced` | Evidence MUST retain its commitment, metadata, disclosure policy reference and lifecycle history. Supersession preserves the original ID. Consumers opting into ordinary continuation MUST check every link against the admitted scope and commitment, exclude correction evidence and check the terminal receipt. `AVAEvidenceContinuation.resolve` allows at most 64 hops. |
| `AX3.2` | `Contract-Enforced` | The disclosure registry and enabled grant contracts MUST check the applicable policy and authority independently of the public recognition. A commitment grants no access. The custodian controls release of the material. |
| `AX3.3` | `Contract-Enforced` | Same-second comparisons MUST retain `Unknown` unless recording order can be established under `SM-TIME`. |
| `AX3.4` | `Off-Chain-Enforced` | The custody service MUST verify `writeVaultVersion === 2` before staging material. New records use key-committing AES-256-GCM with context-bound authenticated data, a derived key and a 32-byte commitment. The vault MUST authorise each read before decryption, including permitted legacy v1 reads. Denial or failure of the authorisation check MUST withhold the plaintext. |
| `AX3.5` | `Off-Chain-Enforced` | Sealed transfers MUST bind the recipient keys and transfer context using X25519 + ML-KEM-768. Recipients MUST reject legacy v1 vault transfers by default. See [explicit archive handling](../migration-guide.md#vault-v2-key-committing-rollout-order). |

### 3.5 Axiom 4 — Recognised-State & Causal Dependency DAG

| Clause ID | Layer | Normative Requirement |
| --- | --- | --- |
| `AX4.1` | `Contract-Enforced` | Each `RecognisedStateRecord` MUST preserve its object, evidence and rule package references. Every change of status MUST be traceable to an appended transition. |
| `AX4.2` | `Contract-Enforced` | A dependent object MUST pin exact `SourceOccurrence(recognisedStateId, transitionId)` references within its application. Each ancestor object ID must precede its dependent. The registry limits direct dependencies to 16 and traversal to 64. |
| `AX4.3` | `Contract-Enforced` | A dependency MUST fail the current-use check when its pinned transition is no longer the head, its source loses eligible status or its evidence becomes unavailable. Earlier descendant records MUST remain intact. |

### 3.6 Axiom 5 — Decision, Allocation & Fenced-Execution Separation

| Clause ID | Layer | Normative Requirement |
| --- | --- | --- |
| `AX5.1` | `Contract-Enforced` | An option choice, approval, consumption and completion MUST remain distinguishable, including when a call combines operations (`SM-ALLOC`). |
| `AX5.2` | `Contract-Enforced` | Consumption MUST meet the live support, approval, validity, exact terms and single-use conditions in `SM-ALLOC`, including across requests with the same meaning. |
| `AX5.3` | `Contract-Enforced` | Split execution MUST enforce `SM-SPLIT`. Only `FailedNoEffect` for the latest attempt can support a new recovery authorisation. |
| `AX5.4` | `Deployment-Constraint` | An external system MUST mediate every path to an effect and prevent duplicate application. See the [external effects specification](external-effects.md). |

### 3.7 Axiom 6 — Append-Only Corrections & Immutable History

| Clause ID | Layer | Normative Requirement |
| --- | --- | --- |
| `AX6.1` | `Contract-Enforced` | The origin MUST preserve prior recognition, Allocation and effect records. A substantive correction MUST link a scoped finding to its target. Changes of recognition status MUST append a transition. |
| `AX6.2` | `Contract-Enforced` | Screening and the neutral outcomes `EvidenceUnavailable` and `TargetChanged` MUST NOT establish a finding on the merits. |
| `AX6.3` | `Contract-Enforced` | Compensation MUST require `ACTION_AUTHORISE_REQUEST_REMEDY`. Funding and claiming are separate operations. The original effect remains in history. |
| `AX6.4` | `Contract-Enforced` | For a pending case satisfying `SM-CORR`, independent review and its purpose-bound evidence path MUST remain available despite obstruction by historical workflow hooks. Kernel repair additionally requires an active source withdrawal and matching eligible transition. |

### 3.8 Axiom 7 — Tiered Substrate & Bounded-Actor Extension

| Clause ID | Layer | Normative Requirement |
| --- | --- | --- |
| `AX7.1` | `Contract-Enforced` | Anyone may submit an anchored receipt or signed evidence. The contract MUST verify the signature, current subject and authority, time limits and the relevant proof or nonce. Before materialisation the signer can revoke a receipt digest, or an authorised actor can revoke it within an application. Signed evidence nonce cancellation applies to the signer across the registry. |
| `AX7.2` | `Contract-Enforced` | An operation requiring live authority MUST check the acting subject and action. A delegated account MUST also validate the applicable mandate, scope, expiry and revocation. Delegation grants no additional application permissions. |
| `AX7.3` | `Off-Chain-Enforced` | The agent evaluator MUST restrict answers to declared `predicate`, `choice` or `score` questions, commit the inputs with a salt and apply the configured abstention rules. The host controls signing keys, disclosure and transaction submission. |
| `AX7.4` | `Off-Chain-Enforced` | Related chain reads used for a decision, signature audit or workflow sync MUST share a canonical block reference and check it again. `resolveActionSubstrate` routes declared disputes, Allocation gates and multi-party state changes on-chain by default. A rule may opt out per trigger. The host MUST enforce the selected route. |

---

## 4. Extension boundaries and release checks

| Clause ID | Concern | Implementation | Layer | Requirement |
| --- | --- | --- | --- | --- |
| `BND-1` | Deadlines | Guards and keepers | `Design-Convention` | [Keepers](../liveness-extensions.md) may trigger allowed actions. A timer MUST NOT bypass expiry, authority or uncertain ordering. |
| `BND-2` | Foreign evidence | Anchor and evidence policy | `Design-Convention` | [Receiving policies](../cross-kernel-recognition.md) MUST bind the source domain and finality rule, check proof validity and freshness, and reject known revocations. A source checkpoint cannot attest to an unobserved later correction. |
| `BND-3` | Delegation | Account and registry | `Design-Convention` | [Single-hop](../agent-delegation.md) and [hierarchical](../hierarchical-delegation.md) mandates MUST keep their scopes and signing domains separate. |
| `BND-4` | Workflow control | SDK and host | `Design-Convention` | The [workflow SDK](../workflow-runtime.md) evaluates branches, dependencies, quorum and pauses. The host MUST check the result before dispatch. |
| `SIZE-1` | Bytecode budget | Build and release checks | `Design-Convention` | The nine Core, allocation, and decision contracts listed in `testAllTightContractsPreserveOneKiBRuntimeHeadroom` (`AVAGovernanceKernel`, `AVARequestAllocation`, `AVADecisionRegistry`, `AVAEvidenceRegistry`, `AVACoreRulePackageRegistry`, `AVACorrectionRegistry`, `AVARecognitionDependencies`, `AVAAuthorityMatrix`, `AVAWorkflowPolicyRouter`) and the ten optional extensions listed in `testExtensionRuntimeAndInitcodeHeadroom` (delegation, cross-kernel, liveness, and commitment extensions) MUST retain at least 1,024 B of runtime headroom and 4,096 B of initcode headroom, including encoded constructor arguments. |

On EVM deployments with EIP-170 and EIP-3860, the network limits are 24,576 B for runtime code and 49,152 B for initcode. The [size test](../../test/RuntimeSizeAndStoragePacking.t.sol) checks AVA's stricter margins. Comparing runtime code hashes across configured networks is a [separate deployment check](../../deploy/trust-tiers/README.md).

## 5. Evidence and examples

The [traceability matrix](traceability-matrix.md) connects clauses to source and tests. The [Lean proof map](lean-traceability.md) records model assumptions. See the [architecture](../architecture.md) for component selection and [patterns](../patterns/README.md) for application examples.
