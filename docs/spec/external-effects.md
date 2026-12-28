# AVA Protocol External Effects Interface Specification

An Allocation can authorise an external action. The contract records consumption and reports. The adapter and the receiving system must prevent the same effect from being applied twice. This specification applies Axiom 5 (`AX5.1`–`AX5.4`, `SM-ALLOC`, `SM-SPLIT`) of the [AVA Protocol Specification](protocol-spec.md) to those three layers.

---

## 1. Normative Scope, Keywords & Enforcement Layers

### 1.1 Normative Keywords

The keywords `MUST`, `MUST NOT`, `SHOULD`, and `MAY` in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### 1.2 Enforcement-Layer Classification

Each numbered `EFF` clause names its enforcement layer as defined in [AVA Protocol Specification §1.2](protocol-spec.md#12-enforcement-layer-classification).

### 1.3 Architectural Boundary (`EFF-0`)

- **`EFF-0`** (`Design-Convention`) places request authorization, attempt fencing, and the audit history in the contracts. Downstream connectors, HTTP relays, and external gateways MUST reside outside Core. Off-chain drivers MUST use the on-chain Allocation and attempt records to coordinate external calls through the mediated gateway in [§4](#4-control-every-path-to-the-effect-eff-11-eff-12).

---

## 2. External Effect Descriptor

Every off-chain execution driver and downstream mediated resource MUST describe a fenced external action using a canonical **External Effect Descriptor** bound to an approved on-chain `AVARequestAllocation` request.

### 2.1 Descriptor Schema

| Field | Type | Requirement |
| --- | --- | --- |
| `chainId` | Positive safe integer (`uint256` on-chain) | Target EVM chain ID (`block.chainid`) hosting `AVARequestAllocation`. |
| `requestsAddress` | Non-zero EVM `address` | Deployed `AVARequestAllocation` contract address. |
| `appId` | Non-zero `bytes32` | Registered application namespace in `AVAApplicationRegistry`. |
| `requestId` | Positive `uint64` (`1..2^64-1`) | Request ID allocated by `AVARequestAllocation`. |
| `responseClass` | Non-zero `bytes32` | Declared effect class pinned in `RequestInput.responseClass`. |
| `parametersHash` | Non-zero `bytes32` | Cryptographic digest of canonical effect parameters pinned in `RequestInput.parametersHash` and `AVAExecutionLifecycle.Declaration.parametersHash`. |

**Effect policy and destination**

| Field | Type | Requirement |
| --- | --- | --- |
| `compensability` | `Compensable`, `Irreversible` or `ExternallyAuditable` | Post-execution reversibility and auditability classification (§2.3). |
| `riskTier` | `Low`, `Medium`, `High` or `Critical` | Operational safeguard tier (§2.4). |
| `externalTarget` | Optional `string` | Human- or machine-readable identifier for the mediated external endpoint or resource. |
| `requiresCrossKernelConfirmation` | Optional `boolean` | When `true`, signals that foreign-kernel / cross-chain evidence finality MUST be confirmed before acquiring an attempt fence. |

### 2.2 Deterministic `idempotencyKey` Derivation (`EFF-1`, `EFF-2`)

- **`EFF-1`** (`Off-Chain-Enforced`) defines the deterministic `idempotencyKey` that each fenced attempt MUST derive.

  ```text
  EFFECT_IDEMPOTENCY_DOMAIN = keccak256("ava.external-effect.idempotency.v1")

  idempotencyKey = keccak256(
    abi.encode(
      EFFECT_IDEMPOTENCY_DOMAIN,
      uint256(chainId),
      address(requestsAddress),
      bytes32(appId),
      uint256(requestId),
      uint256(attemptId),
      bytes32(responseClass),
      bytes32(parametersHash)
    )
  )
  ```

- **`EFF-2`** (`Off-Chain-Enforced`). Before deriving the key, the adapter MUST check the following fields. It MUST reject invalid or zero inputs before any external call.
  - `chainId` is a positive safe integer (`>= 1`).
  - `requestsAddress` is a valid, nonzero EVM address.
  - `appId`, `responseClass` and `parametersHash` are nonzero `bytes32` values.
  - `requestId` and `attemptId` are positive `uint64` identifiers (`1 <= id <= 2^64 - 1`).

**Relationship to on-chain keys**

- `AVARequestAllocation._meaningKey(appId, executor, responseClass, parametersHash)` binds `(block.chainid, address(this), appId, executor, responseClass, parametersHash)` to enforce **request-level once-only consumption** (`consumedRequestIdByMeaning[meaning]`), so that the consumption check also applies when the deadline or burden changes.
- `AVARequestAllocation.commitmentFor(...)` adds `burdenHash` and `validUntil` to commit exact request scope.
- `idempotencyKey` identifies an attempt using the fields in `EFF-1`. It omits the executor, burden and deadline. Duplicate deliveries of one attempt share the key. A newly authorised attempt gets a fresh key. The gateway checks both the key and the order of attempts to reject duplicate and stale deliveries.

### 2.3 What can be remedied (`EFF-3`)

Every external effect descriptor MUST declare one of the following compensability classes.

| Class | Semantics | Required Governance & Remedy Posture |
| --- | --- | --- |
| `Compensable` | Side effect can be cleanly reversed off-chain or financially remedied via escrowed compensation. | Institutional policies SHOULD pre-define remedy valuation and reserve authority for `AVARequestAllocation.resolveRequestChallenge` / `AVACorrectionRegistry.review` (`ResolutionOutcome.Compensate` + `ACTION_AUTHORISE_REQUEST_REMEDY` + `fundCompensation` / `claimCompensation`). |
| `Irreversible` | Non-retractable external side effect (e.g., irreversible settlement rail, permanent credential issuance, physical actuation, irreversible public disclosure). | MUST enforce pre-execution canonical support verification (`validateCurrentSupport`), SHOULD mandate split-mode fencing (`declareSplitMode`), and MUST enforce heightened risk-tier controls and independent post-hoc compensation/remediation readiness because correction cannot erase a realised effect (`AX6.3`). |
| `ExternallyAuditable` | Side effect produces an independently verifiable external receipt, ledger hash, or signed remote attestation. | The executor MUST bind the external receipt or anchor digest into the non-zero `effectHash` recorded at `completeAttempt` / `complete` so independent auditors can verify off-chain completion against on-chain `RequestCompleted` / `AttemptCompleted` records. |

- **`EFF-3`** (`Design-Convention`) requires declaration of the compensability class before Allocation approval. The application SHOULD commit the class in `RequestInput.burdenHash` or the rule-package policy parameters so allocators can apply the required safeguards.

### 2.4 Risk Tiers & Required Safeguards (`EFF-4`)

Every external effect descriptor MUST carry a risk tier. The tier determines the safeguards below.

| Risk | Execution mode | Check before execution |
| --- | --- | --- |
| `Low` | Standard (`consume` / `complete`) or Split (`consumeSplit` / `completeAttempt`) | `validateCurrentSupport` SHOULD be checked at a canonical read point before execution |
| `Medium` | Split mode (`declareSplitMode`) SHOULD be enabled | `validateCurrentSupport` MUST be verified at a canonical snapshot before acquiring the fence |
| `High` | Split mode (`declareSplitMode`) MUST be enabled | `validateCurrentSupport` MUST be verified at a pinned canonical snapshot (`withCanonicalSnapshot`) immediately prior to `consumeSplit` / `consumeRecovery` |
| `Critical` | Split mode (`declareSplitMode`) MUST cover all effects, including `Irreversible` effects | Canonical snapshot `validateCurrentSupport` + live `AVAExecutionLifecycle.getDeclaration` check (`!frozen && !completed`) MUST pass immediately prior to fence acquisition |

| Risk | Foreign evidence and finality | Recovery and oversight |
| --- | --- | --- |
| `Low` | Optional unless foreign evidence is referenced | Standard executor isolation |
| `Medium` | Foreign evidence finality SHOULD be confirmed prior to execution | Distinct recovery reviewer (`actor != allocator && actor != executor`) |
| `High` | Synchronous cross-kernel finality confirmation MUST pass before fence acquisition when foreign evidence is involved | Independent recovery review (`ACTION_AUTHORISE_REQUEST_RECOVERY`) + pre-configured independent correction & compensation path |
| `Critical` | Synchronous cross-kernel finality confirmation MUST pass before fence acquisition. Reject stale or unconfirmed foreign proofs | Multi-party allocator approval, distinct recovery reviewer, funded or pre-committed compensation remedy channel, and mandatory external audit receipt binding |

- **`EFF-4`** (`Off-Chain-Enforced`). For `High` or `Critical` effects and any descriptor with `requiresCrossKernelConfirmation: true`, verify current support and any required cross-kernel finality before acquiring a fence or attempting the effect.

  The reference adapter proceeds only when `checkSupport` returns `usable: true`. When the descriptor requires cross-kernel confirmation, the caller must also supply `crossKernelConfirmed: true`. The driver and caller verify the underlying facts and finality. A read failure stops execution without establishing that support has lapsed.

---

## 3. Split execution and permanent freezes

[`AVARequestAllocation`](../../src/extensions/requests/AVARequestAllocation.sol) and its immutable helper [`AVAExecutionLifecycle`](../../src/extensions/requests/AVAExecutionLifecycle.sol) enforce the on-chain lifecycle. The [Lean model](../../formal/lean/AVAFormal/Axiom5ExecutionSeparation.lean) proves properties of the split-execution state machine.

### 3.1 Attempts and reports (`EFF-5`, `EFF-6`, `EFF-7`)

A split request follows the lifecycle below. Later reports can also refer to a retired or completed attempt.

```text
createRequest / createSupportedRequest
    → declareSplitMode(requestId, configurationHash)
    → approve / approveFromDecision
    → consumeSplit(requestId, responseClass, parametersHash, triggeredBy)
    → live attempt

completeAttempt(requestId, attemptId, parameters)
    → executeFencedEffect → non-zero effectHash → completed request

reportAttempt(requestId, attemptId, kind, receiptHash)
    → append report
    → eligible FailedNoEffect → authoriseRecovery → consumeRecovery → new attempt
    → freezing report → frozen declaration → independent correction
```

#### Which `AVAExecutionLifecycle.ReportKind` to use

| Enum Member | Integer Value | On-chain consequence |
| --- | --- | --- |
| `ReportKind.None` | `0` | Rejected with `InvalidState`. |
| `ReportKind.FailedNoEffect` | `1` | Retires a live target attempt without freezing an unfrozen declaration, unless the declaration is already completed. A report submitted once the declaration is completed freezes the declaration. Before completion, a stale report against an earlier retired attempt is rejected with `InvalidState`. Only a current eligible report of this kind can support ordinary recovery. |
| `ReportKind.PartialEffect` | `2` | Freezes the declaration and retires any live attempt. |
| `ReportKind.OutcomeUnknown` | `3` | Freezes the declaration and retires any live attempt. |
| `ReportKind.ContradictoryEffect` | `4` | Freezes the declaration and retires any live attempt. |

- **`EFF-5`** (`Contract-Enforced`). Successful `consume` or `consumeSplit` calls permanently set `FLAG_CONSUMED` and `consumedRequestIdByMeaning[meaning]`. At most one attempt can be live.
  - `declareSplitMode` pins the executor’s code hash, nonzero configuration hash and parameters hash. It requires `IAVAFencedSplitExecutor.fencedSplitInterfaceVersion() == 1`.
  - `completeAttempt` checks the exact parameters and the pinned executor identity before and after the adapter call. A transient execution lock covers the call.
- **`EFF-6`** (`Contract-Enforced`) keeps reporting available to the pinned executor after attempt retirement, completion, or loss of live support or permission. `reportAttempt` requires an attempt belonging to the request, a non-`None` kind, and a non-zero receipt hash, and rejects with `InvalidState` a stale `FailedNoEffect` report targeting an earlier retired attempt (`attempt.retired && attemptId < declaration.latestAttemptId`) while the declaration is not yet completed. It appends a report and advances the declaration's latest report.
  - `authoriseRecovery` requires an unfrozen, uncompleted declaration with no live attempt. The exact expected report must be the latest report, target the request's latest attempt, have kind `FailedNoEffect`, and have no recovery already attached. The authorised reviewer must be distinct from the allocator and executor and must supply a non-zero reason hash and decision evidence ID.
  - [`AVARequestSupport.validateRecovery`](../../src/extensions/requests/AVARequestSupport.sol) checks active decision evidence in the request's application, workflow, and rule-package scope. The evidence subject must match the reviewer's authority ID. The helper validates live recovery authority, the application and challenge policies, and the Restoration extension policy for the request's primary state and transition. The recovery decision digest binds the input and the request's correction context.
  - `consumeRecovery` requires the pinned executor, a still-active consumed request with current support, and the latest unused recovery tied to the latest report. It revalidates the recovery and executor identity, marks the authorisation used, and creates a fresh attempt. `completeAttempt` revalidates recovery again for a recovered attempt.
- **`EFF-7`** (`Contract-Enforced`). A report of `PartialEffect`, `OutcomeUnknown` or `ContradictoryEffect` permanently freezes the declaration. Any report submitted once the declaration is completed does the same.
  - The freeze retires the live attempt even when the report concerns an older attempt. Later calls to `authoriseRecovery`, `consumeRecovery` and `completeAttempt` revert.
  - Any further remedy MUST follow the applicable independent Challenge or Correction route. Compensation requires separate authority and funding where the [protocol’s correction rules](protocol-spec.md#37-axiom-6--append-only-corrections--immutable-history) permit it.

### 3.2 Classify the outcome and recover after a crash (`EFF-8`, `EFF-9`, `EFF-10`)

The reference `FencedExecutionAdapter` delegates support reads, fence acquisition, external execution, and finalization to a caller-supplied driver. Its in-memory store is suitable for process-local coordination. Use a shared durable `FencedExecutionStore` for restart recovery and enforce cross-worker safety at the mediated resource.

- **`EFF-8`** (`Off-Chain-Enforced`) requires the adapter to classify unresolved timeouts, exceptions, and malformed outcomes as `OutcomeUnknown`. A completion requires a non-zero `effectHash`. A `FailedNoEffect` classification requires explicit proof of no effect (`provenNoEffect === true`). A reliable probe can resolve an initially uncertain call.
- **`EFF-9`** (`Off-Chain-Enforced`) requires explicit on-chain recovery after `FailedNoEffect`. The caller supplies the `recoveryId`, `expectedReportId`, and `authoriser`, and the driver verifies or consumes the matching on-chain authorisation. A freezing outcome blocks further attempts for the request and requires independent correction.
- **`EFF-10`** (`Off-Chain-Enforced`). Persist `in_flight` in durable storage before calling `executeExternal`. Persist the resulting completion or report as `pendingFinalization` before submitting it on chain. If that submission fails, use `resumePendingFinalization`. The driver’s finalisation methods MUST retry only the completion or report. See [Transaction recovery](../transaction-recovery.md) for relay recovery.

The driver returns `status` from `executeExternal` and `state` from `probeExternalState`. For example, an execution result uses `completed` and a probe uses `confirmed_completed`. Interchanging these labels leaves the outcome unknown.

Before an attempt ID is available, the adapter saves the response class and parameter hash in `inFlight.terms`. A durable store must preserve this field. On restart, the adapter checks it before asking the driver for the active attempt. For older records without these terms, recover the original descriptor from a trusted source and have the driver verify it against the request.

Once the attempt ID is saved, the adapter checks the [attempt key](#22-deterministic-idempotencykey-derivation-eff-1-eff-2) before probing or finalising. A pending result must identify the same request. Successful finalisation restores the attempt ID from that result even if the local summary is missing the ID. On a mismatch, recover the original descriptor and record. The driver must always check `externalTarget` separately because the key omits it.

| Interruption | What to do |
| --- | --- |
| `beginAttempt` returned an error before the local commit and the process is still running | The adapter restores its previous local state. Retain the recovery authorisation, if any. Explicitly call `execute` with a driver that implements `readActiveAttempt` so it can adopt any attempt already opened on chain. |
| A worker stopped with a saved `in_flight` record | Confirm that the old worker stopped or that its lease no longer permits execution. Then call `reconcileInFlight` to submit a pending finalisation or probe the interrupted effect. |
| The record predates the local commit of the attempt ID | `readActiveAttempt` returns the active fence if present, `null` for confirmed absence or `undefined` when the status is unknown. An unknown result leaves the record unresolved with action `'in_flight'`. |

---

## 4. Control every path to the effect (`EFF-11`, `EFF-12`)

The contracts enforce single consumption and permanent freeze in their own state. To extend that protection to a payment API, database, or other external resource, enforce complete mediation at the external resource or its trusted gateway (`AX5.4`).

- **`EFF-11`** (`Deployment-Constraint`) requires complete mediation of the effect.
  1. Executors, relayers, and AI agents MUST reach the external resource through the mediated gateway. Keep direct credentials and network paths outside their control.
  2. Before applying the effect, the resource or its trusted verification boundary MUST verify a canonical chain view. The request must be allocated, consumed, unexpired, uncancelled, unwithdrawn, unsuperseded, uncompleted, and unfrozen. Match the current live `attemptId` and verify `appId`, executor, response class, and parameters hash.
  3. The resource MUST deduplicate each `idempotencyKey` and persist the highest applied `attemptId` per `(chainId, requestsAddress, requestId)`. Enforce both checks durably and atomically with the effect. For a duplicate key, return the original receipt or reject the delivery without reapplying the effect. Reject any other delivery at or below the highest applied attempt.
  4. Administrative credentials and endpoints that can change the resource MUST remain separate from executor and agent credentials. Log these actions for independent reconciliation.
- **`EFF-12`** (`Deployment-Constraint`) requires separate keys for executors, allocators, recovery reviewers, and infrastructure or validator operators as described in [Network profiles](../trust-tiers.md). Keep `ACTION_AUTHORISE_REQUEST_RECOVERY`, `ACTION_AUTHORISE_REQUEST_REMEDY`, and Core administration authority on keys separate from the executor key.

### 4.1 What the contracts cannot enforce

| Failure | What limits it | Layer |
| --- | --- | --- |
| An executor tries to consume a request or its approved action twice | `AVARequestAllocation` records consumption by request (`FLAG_CONSUMED`) and by `(appId, executor, responseClass, parametersHash)` in `consumedRequestIdByMeaning`. | `Contract-Enforced` |
| The executor or allocator tries to approve a retry | `AVAExecutionLifecycle.authorise` requires a distinct reviewer and an eligible `FailedNoEffect` report. It issues a single-use `Recovery`. | `Contract-Enforced` |
| An attempt has a partial, uncertain or contradictory outcome | `AVAExecutionLifecycle.report` permanently sets `declaration.frozen = true` and retires the live attempt. | `Contract-Enforced` |
| A timeout leaves the outcome unknown | `classifyExternalEffectOutcome` returns `OutcomeUnknown` if the result cannot be established. `FencedExecutionAdapter` freezes local execution. | `Off-Chain-Enforced` |
| The worker stops after invoking the effect but before reporting it | If the durable `FencedExecutionStore` contains `pendingFinalization`, `resumePendingFinalization` retries only that completion or report. If only `in_flight` remains, use `reconcileInFlight` after confirming that the former worker can no longer execute. | `Off-Chain-Enforced` |
| A stale worker or agent attempts to bypass the gateway | Isolate credentials and check the live on-chain attempt. At the resource, atomically deduplicate `idempotencyKey` and reject stale `attemptId` values for each `(chainId, requestsAddress, requestId)` as specified in `EFF-11`. | `Deployment-Constraint` |
| A resource reports `FailedNoEffect` but later applies the effect | Independently verify `ExternallyAuditable` receipts. Where applicable, use `AVACorrectionRegistry` for review and `fundCompensation` and `claimCompensation` for an authorised remedy. | `Deployment-Constraint` and `Contract-Enforced` |

---

## 5. Reference Implementation & Verification

- Contracts [`AVARequestAllocation.sol`](../../src/extensions/requests/AVARequestAllocation.sol), [`AVAExecutionLifecycle.sol`](../../src/extensions/requests/AVAExecutionLifecycle.sol)
- Lean 4 proofs in [`Axiom5ExecutionSeparation.lean`](../../formal/lean/AVAFormal/Axiom5ExecutionSeparation.lean) (`decision_cannot_consume_or_complete`, `no_double_consumption`, `split_retry_admissible_iff_failed_no_effect`, `freezing_report_sets_frozen`, `freezing_report_retires_distinct_live_attempt`, `frozen_preserved_step`)
- Reference TypeScript adapter in [`packages/ava-sdk/src/external-effects.ts`](../../packages/ava-sdk/src/external-effects.ts) (`deriveEffectIdempotencyKey`, `classifyExternalEffectOutcome`, `FencedExecutionStore`, `FencedExecutionAdapter` (`execute`, `resumePendingFinalization`, `reconcileInFlight`), `runFencedExternalEffect`)
- Adapter and fault-injection tests in [`packages/ava-sdk/test/external-effects.test.ts`](../../packages/ava-sdk/test/external-effects.test.ts)
- Related guides include the [Protocol Specification](protocol-spec.md), [Transaction recovery](../transaction-recovery.md), [Network profiles](../trust-tiers.md), [Workflow coordination](../workflow-runtime.md), [Agent permissions and responsibilities](../agent-collaboration-architecture.md)
