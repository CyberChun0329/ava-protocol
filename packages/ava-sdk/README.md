# AVA Protocol SDK

Read the basis for a decision, simulate a call and verify the resulting transaction. The main entry supports Node.js 24+ and ES2022 browser bundlers. Deployment tools require Node.js.

[Connect an application](#install) · [Check an installation](#check-the-installation) · [Sign once](#signing-and-avatransactionflow) · [Recover a transaction](#transaction-recovery) · [Trace a decision](#trace-a-decision) · [Try a rule](#try-a-rule-without-a-chain) · [Delegate work](#delegation-and-workflow-checks)

## Install

```sh
npm install ./ava-protocol-sdk-0.3.0.tgz
```

Use the archive from the same build as your contracts. Ask the operator for the public deployment declaration or [export it from Foundry](#subpath-exports). Save it as `public-deployment.json`. This Node.js example expects the corresponding RPC to be running on port 8545.

```js
import { readFile } from 'node:fs/promises';
import { AvaSdk, localClient } from '@ava-protocol/sdk';

const config = JSON.parse(await readFile('public-deployment.json', 'utf8'));
const sdk = new AvaSdk(config.deployment);
const client = localClient('http://127.0.0.1:8545');
await sdk.verify(client);
```

Use `localClient(url)` for loopback HTTP RPC, or `rpcClient(url, { allowRemoteHttps: true })` for a remote HTTPS endpoint (non-loopback HTTP, embedded credentials, and redirects are refused). Your application owns key custody and decides when to sign and submit.

## Reads, snapshots, and verification

### Check the installation

`sdk.verify` checks the Core wiring. Before enabling actions, compare the deployed application with the package, roles and permissions you expect. Keep those expectations independent of what the endpoint reports.

Set deadlines on custom RPC transports so a read that never settles cannot hold up a batch. Use `readContractsCanonical` for an all-or-error batch or `readContractsCanonicalSettled` for per-call results. If an aggregate fails, the all-or-error helper retries the whole batch directly. For views that depend on `msg.sender`, read directly with the intended account.

- `sdk.verify(client, point?)` checks the chain ID, deployed code presence, and contract-reported Core links at one block.
- `sdk.readPermissionState(client, { appId, roleKey, actionKey }, point?)` (or standalone `readPermissionState(sdk, client, query, point?)`) reads `{ appId, roleKey, actionKey, allowed, revocationEpoch: bigint, point }` from `AVAAuthorityMatrix` at a canonical block after verifying the chain ID and Kernel `AUTHORITY_MATRIX` link. Supplying a `bigint` block height pins that height to its canonical `{ blockHash, requireCanonical: true }` point, confirms height consistency after reading, and returns the pinned block-hash `point` (matching `sdk.actorContext`).
- `verifyInstallation(extensions, client, expectations, point?)` checks the active rule package and the modules, subjects, permissions and administrators you specify. Create `extensions` with `new AvaExtensions(sdk, config.extensions ?? {})`. Proceed only when `ready === true`. Inspect `findings` for missing bindings, mismatches and unavailable reads.
- `withCanonicalSnapshot(client, fn)` pins reads to a block hash and checks that the canonical block at that height still matches before returning the result. Helper lookups share the snapshot's cache. Use `sdk.withPinnedHelpers(point, fn)` to share helper lookups at an existing block-hash point.
- `readRuntimeContext(client, remote, expected, options?)` checks the chain ID, block-zero hash, indexed block and any saved checkpoint. It returns the verified checkpoint and distinguishes `runtime_mismatch` from `runtime_unavailable`. It syncs the service by default. Pass `{ synchronize: false }` to read current health.
  - Use this helper with a service anchored at block zero. With a nonzero `chainAnchorBlock`, the service reports the anchor hash as `genesisHash` while this helper reads block zero.
- `sdk.simulate(client, account, call, applicationAbi?, point?)` simulates a call from the specified account. Use `readRejection(error)` to identify a reported contract revert and obtain its decoded error name when available.
- `verifyHistoricalMessageSignature`, `verifyHistoricalDigestSignature`, and `verifyHistoricalTypedDataSignature` verify against a canonical checkpoint with EOA or ERC-1271 support. ERC-6492 is opt-in.

### Trace a decision

Use `explainRequestOnChain` to inspect support and authority or `explainEffectOnChain` to trace an effect. The on-chain explanation checks the snapshot before reporting a missing request. A failed read leaves support undetermined.

With the Local Service, start with [these two queries](#service-queries).

## Signing and `AvaTransactionFlow`

`sdk.sign` simulates, signs, and verifies a raw transaction for later broadcast. `verifySignedIntent(serialized, { chainId, account, call })` independently checks the chain, signer, calldata, target, value, and canonical signature encoding. Both support legacy, EIP-2930, and EIP-1559 envelopes.

`AvaTransactionFlow.execute` signs once, waits for `onSigned` to save the transaction, then submits it to the relay. Store the key, original hash and signed bytes together. If saving fails, throw from `onSigned` to stop submission.

```js
import { AvaTransactionFlow } from '@ava-protocol/sdk';

const flow = new AvaTransactionFlow({ sdk, client, service });
const result = await flow.execute({
  wallet,
  call,
  key: signed => `op-${signed.hash}`,
  onSigned: storeSignedTransaction,
  createdId: { kind: 'core', source: 'evidence', eventName: 'EvidenceRegistered', idField: 'evidenceId' },
});
```

Use `createdId` when a later call needs the ID assigned by a contract. In this example, `result.createdId?.id` comes from `EvidenceRegistered`. Leave out `createdId` for a call that emits no ID.

The flow checks the event and ID field before signing. It copies the event selector, any custom contract event definition and the list of accepted replacement hashes. Core and extension events use the SDK’s configured ABIs. A reorg can give the same transaction a different ID. If the relay and the event receipt disagree on the block number or hash, the flow raises `receipt_mismatch`. Observe the saved transaction again before using an ID.

### Browser wallets

`sendBrowserTransaction` checks both chain IDs before sending via EIP-1193 `eth_sendTransaction`. Pass an `sdk` instance to simulate the call first.

`observeBroadcastIntent` checks the expected call and canonical receipt for a wallet transaction. Specify the exact emitter if you need an event. For `pending`, keep observing the returned hash.

If you already have a receipt and a block fetched by height, `classifyReceiptPlacement(block, receipt)` checks the height, block hash and transaction hash at the receipt index without another RPC. Supply a block with transaction hashes. The caller still verifies the chain, call, execution status and confirmation depth.

For EIP-5792 wallets, `getWalletCapabilities` discovers capabilities, `sendWalletBatchCalls` submits batches, and `getWalletBatchStatus` or `waitForWalletBatchCalls` reads their status. `buildPaymasterCapability` constructs the ERC-7677 sponsorship capability.

## Transaction recovery

**If submission times out, observe the saved transaction first.**

1. Keep the original key, hash and signed bytes. `AvaServiceClient.transaction(key)` checks the key and record shape. Use `flow.observe` or `AvaServiceClient.observeTransaction` to check the expected hash and wait for an outcome.
2. After a fee replacement, pass the original hash and known replacements in `acceptedHashes` or observe the settled hash directly. Recheck the receipt after a reorganisation.
3. To request another broadcast of the same bytes, use `flow.recover` or `AvaServiceClient.recoverSubmit`. Passing the current bytes to `replaceTransaction` also requests recovery. Before repeating any external action, [reconcile its effect](#external-effects).

## Off-chain receipts, Merkle batching, and substrate routing

### Recording policy

Use `validateWorkflowSubstratePolicy` to check the rules and `resolveActionSubstrate` to select a route. A local draft can stay in `offchain-db`. A signed receipt attributes a statement, and an anchor can establish inclusion. Multi-party recognition, binding Allocation and formal dispute flags select `onchain` by default.
- `prepareOffchainReceipt`, `signOffchainReceipt`, and `verifyOffchainReceiptSignature` handle signed off-chain receipts. `buildReceiptMerkleBatch` and `verifyReceiptMerkleProof` prepare batch roots and proofs for the optional anchor extension. Use `AvaExtensions` to build the anchor, revocation, and materialization calls.
- `signedEvidenceTypedData` and `signedEvidenceDigest` prepare Core evidence attestations. `sdk.registerSignedEvidence` and `sdk.registerSignedEvidenceBatch` build calls a third party can submit. A signer can invalidate an unused nonce via `sdk.cancelSignedEvidenceNonce`.

### Service queries

`AvaServiceClient` exposes the relay, signed receipts, projections and delegation audit. These two queries let you follow a decision in either direction.

| Question | SDK method | Local Service GET route |
| --- | --- | --- |
| What supported this request? | `explainRequest` | `/v1/requests/:id/explain` |
| What relies on this recognition? | `impactOfCorrection` | `/v1/recognitions/:id/impact` |

Use a request ID for the first query and a recognised state ID for the second. Inspect `truncated` and `limitations` before treating an empty list as complete.

### Delegation and workflow checks

Use the [recording policy](#recording-policy) to choose what to store. Check who may act and when to dispatch separately.

#### Single mandate

Use `buildGrantMandateCall` to prepare the principal’s grant. Read `extensions.mandate` and `extensions.isMandateActive` before preparing a delegated call with `buildDelegatedExecutionCall`. Check the action against the mandate’s scope. An agent recommendation grants no permission.

#### Delegation chain

For subdelegation, read `getMandateChain` and `isMandateActive` directly from `AVAHierarchicalDelegation`. Check ancestor restrictions, quotas and revocations before using `signHierarchicalExecution`. The Local Service mandate routes cover single-hop delegation only.

#### Workflow readiness

`evaluateWorkflowSpace` computes readiness and pauses. `syncWorkflowSpace` adds live checks at a canonical block. The application controls dispatch and must honour pauses.

#### External effects

`FencedExecutionAdapter` tracks attempts, classifies outcomes and resumes pending finalisation. Persist its journal across restarts and enforce deduplication and attempt fencing at the downstream resource. Reconcile uncertain effects before retrying. Only `FailedNoEffect` can support a separately authorised recovery.

## Subpath exports

The Node-only `@ava-protocol/sdk/deployment` entry exports public deployment declarations from Foundry broadcast logs and compiled artifacts.

```js
import { exportPublicDeployment, foundryArtifactLoader } from '@ava-protocol/sdk/deployment';

const config = await exportPublicDeployment({
  broadcasts: [coreBroadcast, appBroadcast],
  artifact: foundryArtifactLoader('./.build/out'),
  verification: { client }, // Optional RPC verification before export.
});
```

Pass `allowCoreOnly: true` for a Core-only deployment. The export is a declaration you can load offline. Foundry broadcasts must identify each extension unambiguously for `exportPublicDeployment` to include it.

- `extensions` contains the standard extensions.
- `optionalExtensions` can include `AVAHierarchicalDelegation`, `AVALivenessGuard`, `AVAKeeperGateway`, `AVALeasePolicy`, `AVACrossKernelAnchor` and `AVACrossKernelEvidencePolicy`.

Check the installed application with `verifyInstallation(extensions, client, expectations)`. For optional extensions, call `verifyOptionalExtensions(sdk, client, config.optionalExtensions)`. Supply `expectedCodeHashes` in its options to verify the exact runtime code.

The `@ava-protocol/sdk/costs` entry samples signed-transaction gas and fees, with an optional Base fee projection.

## Try a rule without a chain

A manager approved an order, lost purchasing authority and regained it before dispatch. Can the order proceed? Run this example in an ES module after installing the SDK. The manager's identity and the terms of the order stay the same.

```js
import { evaluatePortableRuleV1 } from '@ava-protocol/sdk/portable-rules';

const order = {
  orderExists: true, formationValid: true, consumed: false, cancelled: false,
  selectedAt: 10, now: 12, dueTick: 14, stayBlocked: false,
  subjectMismatch: false, subjectInactive: false,
  authCurrent: true, authUnbroken: false, assessmentCurrent: true,
  effectUnknown: false, insufficientInfo: false, emptyBatch: false,
};

for (const approvalRule of ['S', 'L', 'U']) {
  const config = { approvalRule, assessmentRule: 'at_selection' };
  console.log(approvalRule, evaluatePortableRuleV1(config, order).refusalName);
}
// S PERMITTED
// L PERMITTED
// U AUTHORITY_INTERRUPTED
```

Standing (`S`) retains the original approval. Live (`L`) requires permission now. Uninterrupted (`U`) also requires the same revocation epoch as at selection. Change `stayBlocked` to `true` to see all three return `STAY_ACTIVE`.

Supply every fact the selected rule uses, including `effectUnknown`. Missing or malformed required facts return `INSUFFICIENT_INFO`. If the effect may already have occurred, set `effectUnknown: true` and reconcile before retrying. The evaluator works offline. Your application reads the facts, signs and submits transactions, and keeps the records. See the [decision table](spec/portable-rule-v1.json).

### Connect the evaluation to an application

| Task | Entry point | What to verify |
| --- | --- | --- |
| Check an approval | `sdk.readPermissionState`, `sdk.actorContext` | Read related facts at one canonical point. Compare the original subject and permission history separately. |
| Compare possible outcomes | `checkPartialInfoProjection` | Supply every relevant possibility and its required writes. Include a canonical `noticeRef` if recipient, target or deadline could differ. The helper cannot discover omitted cases. |
| Submit a batch | `batchCommitmentExtensionAbi`, `dispatchTrackGuardAbi` | Verify deployed addresses, active rules, expected handoff epoch and compatible Kernel, rule-package registry, matrix and guard capabilities, then check the settlement receipt. See [batch settlement and notice records](#batch-settlement-and-notice-records). |
| Follow a notice | `noticeObligationExtensionAbi`, `evaluateNoticeLifecycle` | Pass `effectiveNotice` (or the mapped `getNoticeState` tuple) and inspect `noticeCorrections`. When `exists` is `false`, check source derivation before assuming no duty is owed; see [batch settlement and notice records](#batch-settlement-and-notice-records). |

#### Batch settlement and notice records

- **Batch reads and deferred origins:** Confirm deployed addresses, active rules, expected handoff epoch, and compatible Kernel/rule-package/authority/guard contracts before calling `settleBatch`. Unavailable or malformed origin reads revert (`OriginReadFailed`) so callers can retry. After settlement, resume deferred origins via `tryMaterializeNoticesForOrigin` and retain each item's payload, leaf index, and inclusion proof for `materializeLeaf`.
- **Direct notice input and tuple mapping:** Pass `effectiveNotice(obligationId)` directly to `evaluateNoticeLifecycle(record, atTick)`, or map the 11-value `getNoticeState(obligationId, atTimestamp)` tuple (`[exists, owed, closed, voided, canDefer, onTime, triggeredAt, dueAt, actualDeliveredAt, closedAt, latestCorrectionId]`) explicitly:

```js
const [exists, , closed, voided, , , triggeredAt, dueAt, actualDeliveredAt, closedAt, latestCorrectionId] = tuple;
const evaluation = evaluateNoticeLifecycle(
  { exists, closed, voided, triggeredAt, dueAt, actualDeliveredAt, closedAt, latestCorrectionId },
  atTick,
);
```

- **Missing record vs missing duty (`exists: false`):** `evaluateNoticeLifecycle({ exists: false }, atTick)` returns `state: 'absent'` and `nextAction: 'none'`. Before assuming no duty is owed after a narrowed source occurrence, check `deriveNoticeFromKernel` (or `deriveNoticeForTransition`): `DERIVATION_TRIGGERED` indicates a derived duty to materialize and read back; `DERIVATION_UNKNOWN` leaves it unresolved pending an independent history check; `DERIVATION_NOT_TRIGGERED` confirms no derived duty.
- **Required fields, voids, and unknown outcomes:**

| Condition | `state` | `status` | `owed` | `nextAction` |
| --- | --- | --- | --- | --- |
| Missing `exists` boolean; missing `voided`, closure (`closed`/`deliveryRecorded`), `dueAt`, or positive `triggeredAt` when `exists: true`; contradictory flags; invalid bounds on closed/voided records; or `derivationUnverified: true` / unknown `derivationStatus` | `'unknown'` | `'insufficient_info'` | `false` | `'retry_read'` |
| `effectUnknown: true` without recorded delivery | `'unknown'` (absent/voided) or `'owed'` (open) | `'delivery_outcome_unknown'` | `false` (absent/voided) or `true` (open) | `'investigate_unknown_outcome'` |
| Confirmed `voided: true` (no recorded/confirmed delivery, `effectUnknown: false`) | `'voided'` | `'voided'` | `false` | `'none'` |
| `deliveryConfirmed: true`, `deliveryRecorded: false`, no positive `closedAt` (`effectUnknown: false`) | `'owed'` | `'delivery_confirmed_unrecorded'` | `true` | `'reconcile_closure'` |
| Open, unvoided, `dueAt < triggeredAt`, no recorded/confirmed delivery (`effectUnknown: false`) | `'owed'` | `'pending'` | `true` | `'deliver_now'` |

  `{}` is treated as unknown (`insufficient_info`), confirmed voided records preserve effective `triggeredAt`, `dueAt`, and `latestCorrectionId`, and inverted open bounds return `validBounds: false`, `canDefer: false`, and `deliveryOverdue: false`.

The browser-compatible subpath also exports `commitmentExtensionAbis`, rule constants and `PORTABLE_COMMITMENT_RULE_V1`. Import the full specification separately from `@ava-protocol/sdk/portable-rules/spec.json` (SHA-256 `3faaac446f705a00942267ac432b72a8d22b1fb6a705a28416e73197a8aa4e1a`). Record its digest alongside the release, ABI and deployed addresses. Rule format v1 has its own version.

## License

Apache-2.0 (see `LICENSE` and `NOTICE`).
