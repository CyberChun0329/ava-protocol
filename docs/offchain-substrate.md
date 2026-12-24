# Choose where to record an action

Keep drafts in the application database, sign receipts when other parties need to verify an attestation, and use the contracts to record and enforce recognised-state transitions, binding Allocation, and formal Challenge or Correction. A recognised state records the protocol's acceptance of a claim under a particular rule and scope.

## Choose the guarantee

A custodian can keep a repair report private while the inspector signs a commitment. In this example the application also registers the commitment as evidence for an on-chain decision. These are different guarantees. The applicable rules determine which records an action needs.

```mermaid
flowchart TB
    D["Private report in app storage"] -->|Commit| M["Report hash"]
    M -->|Attest| S["Signed receipt"]
    M -->|Register| C["Evidence ID"]
    S -.->|Optional| B["Merkle batch"]
    B --> F["Anchor and<br/>inclusion proof"]
    C -->|Verify| V["Recognised state"]
    V -->|Eligible support<br/>and allocator authority| A["Approval"]
```

A reader still needs permission to see the file. To verify an anchored receipt, check the signature, the inclusion proof and the canonical anchor. To execute a binding response, satisfy the contract's own authority and support rules.

## What each record establishes

In these guides, L0, L1 and L2 describe how an application records an action. The same network can support all three. A rollup and its settlement chain are a separate [deployment choice](trust-tiers.md).

| Tier | SDK route | Use it for | What the record establishes |
| --- | --- | --- | --- |
| L0, application data | `offchain-db` | Private drafts, UI state, and workflow coordination | An application record |
| L1, signed receipt | `signed-receipt` / `anchored-receipt` | Attestations, reviews, or evidence intended for later verification | A signed commitment. A canonical Merkle anchor plus an inclusion proof establishes that the commitment was included in a batch at the anchor block |
| L2, on-chain record | `onchain` | Multi-party recognition, Allocation and effect gates, formal Challenge or Correction | The applicable contract checks and recorded state transition |

Store private supporting files off-chain. The [Local Service custody module](../packages/ava-service/README.md#subpath-exports) provides encrypted material storage and recipient-bound encrypted transfers. Commitments and proofs can be shared while the application controls access to the underlying material. Keep the signed receipt and its inclusion proof accessible to the parties who may need to present them.

## Policy routing in `@ava-protocol/sdk`

Set a `fallbackTier` for action keys without a rule and a `defaultTier` for each explicit rule. Pass the circumstances of the action to `resolveActionSubstrate`.

```ts
import { resolveActionSubstrate, type WorkflowSubstratePolicy } from '@ava-protocol/sdk';

const policy: WorkflowSubstratePolicy = {
  version: 'ava.substrate-policy.v1',
  appId,
  workflowKey,
  fallbackTier: 'onchain',
  rules: [
    { actionKey: ACTION_SAVE_DRAFT, defaultTier: 'offchain-db' },
    { actionKey: ACTION_ATTEST, defaultTier: 'anchored-receipt', maxAnchorLagSeconds: 600 },
  ],
};

const decision = resolveActionSubstrate(policy, {
  actionKey: ACTION_ATTEST,
  entersDisputeOrCorrection: true,
});
// { tier: 'onchain', escalated: true, reason: 'dispute' }
```

These signals route an action to `onchain` by default. A matching policy can opt out of each escalation separately.

| Signal set to `true` | Override in the matching rule |
| --- | --- |
| `entersDisputeOrCorrection` | `escalateOnDispute: false` |
| `triggersAllocationGate` | `escalateOnAllocationGate: false` |
| `multiPartyRecognisedStateChange` | `escalateOnMultiParty: false` |

The application executes the route and enforces any `maxAnchorLagSeconds` target. Contract-enforced recognition, approval and correction require the relevant contract call.

## Anchor a batch of signed receipts

### 1. Sign the receipts off-chain

Use `signOffchainReceipt` to sign an EIP-712 receipt. An EOA signs directly, and a contract wallet can validate its signature via ERC-1271. The signature binds the domain, workflow and rule package, parties, commitment, and the receipt's timing and nonce. Creating and signing the receipt uses no on-chain transaction. Optional anchoring and on-chain materialization each require a transaction.

For a verified assessment from `@ava-protocol/agent-sdk`, `prepareDecisionOffchainReceipt` binds the assessment receipt hash as the commitment and defaults `scopeHash` to `receipt.questionsHash`. Supply `options.scopeHash` to override that default. See [AI decision agents](decisions-agents.md) and the [runnable example](../examples/decisions-agent/README.md).

### 2. Anchor the Merkle root

Use `buildReceiptMerkleBatch` to combine receipt digests. An authorised operator submits the root with `anchorBatch`. A Merkle proof establishes inclusion under that root. The signature and the signer’s authority require separate checks.

- Hash each leaf as `keccak256(0x01 || digest)`.
- Hash a sorted pair as `keccak256(0x02 || min(left, right) || max(left, right))`.
- Carry an unpaired rightmost node to the next level unchanged.

### 3. Present an individual receipt on-chain

- **Anchored L1 receipts** use `AVAOffchainAnchorExtension.materializeAnchoredReceipt(batchId, receipt, merkleProof, signature)`. Any relayer can supply the inputs. The contract checks scope, inclusion, signature, expiry, revocation, subject status, and current permission before storing a `MaterializedReceipt`.
- **Signed Core evidence** uses `AVAEvidenceRegistry.registerSignedEvidence` or `registerSignedEvidenceBatch` (up to 20 registrations). A relayer submits the evidence envelope and signature. The Registry checks current authority, policy, deadline, and nonce and records the signer as `registeredBy`. The resulting `evidenceId` can be used in contract flows that accept registered evidence.

## Authority and revocation

Materialization checks authority at execution time. Before materialization, a signer can revoke their receipt via `revokeOwnOffchainReceipt`. An authorised actor can revoke a receipt for their own application with `revokeOffchainReceipt`. For signed Core evidence, a signer can cancel an unused relay nonce with `cancelSignedEvidenceNonce`. A materialized receipt remains in the on-chain history.

Use `verifyOffchainReceiptSignature(client, signed, checkpoint)` or `verifyHistoricalTypedDataSignature(client, { ..., checkpoint })` for historical signature verification at a canonical block. These SDK helpers support EOAs, ERC-1271, and opt-in ERC-6492. An application can check historical authority independently for an audit.

## Store and query receipts with the Local Service

Receipt routes are disabled by default. Enable `enableOffchainReceipts: true` and configure the anchor via `extensions: new AvaExtensions(sdk, { offchainAnchor })` or `offchainAnchorAddress` in `buildAvaService` (or `extensions.offchainAnchor` or `offchainAnchorAddress` in CLI JSON config). The service stores signed envelopes and batch metadata in SQLite. Signing keys and any private materials referenced by the envelope remain in caller custody.

| Route | Use |
| --- | --- |
| `POST /v1/offchain/receipts` | Use the [signed receipt body](../packages/ava-service/README.md#signed-receipts) and bearer authentication. Admission checks the signature, scope, expiry, revocation, materialization status, subject, and current authority at a canonical snapshot. |
| `GET /v1/offchain/receipts` or `GET /v1/offchain/receipts/:digest` | List receipts by cursor or read one by digest, with batch proofs where available. |
| `POST /v1/offchain/batches/prepare` | Group unbatched receipts by application, workflow, and rule package. Use the returned unsigned `AvaCall` to anchor the batch. |
| `POST /v1/offchain/batches/:batchId/release` | Release a prepared batch so its receipts can be grouped again. Confirm the anchor transaction's outcome before releasing. |
| `GET /v1/offchain/batches` or `GET /v1/offchain/batches/:batchId` | List batches by cursor or read one by ID. |
| `GET /v1/projections/unified?appId=<bytes32>` | Read indexed L2 events alongside stored L1 records for one application. A `workflowKey` filter includes chain events whose ABI emits that key. |

Sync reconciles anchoring, materialization, and revocation on the current canonical chain. A reorg can change the projected status, so read the projection's `asOf` checkpoint with the records.
