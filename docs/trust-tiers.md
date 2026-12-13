# Choose a network and its trust model

The same AVA Core release can run on a single-organisation chain, a consortium chain, or a public chain or rollup. The deployment determines who produces blocks, when observers can rely on those blocks, and how they verify the history. These trust profiles apply to the EVM chain in the [on-chain and off-chain architecture](offchain-substrate.md).

## Contract code and signing domains

Use the same release sources and pinned [Foundry profile](../foundry.toml) on every tier. Core and the standard execution and challenge extensions are non-upgradeable. See [contract sizes](performance-benchmarks.md#contract-sizes) for measured runtime sizes against the 24,576-byte EIP-170 limit.

If you need matching addresses across chains, use [`DeployAVACore.runDeterministic`](../script/DeployAVACore.s.sol). Match the CREATE2 deployer and its code, the release build, linked-library addresses and code, and the salt and constructor inputs, including the bootstrap admin. Runtime hashes also depend on the immutable values set by the constructor. Read back the addresses and runtime hashes on each chain. [Deployment templates and commands](../deploy/trust-tiers/README.md)

The evidence and off-chain receipt EIP-712 domains include `block.chainid` and the verifying contract address. Allocation commitments also include both values. Matching addresses on distinct chain IDs still produce distinct domains and commitments. [Evidence Registry](../src/core/AVAEvidenceRegistry.sol) · [Off-chain Anchor](../src/extensions/offchain/AVAOffchainAnchorExtension.sol) · [Request Allocation](../src/extensions/requests/AVARequestAllocation.sol)

## Compare network profiles

| Dimension | Tier 1 · Single organisation | Tier 2 · Consortium | Tier 3 · Public chain or rollup |
| --- | --- | --- | --- |
| Block production | One organisation controls the validator. | Independent organisations run permissioned QBFT validators. | Public validators, or a rollup sequencer with L1 settlement. |
| When to rely | The validator seals the block. External reliance also requires anchoring and independent observation. | A block has quorum commit seals under the consortium's fault assumptions. | Use the target chain's finality or rollup settlement policy. |
| Residual risks | The operator can rewrite or withhold history. | Faults above the configured tolerance, collusion and validator outages can compromise safety or availability. | Pre-finality reorgs, sequencing delays or reordering, and compromised governance keys. |
| External verification | Independent observer and periodic state-root anchors for external reliance. | Independent observers, with optional public anchors. | Independent full or archive nodes and canonical checkpoints. |
| Recommended clock-skew budget | At most 15 s, with disciplined validator clocks. | At most 15 s across peers. | At most 30 s where suitable for the target chain. |
| SDK receipt depth | 1, with separate anchor checks for external reliance. | 1 after QBFT commit. | Profile default 12. Determine protocol finality separately. |

## Requirements for all deployments

### 1. Separate administration, execution and block production

Separate custody across the following four domains.

1. **Block production.** Keep validator or sequencer keys on isolated infrastructure and outside the custody of administrators and executors.
2. **Core root administration.** `AVAApplicationRegistry.ADMIN` registers application namespaces, manages root handover and can revoke delegated application administration. Use institutional custody with explicit approval rules.
3. **Application and rule governance.** The application admin manages subjects, permissions and initial rule packages. After `AVACoreRulePackageRegistry.sealGovernance`, the bound `IAVARuleGovernance` controller governs rule changes and cannot be replaced by an administrator.
4. **Operational execution.** Agents, service runtimes, relayers and keepers receive only the permissions needed for their workflow. Scoped mandates can be revoked through [delegation](agent-delegation.md). Keep administrative and block-production credentials out of executor custody.

Use [`verifyInstallation`](../packages/ava-sdk/src/installation.ts) to check the configured administration, required subjects and forbidden permissions at a canonical block. The deployment operator verifies off-chain custody.

### 2. Identify the accountable person or institution

Register the root subjects for authority and delegation in [`AVAIdentityRegistry`](../src/core/AVAIdentityRegistry.sol). Maintain an off-chain identity or institutional registry record that binds each root `subjectId` to an accountable person, office or legal entity able to revoke authority. The ledger verifies registered identity and authority links. Establishing legal identity and custody is a deployment responsibility. [Protocol specification §3.1](spec/protocol-spec.md#31-axiom-admission-rule)

### 3. Select nodes for production use

Use ephemeral Anvil for local development and tests. For persistent Tier 1 and Tier 2 deployments, operate signed-block nodes with persistent storage, explicit peering and isolated validator custody. The Besu templates enable Cancun at genesis, set a 2 s active block period and a 30 s empty-block period, and configure a zero base fee.

Run an independent observer outside the validators' write path with its own data store and without validator signing keys. Give auditors an isolated read endpoint and keep validator management RPC on a separate authenticated path. The supplied Compose files illustrate the node layout. Deployers configure the actual observer's access and operational independence. [Reference templates](../deploy/trust-tiers/README.md)

## What each network requires

### Tier 1 — Single organisation (`local-org`)

A single validator suits internal workflows where one organisation can operate the chain. The operator controls transaction inclusion and the host clock and can reconstruct an alternate history. [Single-validator template](../deploy/trust-tiers/local-org/besu-qbft-single.compose.yml) · [Genesis](../deploy/trust-tiers/local-org/genesis-local-qbft.json)

If a counterparty, regulator or auditor will rely on the deployment, publish signed block or state-root anchors to Tier 2 or Tier 3 within a declared freshness window. Have an independent observer check canonical headers against those anchors. The receiving anchor bounds when the commitment was made. The source block's timestamp remains an operator's attestation.

### Tier 2 — Consortium (`consortium`)

Independent organisations each control a validator under their own key custody. Besu QBFT requires `ceil(2N / 3)` commit seals. The three-validator template has a quorum of two and can tolerate one honest node going offline. Byzantine fault tolerance requires at least four validators and a three-validator quorum for `f = 1`. Size a production consortium for its required fault tolerance with `N >= 3f + 1`, and specify membership and rotation rules in the consortium charter.

Check commit seals and canonical headers through an independent observer. A public anchor can support audits outside the consortium. Set and monitor a peer clock-skew budget for deadline-sensitive workflows. [Three-validator staging template](../deploy/trust-tiers/consortium/besu-qbft-3val.compose.yml) · [Genesis](../deploy/trust-tiers/consortium/genesis-consortium-qbft.json)

### Tier 3 — Public chain or rollup (`public`)

Use an independent RPC and pin related reads to one canonical block with [`withCanonicalSnapshot`](../packages/ava-sdk/src/read-point.ts). To check deployment receipts through that RPC, use [`exportPublicDeployment`](../packages/ava-sdk/src/deployment.ts) with the `verification` option. Its confirmation count uses the latest canonical head. See the [public deployment steps](../deploy/trust-tiers/README.md#tier-3--public-chain-or-rollup) for administrator handover and readback.

Apply the chain's finality criterion before treating an allocation or execution as settled. On a rollup, the required L1 settlement may come after sequencer confirmation.

Public proposers and rollup sequencers determine block timestamps within their chain's rules. Plan for the chain's clock and sequencing behavior when you configure deadlines.

## Allow for clock skew and finality

[`AVAEventTime.compareSeconds`](../src/core/AVAEventTime.sol) returns `Unknown` for equal seconds. To order events within the same second, `comparePoints` needs two points on the same nonzero timeline. `compareRecordedCut` can use positions in one native recording stream. The application must establish that the points or positions belong to the same verified timeline or stream before comparing them.

Choose validity windows, deadlines and freshness limits whose planning margin exceeds the deployment's clock skew, block period and finality lag.

```text
minimum_margin > maxTimestampSkewSeconds + blockPeriodSeconds + finalityLagSeconds
```

Request consumption requires `block.timestamp < validUntil`. Equality fails. A [point-based deadline](liveness-extensions.md) can accept an earlier verified position in the same second.

## How long can stale evidence remain usable?

A foreign proof expires against the source timestamp in its anchor. Recorded revocations block subsequent live reliance and preserve historical records. The optional source confirmation window requires a recent anchor for the configured source. An individual proof still needs a valid inclusion and its own unexpired window. See [Cross-kernel recognition](cross-kernel-recognition.md) for proof renewal, revocation and the limits of committee attestation.

## Verify an installation

1. **Check the deployed code and links.** Use the independent observer with [`AvaSdk.verify`](../packages/ava-sdk/src/index.ts), [`AvaExtensions.verify`](../packages/ava-sdk/src/extensions.ts) and, where applicable, [`verifyOptionalExtensions`](../packages/ava-sdk/src/optional-extensions.ts). Compare runtime hashes against trusted build artifacts. For optional contracts, pass `expectedCodeHashes` to `verifyOptionalExtensions`.
2. **Check the deployment transactions.** Supply the Foundry broadcasts and matching artifact loader to [`exportPublicDeployment`](../packages/ava-sdk/src/deployment.ts) from `@ava-protocol/sdk/deployment`. Pass `verification: { client, confirmations }` with the independent observer as `client`. Compare the intended build hashes and check network finality separately.
3. **Check who can act.** Run [`verifyInstallation`](../packages/ava-sdk/src/installation.ts) with expected root and application administrators, pending transfers, subjects, forbidden permissions, and the governance controller. After a root handover, expect the new root and a zero pending root. Require `ready === true` and resolve any reported `findings` before relying on the installation.
4. **Check the reference templates locally.** Use the [local smoke verifier](../deploy/trust-tiers/README.md#run-the-local-smoke-test) to check the configuration files and compare deployments and chain-bound domains on two Anvil chains.

```bash
node deploy/trust-tiers/smoke-trust-tiers.mjs
```

## Related guides

- [Architecture](architecture.md)
- [On-chain and off-chain architecture](offchain-substrate.md)
- [Governance records and entry points](governance.md)
- [Scoped agent delegation](agent-delegation.md)
- [Cross-kernel recognition](cross-kernel-recognition.md)
- [Performance benchmarks](performance-benchmarks.md)
- [Deployment templates and smoke verifier](../deploy/trust-tiers/README.md)
