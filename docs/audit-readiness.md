# Reviewing AVA Protocol

**0.3.0 is a developer preview.** Independent security review and production-network validation are pending. Use this guide to identify claims to verify, checks to reproduce locally and evidence to request for a deployment.

## 1. Audit scope inventory

Record the source revision, enabled modules, chain configuration, deployment addresses, rule packages, tool versions and archive hashes. Use the [specification](spec/protocol-spec.md) to identify the relevant clauses and the [matrix](spec/traceability-matrix.md) to find the code and tests.

| Area | Review question |
| --- | --- |
| [Application registry](../src/AVAApplicationRegistry.sol) and [Core](../src/core/) | Which subject held the role when the action occurred? Which authority is required now? Can a role change alter the attribution of an old decision? |
| [Dependencies](../src/core/AVARecognitionDependencies.sol) | Can a later transition or a lost evidence reference invalidate reliance while leaving prior assessments readable? |
| [Decisions](../src/extensions/decisions/) and [requests](../src/extensions/requests/) | Does the selected response match the approved executor and parameters? Can an attempt lead to a second effect? |
| [Commitment fulfilment](commitment-fulfillment.md) | Who attests to the original order? Does the guard cover every route? Can a recipient still obtain notice after a correction? |
| [Challenges](../src/extensions/challenge/) and [governance](../src/extensions/governance/) | Who can admit, resolve and independently review a case before and after a rule change? |
| [Delegation](../src/extensions/delegation/) and [liveness](../src/extensions/liveness/) | Can mandates widen in a subtree? Can a keeper change a conclusion or override a pending challenge? |
| [Anchors](../src/extensions/offchain/), [privacy](../src/extensions/privacy/), [downstream records](../src/extensions/downstream/) and [foreign evidence](../src/extensions/crosskernel/) | What binds the signer, source, disclosed material, freshness and permitted use? |
| [SDK](../packages/ava-sdk/), [agent SDK](../packages/ava-agent-sdk/) and [service](../packages/ava-service/) | How do callers handle abstention, reorganisation, interrupted submission and a stale index? |
| [Rust custody](../rust/ava-custody/src/) | Can an authorised reader verify the same historical material after rotation or restore? Who can obtain plaintext? |

Tests and examples provide evidence for the review. Assess third-party consensus software, application policies and external systems separately.

## 2. Inspect the deployment

Check that the operator can demonstrate each [trust assumption](trust-tiers.md) on the intended network.

- Identify who controls validator keys, root administration, application administration and operational accounts. Verify separation of duties and the accountable party behind each root subject.
- Read back `ADMIN` and `pendingAdmin`. Check sealed workflows, active package IDs, module identities and correction bindings. Include a prohibited permission in installation checks.
- Compare deployment receipts, runtime hashes and application declarations through an independent observer. Record the block hash, the finality criterion and the result.
- Trace one [work order](../examples/independent-app/README.md) from evidence to closure and correction. For a real installation, repeat with its own rules, including a refused action followed by a legitimate one.

## 3. Interpret the proof evidence

[Lean](../formal/lean/README.md) checks 78 exported theorems in five models covering dependency traversal, execution, correction, hierarchical delegation and commitment fulfilment. Use the [proof map](spec/lean-traceability.md) for the assumptions and the [implementation tests](../test/) for the corresponding code paths.

For example, the independent review model starts with a registered case and an available reviewer. Check admission in `AVAChallengeExtension.screenChallenge`, the reviewer's current grant and conflicts, and access to case evidence separately. An authorised route in the model cannot ensure that an eligible person acts or that a transaction is included.

Inspect the implementation beyond these models.

- Check that packed storage, integer limits, assembly encodings and updates to current records preserve historical readback.
- Exercise policy callbacks, contract wallets and token transfers under the applicable reentrancy locks. Verify domains, nonces, adapter code and configuration, and token balance changes.
- Measure gas at the limits for shared dependencies, option pools and batches. Verify how the application handles failed or incomplete reads.

## 4. Check custody and signatures

| Boundary | Evidence to inspect |
| --- | --- |
| [Vault](../rust/ava-custody/src/vault.rs) | Key commitment, derived key, authenticated context and ciphertext hash for a v2 record. Test an incorrect key and a restored historical record. |
| [Transfer](../rust/ava-custody/src/transfer.rs) | Recipient binding and the X25519 + ML-KEM-768 transcript. Check the distinction between the transfer version and the enclosed vault version. |
| [Local files](../rust/ava-custody/src/private_files.rs) and [operator](../rust/ava-custody/src/operator.rs) | File ownership, path and symlink handling, duplicate fields, secret buffer lifetime and failure during key rotation. |
| Wallet and delegated signatures | Chain, verifying contract, typed message, current mandate and signer scope. Historical ERC-1271 verification needs wallet code and a call at the same canonical block. |

## 5. Remaining operational risks

| Exposure | What the operator must verify |
| --- | --- |
| One operator controls inclusion and history. | Keep an independent observer and anchor checkpoints outside the operator's control as required by the selected tier. |
| A source can change before [foreign evidence](cross-kernel-recognition.md) is updated. | Verify the attesting quorum, source finality, freshness and revocation delivery. Record the acceptable delay. |
| An external system can accept actions outside the contract. | Enforce [complete mediation](spec/external-effects.md), durable deduplication and reconciliation on every route. |
| A keeper, relayer or reviewer can be unavailable. | Establish who may take over, with which authority and before which deadline. |
| An equal timestamp may leave order unknown. | Verify the timeline and positions or follow the procedure for `Unknown`. |
| Clock skew can affect a deadline. | Compare the configured margin with timestamp skew, block period and finality lag. |
| A canonical block can change before finality. | Pin related reads and check settlement separately before an irreversible effect. |
| The preview lacks independent assurance. | Use disposable accounts and synthetic records for evaluation. |
| An unpinned dynamic requester challenge probe can receive empty revert data, including from a call that runs out of gas. | Pin `CHALLENGE_EXTENSION` for production [liveness checks](liveness-extensions.md). Constructor-known inner guard and rule challenge modules fail closed directly, while dynamic package-bound requester probes can still interpret empty data as an absent selector. |
| Archived v1 vault records lack a key commitment. | Keep legacy transfer opt-in limited to identified archives. Follow the [reader-first migration](migration-guide.md#vault-v2-key-committing-rollout-order). |

## 6. Run the checks

Run from a clean checkout with Node.js 24 or later, Foundry 1.5.1, stable Rust with Clippy and the [pinned Lean toolchain](../formal/lean/lean-toolchain). The initial Forge build prepares Solidity 0.8.26 and the Anvil fixture. Use [the default compiler settings](../foundry.toml) for release measurements.

```sh
npm ci --ignore-scripts --cache .tmp/npm-cache
node scripts/run_sol_shard.mjs --build-prod --online
forge build --offline test/RequestAllocation.t.sol
npm run test:sol:sharded
forge build --sizes --offline src
npm run abi -- --check
npm run typecheck
npm run test:ts:coverage
npm run test:rust
CARGO_TARGET_DIR=.build/rust-target cargo clippy --manifest-path rust/ava-custody/Cargo.toml --all-targets --locked -- -D warnings
npm run test:lean
npm run test:lean:audit
npm run pack:sdk
npm run test:consumer:new-app -- --all-modes
npm run test:smoke:tiers
```

Compare the [Lean checks](../formal/lean/README.md) and local results with the [nine release checks](versioning-and-stability.md#2-release-checks). Record any failures and skipped checks.

The [smoke test](../deploy/trust-tiers/README.md) runs on local chains. The [Base Sepolia](performance-benchmarks.md#public-testnet-validation-base-sepolia) and [Besu QBFT](performance-benchmarks.md#private-qbft-validation-hyperledger-besu) results cover earlier builds identified in those sections. Record each deployment and independent review against the exact build it covered.
