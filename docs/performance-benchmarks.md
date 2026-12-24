# AVA Protocol performance and deployment costs

On local Anvil (Cancun), deploying Core and the standard extensions uses **51,050,965 gas** across 16 transactions. Application and rule-package setup uses **1,881,423 gas** across 9 transactions. Each full workflow uses **7 transactions** and **2,204 bytes of calldata**, costing **2,207,120 gas** on the first run and a median of **1,910,218 gas** across subsequent runs on consecutive recognised states with stable package terms.

## Benchmark the current build

Build the production contracts, `PackingExecutorFixture` (`test/RuntimeSizeAndStoragePacking.t.sol`), and SDK runtime from the same checkout with the [default compiler profile](../foundry.toml).

```sh
forge build src script test/helpers/PermissiveApplicationModule.sol test/RequestAllocation.t.sol test/RuntimeSizeAndStoragePacking.t.sol
npm run build:runtime
node scripts/benchmark_trust_tiers.mjs --json --iterations 100 --crypto-iterations 100
```

The [benchmark](../scripts/benchmark_trust_tiers.mjs) runs on local Anvil. Check `evm.executorMode` and `evm.firstLoop` before comparing runs. `PackingExecutorFixture` consumes and completes in one call; without it, the workflow takes eight writes and 2,240 bytes of calldata.

The deployment, workflow-stage, and [Rust custody](#rust-custody) tables below come from one 100-iteration `benchmark_trust_tiers.mjs` run against the `0.2.0` sources (2026-12-24, git tree `src` `762360958c3312f431e6ba03b5968e8bc5617b9f`, `rust/ava-custody` `e693e551c9122e8335c9a6d08a1065f3f012ff15`, Apple M4 Pro, macOS arm64, Node v24.12.0, solc 0.8.26, default Foundry profile, Cancun on chain `313379`, `PackingExecutorFixture`, 7 transactions / 2,204 bytes calldata on `firstLoop`), using the default deadline offset (latest block timestamp plus one day). Zero bytes in the encoded timestamp or deadline can slightly change calldata gas (for example, ±12 gas per zero byte). Later sections note their own fixtures and measurement runs.

## Deployment and daily use

The [request contract](../src/extensions/requests/AVARequestAllocation.sol) packs four 64-bit request IDs per storage slot by `stateId / 4` (with `stateId % 4` selecting the lane), inherits matching package defaults for `responseClass` and `burdenHash`, reuses loaded terms during execution, and checks [authority after approval](governance.md#authority-after-approval).

| Operation | Transactions | Gas |
| --- | ---: | ---: |
| Core and standard extensions | 16 | 51,050,965 |
| Application and rule setup | 9 | 1,881,423 |
| First workflow | 7 | 2,207,120 |
| Workflows 2–100, median | 7 each | 1,910,218 |

The deployment figures exclude the example policies, executor and optional commitment extensions. Each median describes one workflow. The benchmark reports distributions rather than a sum across all 100 runs. Setup registers the application, assigns four subjects, grants permissions in one batch, registers the rule package, binds the request origin, and registers a disclosure policy.

The benchmark uses `DefaultAVACorePolicyBundle`, `DefaultAVAExtensionPolicyModule`, and `PermissiveApplicationModule`. The creator and allocator keep separate, stable authority IDs. Each workflow uses distinct parameters and ends with a [canonical explanation](../packages/ava-sdk/src/explain.ts) verifying consumption and completion.

| Stage | First gas | Later median gas | Local p50 ms | Local p95 ms |
| --- | ---: | ---: | ---: | ---: |
| Register evidence | 269,937 | 187,882 | 14.22 | 15.05 |
| Register governed object | 315,886 | 253,777 | 13.58 | 15.32 |
| Form Challengeable state | 433,420 | 418,252 | 15.85 | 17.31 |
| Vest recognised state | 245,977 | 245,989 | 14.16 | 15.75 |
| Create request | 414,751 | 297,215 | 14.78 | 16.63 |
| Approve Allocation | 254,426 | 234,368 | 15.17 | 16.76 |
| Consume and complete | 272,723 | 272,735 | 15.28 | 17.12 |
| Explain request | — | — | 3.01 | 5.25 |
| Full workflow | 2,207,120 | 1,910,218 | 107.22 | 113.40 |

Latency includes RPC and receipt observation across all 100 workflows with a 10 ms polling interval. Local Anvil timings reflect single-host execution and do not predict network inclusion or finality.

### Slot packing and term defaults

Two storage choices govern per-request gas in `AVARequestAllocation`:

- **Packed request index.** Because four consecutive state IDs share one storage slot (`stateId / 4`), creating a request in a populated slot avoids a cold zero-to-nonzero `SSTORE` (~17,100 gas lower than opening a new slot). Sparse workloads where each request lands in a distinct slot pay the cold slot allocation on every request.
- **Package term defaults.** Requests whose `responseClass` or `burdenHash` matches the package default omit per-request term writes. Varying either term per request stores the non-default value on the request record.

### WorkOrder

The [WorkOrder consumer](../examples/independent-app/check.ts) installed the 0.2.0 archives and ran on local Anvil on 2026-12-24 (chain `31337`, default automining). The table excludes deployment, installation and the admin handover. The encoded deadline can slightly change calldata gas between runs.

| Default run | Transactions | Calldata B | Gas |
| --- | ---: | ---: | ---: |
| Register inspection, recognise completion, approve and close | 7 | 2,140 | 2,405,051 |
| Revoke and restore manager role Allocation permission | 2 | 264 | 76,975 |
| Register correction evidence, challenge effect and record limited finding | 3 | 1,100 | 1,295,735 |

Together these 12 transactions used **3,777,761 gas** and **3,504 bytes** of calldata. In a separate run (`AVA_WORK_ORDER_RULE_LIFECYCLE=1`), the manager approved a second order under the original package. The executor closed it after the successor took effect. The `rule-lifecycle` phase alone used **6,726,491 gas** and **11,340 bytes** across 19 transactions.

### Optional batch costs

A [commitment batch](commitment-fulfillment.md) encodes an 8-byte `AVAB` v1 header (`0x415641420101` + `itemCount`) and 312 bytes per slot (3,128 bytes for ten slots before signature, authorisation fields, handoff epochs and ABI framing). The 256-slot wire format limit is **not** a measured safe settlement size for a 30M-gas block, and `MAX_AUTO_NOTICE_ORIGINS` (16 distinct origins) neither caps total notices at 16 (shared origins fan out across all matching slots) nor sets a fixed gas ceiling (per-state chain length up to 64 hops and per-origin fan-out both add gas).

Measured standalone `settleBatch` transaction receipt gas (completely isolated from setup; prior `0.2.0` measurement; Apple M4 Pro, macOS arm64, Node v24.12.0, solc 0.8.26 via-IR optimizer 200, local Anvil Cancun with block gas limit raised to 60M so oversize batches complete; `S_at_selection_default`, downgraded origins with inline notice materialization enabled):

| Scenario | Slots | Distinct origins | Hops/origin | Tx calldata B | `settleBatch` gas | Fits 30M block | Inline notices | Deferred / recovery |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | --- |
| Repeated-origin fan-out (16) | 16 | 1 | 1 | 5,988 | 2,503,645 | Yes | 16 | None |
| Repeated-origin fan-out (64) | 64 | 1 | 1 | 22,500 | 9,174,102 | Yes | 64 | None |
| Repeated-origin fan-out (128) | 128 | 1 | 1 | 44,516 | 18,094,406 | Yes | 128 | None |
| Repeated-origin fan-out (256) | 256 | 1 | 1 | 88,548 | 36,026,541 | **No** | 256 | Exceeds 30M block |
| 18 short-chain origins (16/2 split) | 18 | 18 | 1 | 6,660 | 3,101,346 | Yes | 16 | 2 `BatchNoticeMaterializationDeferred`; resumed via `tryMaterializeNoticesForOrigin` at 137,665 gas/origin (275,330 total) |
| Single 64-hop origin (1 slot) | 1 | 1 | 64 | 804 | 813,767 | Yes | 1 | None |
| Repeated 64-hop origin (64 slots) | 64 | 1 | 64 | 22,500 | 9,565,962 | Yes | 64 | None (single 64-hop scan amortized) |
| 16 distinct 64-hop origins (16 slots) | 16 | 16 | 64 | 5,988 | 9,212,041 | Yes | 16 | None (1,024 link reads inline) |
| Single 65-hop origin (`UNKNOWN`) | 1 | 1 | 65 | 804 | 741,332 | Yes | 0 | `DERIVATION_UNKNOWN`; explicit `materializeNoticeForTransition` recovers in 135,766 gas |

Budget separately for any later item review (`materializeLeaf`), deferred notice materialization, notice delivery and external effect.

### Recovery and correction

`npm run test:sol:gas` verifies the [Foundry gas snapshot](../.gas-snapshot) covering **796** deterministic tests across 63 suites. Whole-test figures include test setup and assertions; use transaction receipts above for fee estimates.

| Whole-test gas | Gas |
| --- | ---: |
| `testRestoredSourceRequiresFreshAllocationAndPreservesOldDecision` | 2,292,326 |
| `testNoEffectFailureRecoversOnceAndAppliesOneRealEffect` | 2,612,096 |
| `testIndependentWithdrawalSurvivesOrdinaryVetoAndHistoricalInputLoss` | 1,569,984 |

## Contract sizes

Runtime headroom is relative to the 24,576-byte EIP-170 limit. Creation size excludes constructor arguments. Measured with `forge build --sizes --skip test --skip script --offline` against the same `src` tree (`762360958c3312f431e6ba03b5968e8bc5617b9f`). See [release checks](versioning-and-stability.md#2-release-checks) for required margins.

| Contract | Runtime B | Headroom B | Creation B |
| --- | ---: | ---: | ---: |
| `AVABatchCommitmentExtension` | 22,319 | 2,257 | 25,446 |
| `AVAEvidenceRegistry` | 21,797 | 2,779 | 23,150 |
| `AVAGovernanceKernel` | 21,031 | 3,545 | 35,774 |
| `AVARequestAllocation` | 20,972 | 3,604 | 29,110 |
| `AVADecisionRegistry` | 20,582 | 3,994 | 22,677 |
| `AVAHierarchicalDelegation` | 20,562 | 4,014 | 22,161 |
| `AVADecisionWitnessValidation` | 20,223 | 4,353 | 20,256 |
| `AVACoreRulePackageRegistry` | 19,030 | 5,546 | 19,516 |
| `AVAChallengeExtension` | 18,081 | 6,495 | 19,623 |
| `AVARequestSupport` | 17,874 | 6,702 | 18,675 |
| `AVACorrectionRegistry` | 17,849 | 6,727 | 18,082 |
| `AVACrossKernelEvidencePolicy` | 15,581 | 8,995 | 17,045 |
| `AVACrossKernelAnchor` | 14,401 | 10,175 | 15,140 |
| `AVANoticeObligationExtension` | 13,734 | 10,842 | 14,735 |
| `AVARecognitionDependencies` | 12,021 | 12,555 | 12,298 |
| `AVAOffchainAnchorExtension` | 9,380 | 15,196 | 10,190 |
| `AVALivenessGuard` | 8,564 | 16,012 | 9,691 |
| `AVAWorkflowPolicyRouter` | 8,475 | 16,101 | 9,164 |
| `AVALeasePolicy` | 8,238 | 16,338 | 9,175 |
| `AVAKeeperGateway` | 7,253 | 17,323 | 8,156 |
| `AVAExecutionLifecycle` | 6,572 | 18,004 | 6,647 |
| `AVADispatchTrackGuard` | 6,561 | 18,015 | 7,141 |
| `AVAChallengePolicyValidation` | 4,968 | 19,608 | 4,998 |
| `AVAApplicationRegistry` | 3,350 | 21,226 | 3,561 |
| `AVADisclosurePolicyRegistry` | 3,085 | 21,491 | 3,556 |
| `AVAIdentityRegistry` | 2,873 | 21,703 | 3,105 |
| `AVAAuthorityMatrix` | 2,399 | 22,177 | 2,886 |

`AVAAuthorityMatrix` packs each `(appId, roleKey, actionKey)` permission flag and monotonic `uint64 revocationEpoch` in one storage slot. On local Anvil (Cancun, `rootAdmin` path; `appAdmin` adds `2,212` gas and calldata varies by `±12` gas per zero byte), standalone `setPermission` receipts measure **55,563 gas** for an initial `false -> true` grant, **38,512 gas** for a `true -> false` revocation, **38,463 gas** for a subsequent `false -> true` restore (**76,975 gas** for a revoke-and-restore cycle), and **35,433** / **35,445 gas** for `false -> false` / `true -> true` no-op writes that skip redundant `SSTORE`s (132 B calldata with 32 zero bytes for `false` and 31 for `true`).

## SDK and service reads

- The [installation test](../packages/ava-sdk/test/verification-and-helper-pinning.test.ts) checks three rule packages (two with module requirements) and asserts at most **10 RPC waves** with at least **10 concurrent reads**; an instrumented run of the same fixture measured **81 simulated `eth_call` requests** and **29,176 bytes** of serialised parameters and results across four rounds, excluding transport framing. If a combined package-and-module read fails, the verifier falls back to individual checks to pinpoint the failure.
- [Index recovery](../packages/ava-service/test/query-checkpoint.test.ts) preserves the checkpoint on read failure for clean retry and treats equivalent block hashes case-insensitively without replaying logs.
- The [300-request impact case](../packages/ava-service/test/batch-and-impact-concurrency.test.ts) issues **345 support subcalls** (85 exact-only, 85 scoped-only, 130 both); batching determines RPC call count.
- The [one-hop explanation](../packages/ava-sdk/test/explain.test.ts) reuses state and evidence reads at one pinned block across three sequential batches and checks each transition ID separately.

Minified ES2022 browser bundle sizes below are measured with `esbuild` (`viem` external; prior `0.2.0` build). [Browser bundle tests](../packages/ava-sdk/test/browser-bundle.test.ts) enforce upper size caps on the main entry points and narrow `evaluateNoticeLifecycle` (while `Request and effect explanations` is checked for non-emptiness and tree-shaking without an upper cap), and [portable-rules tests](../packages/ava-sdk/test/portable-rules.test.ts) enforce the full and evaluator-only `portable-rules` caps; the standalone `readPermissionState`, standalone `evaluatePortableRuleV1`, and combined `AvaServiceClient` + `AvaTransactionFlow` rows are direct `esbuild` measurements (the combined row counts shared code once).

| Import | Minified B |
| --- | ---: |
| `AvaSdk` | 56,197 |
| `readPermissionState` (standalone narrow import) | 3,794 |
| Request and effect explanations | 29,069 |
| Optional extension verifier and names | 7,702 |
| `evaluatePortableRuleV1` (portable rules) | 6,371 |
| `evaluateNoticeLifecycle` (portable rules, narrow import) | 3,822 |
| `AvaServiceClient` | 13,847 |
| `AvaTransactionFlow` | 9,826 |
| Service client and transaction flow together | 22,345 |
| External effect helpers and adapter | 7,951 |

## Rust custody

The [benchmark](../scripts/benchmark_trust_tiers.mjs) mirrors [`LocalMaterialCustody`](../packages/ava-service/src/custody.ts) by sending `check` before the first `put`, separating executable startup from write latency across three `rustCustody` fields:

| Field | Interval |
| --- | --- |
| `startupAndCheckMs` | From spawning the worker until it loads credentials and confirms v2 write support (including Vault directory creation if needed). |
| `firstPutMs` | First `put` request to response, including encryption, file sync, exclusive publication, and directory sync. Also included in `operations.vaultPutAes256Gcm`. |
| `timeToFirstPutMs` | End-to-end time from launch through the first write receipt, including both intervals and caller overhead. |

Measured with a release build (700,528 bytes, `x25519-mlkem768`) over 100 iterations (4,096-byte plaintext payload, 10,522-byte sealed bundle) on a persistent `--worker` process (`startupAndCheckMs`: 2.75 ms, `firstPutMs`: 0.54 ms, `timeToFirstPutMs`: 3.32 ms):

| Operation | Local p50 ms | Local p95 ms | Local max ms |
| --- | ---: | ---: | ---: |
| Vault write (AES-256-GCM) | 0.32 | 0.43 | 1.94 |
| Generate transfer key | 0.19 | 0.26 | 0.30 |
| Seal transfer | 0.31 | 0.41 | 0.49 |
| Open transfer | 0.14 | 0.17 | 0.19 |

The first launch of a newly installed binary can include OS executable verification (observed up to ~2.25 s on macOS arm64 before Rust `main`, while the first `put` itself remained 1–2 ms). For latency-sensitive uploads, [verify the configuration before admitting writes](../packages/ava-service/README.md#custody-startup). For backup capacity, see the [encrypted archive limit](versioning-and-stability.md#rust-custody-and-stored-formats).

## Estimating network fees

Multiply receipt gas by the effective gas price in wei and divide by `10^18` for the execution fee in ETH. At an assumed 0.01 gwei, a 1,910,218-gas workflow costs `0.00001910218 ETH` in execution gas. Add any network-specific data and operator fees; permissioned chains may charge zero fees while still enforcing gas limits.

The benchmark report includes fee projections across deployment tiers. See [Trust tiers](trust-tiers.md) for finality assumptions and [Off-chain receipts](offchain-substrate.md) for anchoring costs.
