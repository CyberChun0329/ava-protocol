# AVA Protocol performance and deployment costs

One workflow used **7 transactions** and **2,204 bytes of calldata** on local Anvil. The first cost **2,192,303 gas**. The median for workflows 2–100 was **1,895,772 gas** with consecutive recognised states and stable terms. [WorkOrder](#workorder) uses an application-specific executor and measures role changes and correction separately.

## Benchmark the current build

Build the production contracts, `PackingExecutorFixture` (`test/RuntimeSizeAndStoragePacking.t.sol`), and SDK runtime from the same checkout with the [default compiler profile](../foundry.toml).

```sh
node scripts/run_sol_shard.mjs --build-prod --online
forge build --offline test/helpers/PermissiveApplicationModule.sol test/RuntimeSizeAndStoragePacking.t.sol
npm run build:runtime
node scripts/benchmark_trust_tiers.mjs --json --iterations 100 --crypto-iterations 100
```

The [benchmark](../scripts/benchmark_trust_tiers.mjs) runs on local Anvil. Check `evm.executorMode` and `evm.firstLoop` before comparing runs. `PackingExecutorFixture` consumes and completes in one call; without it, the workflow takes eight writes and 2,240 bytes of calldata.

The deployment, workflow and [custody](#rust-custody) tables use one 100-iteration run of the 0.3.0 preview on 2026-12-28. The host was an Apple M4 Pro running macOS arm64 and Node.js 24.12.0. Solidity used 0.8.26 with the default profile on Anvil Cancun (chain `313379`).

To match the measured code to a checkout, run `git rev-parse HEAD:src HEAD:rust/ava-custody`. The Git tree IDs for this build are `e4bd7600e09ef20dd677ee0d8101acc996fbcbf9` and `1e3cd4b9f247c437d56d34eab61cb1f5f956747b`, respectively.

The deadline defaults to the latest block timestamp plus one day. Each calldata byte that changes from nonzero to zero reduces the intrinsic cost by 12 gas. Small differences between runs can come from timestamps alone.

## Deployment and daily use

The [request contract](../src/extensions/requests/AVARequestAllocation.sol) packs four 64-bit request IDs per storage slot by `stateId / 4` (with `stateId % 4` selecting the lane), inherits matching package defaults for `responseClass` and `burdenHash`, reuses loaded terms during execution, and checks [authority after approval](governance.md#authority-after-approval).

| Operation | Transactions | Gas |
| --- | ---: | ---: |
| Core and standard extensions | 16 | 48,810,184 |
| Application and rule setup | 10 | 2,032,774 |
| First workflow | 7 | 2,192,303 |
| Workflows 2–100, median | 7 each | 1,895,772 |

The deployment figures exclude the example policies, executor and optional commitment extensions. Each median describes one workflow. The benchmark reports distributions rather than a sum across all 100 runs. Setup deploys `PermissiveApplicationModule`, registers the application, assigns four subjects, grants permissions in one batch, registers the rule package, binds the request origin, and registers a disclosure policy.

The benchmark uses `DefaultAVACorePolicyBundle`, `DefaultAVAExtensionPolicyModule`, and `PermissiveApplicationModule`. The creator and allocator keep separate, stable authority IDs. Each workflow uses distinct parameters and ends with a [canonical explanation](../packages/ava-sdk/src/explain.ts) verifying consumption and completion.

| Stage | First gas | Later median gas | Local p50 ms | Local p95 ms |
| --- | ---: | ---: | ---: | ---: |
| Register evidence | 267,467 | 185,412 | 13.21 | 14.48 |
| Register governed object | 315,196 | 253,087 | 13.44 | 14.23 |
| Form Challengeable state | 429,728 | 414,931 | 15.56 | 16.81 |
| Vest recognised state | 244,695 | 244,707 | 14.16 | 14.85 |
| Create request | 417,244 | 299,708 | 14.72 | 16.13 |
| Approve Allocation | 249,871 | 229,813 | 14.79 | 15.85 |
| Consume and complete | 268,102 | 268,114 | 15.01 | 16.04 |
| Explain request | — | — | 2.75 | 4.93 |
| Full workflow | 2,192,303 | 1,895,772 | 104.33 | 109.68 |

Latency includes RPC and receipt observation across all 100 workflows with a 10 ms polling interval. Local Anvil timings reflect single-host execution and do not predict network inclusion or finality.

### Slot packing and term defaults

Two storage choices govern per-request gas in `AVARequestAllocation`:

- **Packed request index.** Because four consecutive state IDs share one storage slot (`stateId / 4`), creating a request in a populated slot avoids a cold zero-to-nonzero `SSTORE` (~17,100 gas lower than opening a new slot). Sparse workloads where each request lands in a distinct slot pay the cold slot allocation on every request.
- **Package term defaults.** Requests whose `responseClass` or `burdenHash` matches the package default omit per-request term writes. Varying either term per request stores the non-default value on the request record.

### WorkOrder

The [WorkOrder consumer](../examples/independent-app/check.ts) installed the 0.3.0 archives and ran on local Anvil on 2026-12-28 (chain `31337`, default automining). These figures exclude deployment, installation and the admin handover.

| Default run | Transactions | Calldata B | Gas |
| --- | ---: | ---: | ---: |
| Register inspection, recognise completion, approve and close | 7 | 2,140 | 2,389,131 |
| Revoke and restore manager role Allocation permission | 2 | 264 | 76,975 |
| Register correction evidence, challenge effect and record limited finding | 3 | 1,100 | 1,283,105 |

Together these 12 transactions used **3,749,211 gas** and **3,504 bytes** of calldata. In the separate rule change run, the manager approved a second order under the original package. The executor closed it after the successor took effect. The `rule-lifecycle` phase alone used **6,692,331 gas** and **11,340 bytes** across 19 transactions.

### Optional batch costs

The [batch format](commitment-fulfillment.md) allows up to 256 slots. Its 8-byte `AVAB` v1 header (`0x415641420101` plus the item count) and 312 bytes per slot take 3,128 bytes for ten slots, before signatures, authorisation fields, handoff epochs and ABI encoding.

Choose the batch size by gas budget. Automatic processing covers up to 16 distinct origins, and each can trigger notices for many items. Longer histories cost more to check, up to 64 transitions per origin. A valid 256-slot batch can exceed a 30M-gas block.

These historical `settleBatch` receipts exclude setup. The 2026-12-24 run used downgraded origins, inline notices and `S_at_selection_default` on local Anvil Cancun. The block limit was raised to 60M to measure oversized transactions. The host used an Apple M4 Pro, macOS arm64, Node.js 24.12.0 and solc 0.8.26 with via-IR and 200 optimiser runs.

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

`npm run test:sol:gas` verifies the [Foundry gas snapshot](../.gas-snapshot) covering **882** deterministic tests across 65 suites. Whole-test figures include test setup and assertions; use transaction receipts above for fee estimates.

| Whole-test gas | Gas |
| --- | ---: |
| `testRestoredSourceRequiresFreshAllocationAndPreservesOldDecision` | 2,272,176 |
| `testNoEffectFailureRecoversOnceAndAppliesOneRealEffect` | 2,567,362 |
| `testIndependentWithdrawalSurvivesOrdinaryVetoAndHistoricalInputLoss` | 1,559,856 |

## Contract sizes

The table uses `forge build --sizes --offline src` for the 0.3.0 preview. Runtime headroom is the space left under the 24,576-byte EIP-170 limit. Creation size excludes constructor arguments. See [release checks](versioning-and-stability.md#2-release-checks) for required margins.

| Contract | Runtime B | Headroom B | Creation B |
| --- | ---: | ---: | ---: |
| `AVABatchCommitmentExtension` | 20,961 | 3,615 | 23,868 |
| `AVARequestAllocation` | 20,461 | 4,115 | 28,899 |
| `AVAEvidenceRegistry` | 20,350 | 4,226 | 21,553 |
| `AVADecisionRegistry` | 20,343 | 4,233 | 22,452 |
| `AVAHierarchicalDelegation` | 20,123 | 4,453 | 21,543 |
| `AVAGovernanceKernel` | 19,574 | 5,002 | 33,567 |
| `AVADecisionWitnessValidation` | 19,147 | 5,429 | 19,180 |
| `AVARequestSupport` | 17,985 | 6,591 | 18,758 |
| `AVAChallengeExtension` | 17,736 | 6,840 | 19,271 |
| `AVACorrectionRegistry` | 17,057 | 7,519 | 17,290 |
| `AVACoreRulePackageRegistry` | 15,190 | 9,386 | 15,662 |
| `AVACrossKernelEvidencePolicy` | 14,821 | 9,755 | 16,336 |
| `AVACrossKernelAnchor` | 14,115 | 10,461 | 14,697 |
| `AVANoticeObligationExtension` | 13,992 | 10,584 | 15,450 |
| `AVARecognitionDependencies` | 12,001 | 12,575 | 12,278 |
| `AVAOffchainAnchorExtension` | 9,010 | 15,566 | 9,662 |
| `AVALivenessGuard` | 8,793 | 15,783 | 10,115 |
| `AVALeasePolicy` | 8,178 | 16,398 | 9,115 |
| `AVAWorkflowPolicyRouter` | 7,736 | 16,840 | 8,534 |
| `AVAKeeperGateway` | 7,070 | 17,506 | 7,973 |
| `AVADispatchTrackGuard` | 6,957 | 17,619 | 7,537 |
| `AVAExecutionLifecycle` | 6,872 | 17,704 | 6,947 |
| `AVAChallengePolicyValidation` | 4,824 | 19,752 | 4,854 |
| `AVAApplicationRegistry` | 3,350 | 21,226 | 3,561 |
| `AVAIdentityRegistry` | 2,864 | 21,712 | 3,096 |
| `AVADisclosurePolicyRegistry` | 2,843 | 21,733 | 3,307 |
| `AVAAuthorityMatrix` | 2,399 | 22,177 | 2,886 |

`AVAAuthorityMatrix` stores the permission flag and its `uint64 revocationEpoch` together for each application, role and action. On Anvil Cancun the root admin paid **76,975 gas** to revoke and restore one permission. Only revocation advances the epoch.

| `setPermission` call | Gas |
| --- | ---: |
| First grant | 55,563 |
| Revoke | 38,512 |
| Restore | 38,463 |
| Leave denied | 35,433 |
| Leave allowed | 35,445 |

The application admin path adds 2,212 gas in this fixture. Each call carries 132 bytes of calldata. The two unchanged cases skip the storage write.

## SDK and service reads

- The [installation test](../packages/ava-sdk/test/verification-and-helper-pinning.test.ts) checks three rule packages (two with module requirements) and asserts at most **10 RPC waves** with at least **10 concurrent reads**; an instrumented run of the same fixture measured **81 simulated `eth_call` requests** and **29,176 bytes** of serialised parameters and results across four rounds, excluding transport framing. If a combined package-and-module read fails, the verifier falls back to individual checks to pinpoint the failure.
- [Index recovery](../packages/ava-service/test/query-checkpoint.test.ts) preserves the checkpoint on read failure for clean retry and treats equivalent block hashes case-insensitively without replaying logs.
- The [300-request impact case](../packages/ava-service/test/batch-and-impact-concurrency.test.ts) issues **345 support subcalls** (85 exact-only, 85 scoped-only, 130 both); batching determines RPC call count.
- The [one-hop explanation](../packages/ava-sdk/test/explain.test.ts) reuses state and evidence reads at one pinned block across three sequential batches and checks each transition ID separately.

These are minified ES2022 bundles built with `esbuild` on 2026-12-28, with `viem` supplied separately. The combined client and transaction flow share code. See the [browser tests](../packages/ava-sdk/test/browser-bundle.test.ts) and [portable rules tests](../packages/ava-sdk/test/portable-rules.test.ts) for the imports with enforced [size limits](versioning-and-stability.md#typescript-sdk-and-local-service-packages).

| Import | Minified B |
| --- | ---: |
| `AvaSdk` | 59,344 |
| `readPermissionState` (standalone narrow import) | 5,108 |
| Request and effect explanations | 30,789 |
| Optional extension verifier and names | 9,823 |
| `evaluatePortableRuleV1` (portable rules) | 6,402 |
| `evaluateNoticeLifecycle` (portable rules, narrow import) | 3,856 |
| `AvaServiceClient` | 16,931 |
| `AvaTransactionFlow` | 11,491 |
| Service client and transaction flow together | 26,980 |
| External effect helpers and adapter | 9,449 |

## Rust custody

The [benchmark](../scripts/benchmark_trust_tiers.mjs) mirrors [`LocalMaterialCustody`](../packages/ava-service/src/custody.ts) by sending `check` before the first `put`, separating executable startup from write latency across three `rustCustody` fields:

| Field | Interval |
| --- | --- |
| `startupAndCheckMs` | From spawning the worker until it loads credentials and confirms v2 write support (including Vault directory creation if needed). |
| `firstPutMs` | First `put` request to response, including encryption, file sync, exclusive publication, and directory sync. Also included in `operations.vaultPutAes256Gcm`. |
| `timeToFirstPutMs` | End-to-end time from launch through the first write receipt, including both intervals and caller overhead. |

The 700,544-byte release binary used `x25519-mlkem768` and a persistent worker for 100 iterations. Each 4,096-byte payload produced a 10,522-byte sealed bundle. Startup and credential checks took 1,275.42 ms. The first write took 2.26 ms, bringing the time from launch to the first receipt to 1,277.87 ms.

| Operation | Local p50 ms | Local p95 ms | Local max ms |
| --- | ---: | ---: | ---: |
| Vault write (AES-256-GCM) | 0.36 | 0.70 | 2.26 |
| Generate transfer key | 0.25 | 0.52 | 1.05 |
| Seal transfer | 0.27 | 0.50 | 0.75 |
| Open transfer | 0.21 | 0.37 | 0.53 |

The first launch of a newly installed binary can include OS executable verification (observed up to ~2.25 s on macOS arm64 before Rust `main`, while the first `put` itself remained 1–2 ms). For latency-sensitive uploads, [verify the configuration before admitting writes](../packages/ava-service/README.md#custody-startup). For backup capacity, see the [encrypted archive limit](versioning-and-stability.md#rust-custody-and-stored-formats).

## Estimating network fees

Multiply receipt gas by the effective gas price in wei and divide by `10^18` for the execution fee in ETH. At an assumed 0.01 gwei, a 1,895,772-gas workflow costs `0.00001895772 ETH` in execution gas. Add any network-specific data and operator fees; permissioned chains may charge zero fees while still enforcing gas limits.

The benchmark report includes fee projections across deployment tiers. See [Trust tiers](trust-tiers.md) for finality assumptions and [Off-chain receipts](offchain-substrate.md) for anchoring costs.

The two network checks below used an earlier source tree. They document those deployments only. Repeat them on the intended build before relying on network-specific results.

### Public testnet validation (Base Sepolia)

Measured once on live Base Sepolia (`chainId 84532`, 2026-12-25, `src` tree `e8138856bd7f8c3feaca514704f204240ab564ca`, solc 0.8.26, default Foundry profile) using [`verify-public-testnet.mjs`](../deploy/trust-tiers/verify-public-testnet.mjs) with disposable synthetic accounts, broadcasting through `https://sepolia.base.org` and verifying independently through `https://base-sepolia-rpc.publicnode.com`:

| Phase | Txs | L2 gas | L1 data gas | Effective L2 gas price | L2 fee (ETH) | L1 fee (wei) | Total (ETH) |
| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| `DeployAVACore.runDeterministic` (5 libraries, 10 Core, off-chain anchor, 2 default policies, `proposeAdmin`) | 19 | 51,762,930 | 1,915,474 | 0.006000000–0.006001626 gwei | 0.000310584165247968 | 1,872,632 | 0.000310584167120600 |
| `acceptAdmin` handover + 19-module synthetic app setup | 9 | 1,821,962 | 42,761 | 0.006000000 gwei | 0.000010931772000000 | 44,571 | 0.000010931772044571 |

The independent observer checked `ADMIN()` and `pendingAdmin()` at the end of deployment (block `76,424,087`). After `acceptAdmin` at `76,424,116`, the observer waited for 14 confirmations (12 required), then checked both fields again along with `exportPublicDeployment` and `AvaExtensions.verify`.

Eight setup transactions installed a synthetic application with 19 modules in blocks `76,424,171`–`76,424,296`. At the final block (`0x3edaec35e80c9bd4ea432bd163e7e8c9aedc1b1233d0855cf1f0b02febfa3133`), `verifyInstallation` reported ready with no findings. The executor failed the admin check as expected.

A local Tier 1 mirror (chain `313371`, starting nonce `123`) matched all 14 addresses and runtime code hashes. The largest runtime used 21,702 bytes, leaving 2,874 bytes. EIP-712 domains and allocation commitments differed by chain.

### Private QBFT validation (Hyperledger Besu)

Measured once on live `hyperledger/besu:26.11.3` Docker containers (2026-12-25, `src` tree `e8138856bd7f8c3feaca514704f204240ab564ca`, solc 0.8.26, default Foundry profile, zero base fee) using [`live-besu-verify.mjs`](../deploy/trust-tiers/live-besu-verify.mjs) against the committed Tier 1 and Tier 2 Compose templates:

| Tier | Chain ID | Topology | Write / Observer peers | `DeployAVACore.runOnChain` txs | Deploy gas | Deploy time (s) | Observer sync block |
| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |
| Tier 1 (`local-org`) | `313371` | 1 QBFT validator + 1 independent observer | `1` / `1` | 15 | 48,885,992 | 35.30 | 16 |
| Tier 2 (`consortium`) | `313372` | 3 QBFT validators + 1 observer + `consortium-tx-relay` | `3` / `3` | 15 | 48,885,992 | 34.68 | 18 |

On each network, an independent observer checked the exported deployment and verified the extensions and the 19-module application. Both installations reported ready and rejected the executor as an administrator.

All 14 Core and off-chain anchor contracts had identical addresses and runtime code hashes across the two networks. The largest runtime used 21,702 bytes, leaving 2,874 bytes. EIP-712 domains and allocation commitments differed by chain.
