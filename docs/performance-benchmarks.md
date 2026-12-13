# AVA Protocol performance and deployment costs

The [request contract](../src/extensions/requests/AVARequestAllocation.sol) now packs up to four request IDs per slot and reuses terms read during execution. Together these changes saved **1,301,500 gas** in 100 workflows on consecutive recognised states, or **1,279,879 gas** including deployment and setup. In a sparse workload with nine requests, the extra deployment cost exceeded the savings by **18,372 gas**. Each workflow still used **7 transactions** and **2,204 bytes of calldata**.

## Benchmark the current build

Build the Solidity fixtures and SDK runtime from the same checkout with the [default compiler profile](../foundry.toml).

```sh
npm run test:sol
npm run build:runtime
node scripts/benchmark_trust_tiers.mjs --json --iterations 100 --crypto-iterations 100
```

The [benchmark](../scripts/benchmark_trust_tiers.mjs) runs on local Anvil. Check `evm.executorMode` and `evm.firstLoop` before comparing runs. `PackingExecutorFixture` consumes and completes in one call. Without it the first workflow takes eight writes and 2,240 bytes.

The paired measurements used an Apple M4 Pro, macOS arm64, Node v24.12.0, solc 0.8.26 and Cancun on chain 313379. For identical calldata on fresh chains, the comparison fixed `baseValidUntil` at `2_000_000_000n`. The command above uses the latest block time plus one day, so zero bytes in the encoded deadline can change the gas charge.

## Deployment and daily use

The reference build stored the latest exact request ID in a separate slot for every recognised state. The new index groups states by `stateId / 4` and uses `stateId % 4` to select a 64-bit request ID. The full state ID still determines the lookup. Both builds share matching package terms and check [authority after approval](governance.md#authority-after-approval). The new layout requires a [fresh deployment](migration-guide.md#move-to-a-new-kernel).

| Cost in gas | Transactions | Separate slots | Packed index | Change |
| --- | ---: | ---: | ---: | ---: |
| Core and standard extensions | 16 | 52,518,886 | 52,540,507 | +21,621 |
| Application and rule setup | 9 | 1,880,001 | 1,880,001 | 0 |
| First workflow | 7 | 2,234,625 | 2,234,264 | −361 |
| Workflows 2–100, median | 7 each | 1,954,822 | 1,937,361 | −17,461 |
| Deployment, setup and all 100 workflows | 725 | 250,159,234 | 248,879,355 | −1,279,879 |

The totals sum individual receipts and exclude deployment of the example policies and executor. Setup registers the application, assigns four subjects, grants permissions in one batch, registers the package, binds the request origin and registers a disclosure policy.

The benchmark uses `DefaultAVACorePolicyBundle`, `DefaultAVAExtensionPolicyModule` and `PermissiveApplicationModule`. The creator and allocator keep separate, stable authority IDs. Each workflow has distinct parameters and ends with a [canonical explanation](../packages/ava-sdk/src/explain.ts) that verifies consumption and completion.

| Stage | First gas | Later median gas | Local p50 ms | Local p95 ms |
| --- | ---: | ---: | ---: | ---: |
| Register evidence | 280,995 | 198,951 | 13.21 | 14.53 |
| Register governed object | 332,226 | 270,117 | 13.59 | 14.85 |
| Form Challengeable state | 425,822 | 410,642 | 15.26 | 16.62 |
| Vest recognised state | 233,785 | 233,797 | 13.84 | 14.96 |
| Create request | 421,509 | 303,973 | 14.20 | 15.39 |
| Approve Allocation | 260,875 | 240,817 | 14.49 | 16.28 |
| Consume and complete | 279,052 | 279,064 | 14.72 | 16.47 |
| Explain request | — | — | 2.70 | 4.02 |
| Full workflow | 2,234,264 | 1,937,361 | 102.37 | 109.08 |

Latency includes RPC and receipt observation across all 100 workflows, with a 10 ms polling interval. The reference p50 was 107.75 ms and p95 was 121.23 ms. The transaction count stayed the same. These local timings cannot predict a change in network inclusion or finality.

### When neighbouring IDs save gas

With stable terms, creating the first request in a slot costs 311 gas more. Creating another request in that slot saves 16,789 gas. Approval saves one gas and execution saves 671 in both cases. Starting at state 1, the third completed workflow covers the deployment increase. If every request starts a new slot, the measured saving of 361 per workflow would take 60 workflows to cover it.

| State IDs and terms | Workflows per build | Mean change per later workflow | Total change including deployment and setup |
| --- | ---: | ---: | ---: |
| Consecutive, both terms unchanged | 100 | −13,143 | −1,279,879 |
| Consecutive, only `responseClass` changes | 16 | −12,714 | −169,450 |
| Consecutive, only `burdenHash` changes | 16 | −12,901 | −172,255 |
| Consecutive, both change each time | 16 | −12,714 | −169,450 |
| Consecutive, alternate between two pairs | 16 | −12,801 | −170,759 |
| States 1, 5, …, 33, both unchanged | 9 | −361 | +18,372 |

Every corresponding write matched on target, calldata length and hash across 173 completed workflows per build. For the sparse case, the driver created three intervening states without requests between workflows. The totals exclude those identical setup writes. The varying cases hashed `response.i` or `burden.i` with `benchId`, using the one-based iteration number `i` or `i % 2` for alternating pairs. Means round to the nearest gas unit.

Package defaults matter independently. An earlier comparison against per-request terms saved 37,616 gas on the median later workflow with stable terms and cost an extra 5,432 when both terms changed each time. Both columns above already include that design.

### WorkOrder

The default [WorkOrder](../examples/independent-app/check.ts) run made 12 business transactions. Only the three request operations changed in cost.

| Default run | Transactions | Calldata B | Reference gas | Current gas | Change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Register the inspection, recognise completion, approve and close | 7 | 2,140 | 2,429,103 | 2,428,742 | −361 |
| Revoke and restore the manager role’s Allocation permission | 2 | 264 | 88,856 | 88,856 | 0 |
| Register correction evidence, challenge the effect and record a limited finding | 3 | 1,100 | 1,330,051 | 1,330,051 | 0 |

A separate run approved a second order under the same package and executed it after the successor took effect. The 19-transaction `rule-lifecycle` phase used 6,805,491 gas, down from 6,822,952. The second request shared an index slot with the first.

Both runs used fresh local builds, a genesis timestamp of `1_900_000_000` and one second per block. Each pair matched on target and calldata hash except for deployment of the request contract, which added 100 input bytes and 21,621 gas. Application installation cost the same.

### Recovery and correction

`npm run test:sol:gas` checks the [Foundry snapshot](../.gas-snapshot) of 701 deterministic tests. One request test now exercises five neighbouring IDs and a large lookup. Of the 700 comparable tests, 212 cost less, 57 cost more and 431 were unchanged. The figures include test setup and assertions. Use transaction receipts for fee estimates.

| Whole-test gas | Separate slots | Packed index | Change |
| --- | ---: | ---: | ---: |
| `testRestoredSourceRequiresFreshAllocationAndPreservesOldDecision` | 2,252,651 | 2,252,214 | −437 |
| `testNoEffectFailureRecoversOnceAndAppliesOneRealEffect` | 2,633,018 | 2,632,656 | −362 |
| `testIndependentWithdrawalSurvivesOrdinaryVetoAndHistoricalInputLoss` | 1,580,929 | 1,580,929 | 0 |

## Contract sizes

Runtime headroom is relative to the 24,576-byte limit. Creation size excludes constructor arguments. The request contract grew by 100 bytes in both runtime and creation code. See [release checks](versioning-and-stability.md#2-release-checks) for the required margins.

| Contract | Runtime B | Headroom B | Creation B |
| --- | ---: | ---: | ---: |
| `AVAGovernanceKernel` | 22,267 | 2,309 | 36,655 |
| `AVADecisionRegistry` | 22,246 | 2,330 | 24,250 |
| `AVAEvidenceRegistry` | 22,213 | 2,363 | 23,327 |
| `AVARequestAllocation` | 21,961 | 2,615 | 30,586 |
| `AVADecisionWitnessValidation` | 21,634 | 2,942 | 21,667 |
| `AVAHierarchicalDelegation` | 20,689 | 3,887 | 22,130 |
| `AVAChallengeExtension` | 19,824 | 4,752 | 21,394 |
| `AVARequestSupport` | 19,186 | 5,390 | 20,001 |
| `AVACoreRulePackageRegistry` | 18,296 | 6,280 | 18,709 |
| `AVACorrectionRegistry` | 17,671 | 6,905 | 17,890 |
| `AVACrossKernelEvidencePolicy` | 15,087 | 9,489 | 16,442 |
| `AVACrossKernelAnchor` | 14,782 | 9,794 | 15,364 |
| `AVARecognitionDependencies` | 11,779 | 12,797 | 12,056 |
| `AVAOffchainAnchorExtension` | 9,243 | 15,333 | 9,895 |
| `AVAWorkflowPolicyRouter` | 9,031 | 15,545 | 9,667 |
| `AVALeasePolicy` | 8,382 | 16,194 | 9,319 |
| `AVALivenessGuard` | 8,122 | 16,454 | 9,235 |
| `AVAKeeperGateway` | 7,151 | 17,425 | 8,054 |
| `AVAExecutionLifecycle` | 7,059 | 17,517 | 7,134 |
| `AVAChallengePolicyValidation` | 4,716 | 19,860 | 4,746 |
| `AVAApplicationRegistry` | 3,307 | 21,269 | 3,518 |
| `AVADisclosurePolicyRegistry` | 3,104 | 21,472 | 3,502 |
| `AVAIdentityRegistry` | 2,917 | 21,659 | 3,079 |
| `AVAAuthorityMatrix` | 2,086 | 22,490 | 2,500 |

## SDK and service reads

The [installation test](../packages/ava-sdk/test/verification-and-helper-pinning.test.ts) checks three rule packages, two with module requirements. Reading the package and its modules together reduced simulated `eth_call` requests from 83 to 81 and serialised parameters plus results from 30,440 to 29,176 bytes. Both runs returned `ready: true` with no findings in four rounds. These figures exclude transport framing. If the combined read fails, the verifier checks individual requirements so the report can identify the failure.

- [Index recovery](../packages/ava-service/test/query-checkpoint.test.ts) preserves the checkpoint when a read fails and allows a retry. Different hex casing of the same block hash no longer triggers a log replay.
- The [300-request impact case](../packages/ava-service/test/batch-and-impact-concurrency.test.ts) uses 345 support subcalls. Of those requests, 85 need only exact support, 85 only scoped support and 130 need both. Batching determines the number of RPC calls.
- The [one-hop explanation](../packages/ava-sdk/test/explain.test.ts) reuses state and evidence reads at one block. It takes three sequential batches and checks each transition ID separately.

The [browser tests](../packages/ava-sdk/test/browser-bundle.test.ts) measure minified ES2022 imports with `viem` external. The combined row measures both imports in the same entry point. Adding the individual sizes would count shared code twice.

| Import | Reference B | Current B | Change |
| --- | ---: | ---: | ---: |
| `AvaSdk` | 125,173 | 125,173 | 0 |
| Request and effect explanations | 25,615 | 25,615 | 0 |
| Optional extension verifier and names | 7,373 | 7,373 | 0 |
| `AvaServiceClient` | 13,790 | 13,835 | +45 |
| `AvaTransactionFlow` | 9,921 | 9,921 | 0 |
| Service client and transaction flow together | 22,320 | 22,362 | +42 |
| External effect helpers and adapter | 7,990 | 7,989 | −1 |

## Rust custody

The first request to a newly installed worker can include executable startup. In one local run, launching the worker and checking the Vault took 2,245.06 ms. The first `put` took 1.42 ms. The receipt arrived 2,246.72 ms after launch. Across four runs with 100 writes each, the slowest `put` after the check took 11.09 ms.

The [benchmark](../scripts/benchmark_trust_tiers.mjs) follows [LocalMaterialCustody](../packages/ava-service/src/custody.ts) by sending `check` before the first `put`. Read the three `rustCustody` fields together.

| Field | Interval |
| --- | --- |
| `startupAndCheckMs` | From just before spawning the worker until the worker loads its credentials and confirms v2 write support. This can include creating the Vault directory. |
| `firstPutMs` | First `put` request to response, including encryption, file sync, exclusive publication and directory sync. This sample also counts in `operations.vaultPutAes256Gcm`. |
| `timeToFirstPutMs` | From launch through the first write receipt, including both intervals and caller overhead. |

Older reports counted startup waits after spawn in the first `put`. They cannot isolate write latency. In four instrumented runs on macOS arm64, we started a fresh executable copy and sent `put` first. Reaching Rust `main` took 233–615 ms. Preparing the first response after entry took 1.07–2.41 ms, measured before the worker wrote to stdout. The original 1.56 s sample had no such trace.

The following local run used one fresh copy of the release worker for 100 iterations, a 4,096-byte payload and a 10,522-byte sealed bundle. Startup and the check took 182.71 ms. The first write took 0.93 ms, with 183.67 ms from launch to receipt.

| Operation | Local p50 ms | Local p95 ms | Local max ms |
| --- | ---: | ---: | ---: |
| Vault write (AES-256-GCM) | 0.42 | 0.82 | 1.17 |
| Generate transfer key | 0.23 | 0.60 | 1.84 |
| Seal transfer | 0.38 | 0.84 | 2.39 |
| Open transfer | 0.18 | 0.71 | 1.10 |

For latency-sensitive uploads, [verify the configuration before admitting writes](../packages/ava-service/README.md#custody-startup). For backup capacity, use the [encrypted archive limit](versioning-and-stability.md#axis-5--rust-custody-and-stored-formats).

## Estimating network fees

Multiply receipt gas by the effective gas price in wei and divide by `10^18` for the execution fee in ETH. At an assumed 0.01 gwei, a 1,937,361-gas workflow costs 0.00001937361 ETH for execution. Add any network-specific data and operator fees. A permissioned chain may charge zero fees while enforcing gas limits.

The generated report includes price scenarios. See [Trust tiers](trust-tiers.md) for finality assumptions and [Off-chain receipts](offchain-substrate.md) for anchoring costs.
