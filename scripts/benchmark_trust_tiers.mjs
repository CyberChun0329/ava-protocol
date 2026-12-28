#!/usr/bin/env node
/**
 * Measure the three trust tiers locally with existing build artifacts.
 *
 * Usage:
 *   node scripts/benchmark_trust_tiers.mjs [--markdown | --json] [--iterations 15] [--crypto-iterations 15]
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { chmod, mkdir, readFile, realpath, stat, writeFile } from 'node:fs/promises';
import { arch, cpus, platform, release, totalmem } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { createInterface } from 'node:readline';
import { createWalletClient, http, keccak256, parseAbi, size, toHex } from 'viem';
import {
  AvaSdk,
  RecognitionStatus,
  Stage,
  applicationsAbi,
  authorityAbi,
  correctionsAbi,
  disclosureAbi,
  explainRequestOnChain,
  identitiesAbi,
  packagesAbi,
  requestsAbi,
} from '@ava-protocol/sdk';
import {
  ANVIL_ACCOUNTS,
  EIP_170_LIMIT,
  REPO_ROOT,
  createAnvilClients,
  deployContract,
  deployCoreStack,
  idHash,
  loadCoreArtifacts,
  startEphemeralAnvil,
  stopChild,
  withTempScope,
} from './local-core-harness.mjs';
import { createBoundedTextCollector, parseGasSnapshot as parseRawGasSnapshot, throwIfAborted } from './script-helpers.mjs';
import { buildDefaultModuleBindings } from '../deploy/trust-tiers/trust-tier-helpers.mjs';

const GAS_SNAPSHOT_PATH = resolve(REPO_ROOT, '.gas-snapshot');
const TEMP_PREFIX = resolve(REPO_ROOT, '.tmp/benchmark-trust-tiers');
const BENCH_CHAIN_ID = 313379;

const BENCH_EXTRA_ARTIFACTS = [
  ['DefaultAVACorePolicyBundle', 'DefaultAVACoreRuleModules.sol', 'DefaultAVACorePolicyBundle'],
  'DefaultAVAExtensionPolicyModule',
  'PermissiveApplicationModule',
  ['PackingExecutorFixture', 'RuntimeSizeAndStoragePacking.t.sol', 'PackingExecutorFixture', { optional: true }],
];

function parseArgs(argv) {
  let format = 'markdown';
  let iterations = 15;
  let cryptoIterations = 15;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') format = 'json';
    else if (arg === '--markdown') format = 'markdown';
    else if (arg === '--iterations' || arg === '--crypto-iterations') {
      const val = Number(argv[++i]);
      if (!Number.isInteger(val) || val < 1 || val > 200) {
        throw new Error(`${arg} must be an integer between 1 and 200`);
      }
      if (arg === '--iterations') iterations = val;
      else cryptoIterations = val;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { format, iterations, cryptoIterations };
}

const round = (value, digits = 2) => {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
};

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.max(0, Math.min(sorted.length - 1, idx))];
}

function summarizeMs(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, x) => acc + x, 0);
  return {
    count: sorted.length,
    minMs: round(sorted[0] ?? 0, 2),
    p50Ms: round(percentile(sorted, 50), 2),
    p95Ms: round(percentile(sorted, 95), 2),
    maxMs: round(sorted[sorted.length - 1] ?? 0, 2),
    meanMs: round(sorted.length > 0 ? sum / sorted.length : 0, 2),
  };
}

function summarizeGas(samples) {
  const nums = samples.map(Number);
  const sorted = [...nums].sort((a, b) => a - b);
  const warmSorted = (nums.length > 1 ? nums.slice(1) : nums).sort((a, b) => a - b);
  return {
    firstGas: nums[0] ?? 0,
    steadyP50Gas: Math.round(percentile(warmSorted, 50)),
    minGas: sorted[0] ?? 0,
    maxGas: sorted[sorted.length - 1] ?? 0,
  };
}

const fmtNum = n => Number(n).toLocaleString('en-US');

function fmtUsd(value) {
  if (value < 0.0001) return '<$0.0001';
  if (value < 0.01) return `$${value.toFixed(4)}`;
  return `$${value.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

async function sendAndMeasure(walletClient, publicClient, params) {
  const t0 = performance.now();
  const hash = await walletClient.writeContract(params);
  // This isolated Anvil run mines one write at a time and never replaces it.
  const receipt = await publicClient.waitForTransactionReceipt({ hash, pollingInterval: 10, checkReplacement: false });
  assert.equal(receipt.transactionHash, hash, `Unexpected receipt for ${params.functionName}`);
  const ms = performance.now() - t0;
  assert.equal(receipt.status, 'success', `Transaction reverted for ${params.functionName}`);
  return { hash, receipt, gasUsed: receipt.gasUsed, ms };
}

const ACTIONS = Object.fromEntries([
  ['REGISTER_RULE_PACKAGE', 'core.register-rule-package'],
  ['REGISTER_DISCLOSURE_POLICY', 'core.register-disclosure-policy'],
  ['REGISTER_EVIDENCE', 'core.register-evidence'],
  ['RECORD_EVIDENCE_LIFECYCLE', 'core.record-evidence-lifecycle'],
  ['REGISTER_GOVERNED_OBJECT', 'core.register-governed-object'],
  ['FORM_RECOGNISED_STATE', 'core.form-recognised-state'],
  ['TRANSITION_RECOGNISED_STATE', 'core.transition-recognised-state'],
  ['VEST_RECOGNISED_STATE', 'core.vest-recognised-state'],
  ['RECORD_ALLOCATION', 'extension.allocation.record'],
  ['CREATE_REQUEST', 'extension.request.create'],
].map(([k, slug]) => [k, idHash(`ava.${slug}.v1`)]));

const executorAbi = parseAbi([
  'function run(address requests, uint256 id, bytes32 response, bytes32 parameters, bytes32 effect)',
]);

async function benchmarkLocalEvm(iterations, runDir, spawned, { signal } = {}) {
  throwIfAborted(signal, 'Aborted before EVM benchmark');
  const [artifacts, anvil] = await Promise.all([
    loadCoreArtifacts(BENCH_EXTRA_ARTIFACTS),
    startEphemeralAnvil(BENCH_CHAIN_ID, runDir, spawned, 'anvil', { signal }),
  ]);
  try {
  const { chain, publicClient, wallets } = createAnvilClients(BENCH_CHAIN_ID, 'ava-benchmark-local', anvil.rpcUrl);

  // Deploy Core and the execution, challenge and off-chain anchor contracts.
  const core = await deployCoreStack(wallets.rootAdmin, publicClient, artifacts, ANVIL_ACCOUNTS.rootAdmin.address);
  const {
    applications, identities, authority, packages, disclosure, evidence,
    kernel, corrections, requests, challenges,
  } = core.addresses;
  const runtimeSizes = Object.fromEntries(
    Object.entries(core.runtimeContracts).map(([name, info]) => [name, { bytes: info.bytes, headroomBytes: info.headroomBytes }]),
  );

  // Install the application and its rule package.
  const benchId = slug => idHash(`ava.benchmark.${slug}.v1`);
  const appId = benchId('app');
  const workflowKey = benchId('workflow');
  const objectTypeKey = benchId('object');
  const compatibilityKey = benchId('compat');
  const responseClass = benchId('response');
  const burdenHash = benchId('burden');

  const ROLE_PACKAGE = benchId('role.package');
  const ROLE_SOURCE = benchId('role.source');
  const ROLE_VERIFIER = benchId('role.verifier');
  const ROLE_ALLOCATOR = benchId('role.allocator');
  const SUBJ_PACKAGE = benchId('subject.package');
  const SUBJ_SOURCE = benchId('subject.source');
  const SUBJ_VERIFIER = benchId('subject.verifier');
  const SUBJ_ALLOCATOR = benchId('subject.allocator');

  const policyDeploySteps = [];
  const trackPolicyDeploy = async (label, artifact, args = []) => {
    const res = await deployContract(wallets.appAdmin, publicClient, artifact, args);
    policyDeploySteps.push({ label, gasUsed: Number(res.gasUsed), ms: round(res.ms, 2) });
    return res;
  };
  const defaultCorePolicy = (await trackPolicyDeploy('DefaultAVACorePolicyBundle', artifacts.DefaultAVACorePolicyBundle)).address;
  const defaultExtensionPolicy = (await trackPolicyDeploy('DefaultAVAExtensionPolicyModule', artifacts.DefaultAVAExtensionPolicyModule)).address;

  let executorAddress;
  let executorMode;
  let impWallet = null;
  if (artifacts.PackingExecutorFixture) {
    executorAddress = (await deployContract(wallets.appAdmin, publicClient, artifacts.PackingExecutorFixture)).address;
    executorMode = 'PackingExecutorFixture';
  } else {
    executorAddress = '0x000000000000000000000000000000000000beef';
    executorMode = 'anvil-impersonated-contract';
    await publicClient.request({ method: 'anvil_setCode', params: [executorAddress, '0x00'] });
    await publicClient.request({ method: 'anvil_setBalance', params: [executorAddress, '0x56bc75e2d63100000'] });
    await publicClient.request({ method: 'anvil_impersonateAccount', params: [executorAddress] });
    impWallet = createWalletClient({ account: executorAddress, chain, transport: http(anvil.rpcUrl) });
  }

  const setupStart = performance.now();
  const setupSteps = [];
  const trackSetup = async (label, wallet, params) => {
    const res = await sendAndMeasure(wallet, publicClient, params);
    setupSteps.push({ label, gasUsed: Number(res.gasUsed), ms: round(res.ms, 2) });
    return res;
  };

  const appModuleDeploy = await deployContract(wallets.appAdmin, publicClient, artifacts.PermissiveApplicationModule, [appId]);
  const appModule = appModuleDeploy.address;
  setupSteps.push({ label: 'deployApplicationModule', gasUsed: Number(appModuleDeploy.gasUsed), ms: round(appModuleDeploy.ms, 2) });

  await trackSetup('registerApplication', wallets.rootAdmin, {
    address: applications,
    abi: applicationsAbi,
    functionName: 'registerApplication',
    args: [appId, idHash('ava.benchmark.identity.v1'), idHash('ava.benchmark.root-auth.v1'), ANVIL_ACCOUNTS.appAdmin.address, 'urn:ava:bench:app'],
  });

  for (const [name, account, roleKey, subjectId] of [
    ['package', ANVIL_ACCOUNTS.appAdmin, ROLE_PACKAGE, SUBJ_PACKAGE],
    ['source', ANVIL_ACCOUNTS.source, ROLE_SOURCE, SUBJ_SOURCE],
    ['verifier', ANVIL_ACCOUNTS.verifier, ROLE_VERIFIER, SUBJ_VERIFIER],
    ['allocator', ANVIL_ACCOUNTS.allocator, ROLE_ALLOCATOR, SUBJ_ALLOCATOR],
  ]) {
    await trackSetup(`assignSubject(${name})`, wallets.appAdmin, {
      address: identities,
      abi: identitiesAbi,
      functionName: 'assignSubject',
      args: [account.address, appId, roleKey, subjectId, `urn:ava:bench:${name}`],
    });
  }

  await trackSetup('setPermissions(batch=10)', wallets.appAdmin, {
    address: authority,
    abi: authorityAbi,
    functionName: 'setPermissions',
    args: [
      appId,
      [
        [ROLE_PACKAGE, ACTIONS.REGISTER_RULE_PACKAGE],
        [ROLE_SOURCE, ACTIONS.REGISTER_DISCLOSURE_POLICY],
        [ROLE_SOURCE, ACTIONS.REGISTER_EVIDENCE],
        [ROLE_SOURCE, ACTIONS.RECORD_EVIDENCE_LIFECYCLE],
        [ROLE_SOURCE, ACTIONS.REGISTER_GOVERNED_OBJECT],
        [ROLE_SOURCE, ACTIONS.CREATE_REQUEST],
        [ROLE_VERIFIER, ACTIONS.FORM_RECOGNISED_STATE],
        [ROLE_VERIFIER, ACTIONS.TRANSITION_RECOGNISED_STATE],
        [ROLE_VERIFIER, ACTIONS.VEST_RECOGNISED_STATE],
        [ROLE_ALLOCATOR, ACTIONS.RECORD_ALLOCATION],
      ].map(([roleKey, actionKey]) => ({ roleKey, actionKey, allowed: true })),
    ],
  });

  const bindings = buildDefaultModuleBindings(appModule, defaultCorePolicy, defaultExtensionPolicy);

  await trackSetup('registerRulePackage(19 modules)', wallets.appAdmin, {
    address: packages,
    abi: packagesAbi,
    functionName: 'registerRulePackage',
    args: [
      { appId, workflowKey, roleKey: ROLE_PACKAGE, authorityId: SUBJ_PACKAGE, version: 1n, compatibilityKey, uri: 'urn:ava:bench:rules:v1' },
      bindings,
    ],
  });

  await trackSetup('bindRequestOrigin', wallets.appAdmin, {
    address: corrections,
    abi: correctionsAbi,
    functionName: 'bindRequestOrigin',
    args: [appId, requests],
  });

  await trackSetup('registerDisclosurePolicy', wallets.source, {
    address: disclosure,
    abi: disclosureAbi,
    functionName: 'registerPolicy',
    args: [appId, ROLE_SOURCE, SUBJ_SOURCE, idHash('ava.benchmark.disclosure.v1'), 'BenchDisclosure', 'urn:ava:bench:disclosure'],
  });
  const setupTotalMs = performance.now() - setupStart;
  const setupTotalGas = setupSteps.reduce((acc, s) => acc + s.gasUsed, 0);

  const sdk = new AvaSdk({
    chainId: BENCH_CHAIN_ID,
    addresses: { applications, identities, authority, packages, disclosure, evidence, kernel, requests, challenges },
  });
  await sdk.verify(publicClient);

  // Repeat the same workflow to separate first-use gas from later runs.
  const packageId = 1n;
  const disclosurePolicyId = 1n;
  const baseValidUntil = (await publicClient.getBlock()).timestamp + 86_400n;
  const evidenceTypeHash = benchId('evidence.type');
  const evidenceSourceAbi = sdk.abiForSource('evidence');
  const kernelSourceAbi = sdk.abiForSource('kernel');
  const requestsSourceAbi = sdk.abiForSource('requests');
  const stageNames = [
    'registerEvidence', 'registerGovernedObject', 'formChallengeableState', 'vestRecognisedState',
    'createRequest', 'approveRequest', 'consumeAndComplete', 'explainRequestOnChain', 'closedLoopEndToEnd',
  ];
  const stages = Object.fromEntries(stageNames.map(k => [k, { ms: [], gas: [] }]));
  const runStage = async (name, wallet, params) => {
    const res = await sendAndMeasure(wallet, publicClient, params);
    stages[name].ms.push(res.ms);
    stages[name].gas.push(res.gasUsed);
    return res;
  };

  let firstLoopHashes;
  for (let i = 1; i <= iterations; i += 1) {
    const iterStart = performance.now();
    const id = BigInt(i);
    const paramsHash = keccak256(toHex(`ava.benchmark.params.${i}`));
    const validUntil = baseValidUntil + id;
    const commitment = await publicClient.readContract({
      address: requests,
      abi: requestsAbi,
      functionName: 'commitmentFor',
      args: [appId, executorAddress, responseClass, paramsHash, burdenHash, validUntil],
    });
    const evidenceCommitment = keccak256(toHex(`ava.benchmark.evidence.${i}`));
    const reasonHash = keccak256(toHex(`ava.benchmark.reason.${i}`));
    const effectHash = keccak256(toHex(`ava.benchmark.effect.${i}`));

    const evRes = await runStage('registerEvidence', wallets.source, {
      address: evidence, abi: evidenceSourceAbi, functionName: 'registerEvidence',
      args: [{
        appId, workflowKey, packageId, roleKey: ROLE_SOURCE, subjectId: SUBJ_SOURCE,
        commitment: evidenceCommitment, evidenceTypeHash, disclosurePolicyId, authorityId: SUBJ_SOURCE, uri: `urn:ava:bench:ev:${i}`,
      }],
    });
    const objRes = await runStage('registerGovernedObject', wallets.source, {
      address: kernel, abi: kernelSourceAbi, functionName: 'registerGovernedObject',
      args: [{
        appId, workflowKey, packageId, roleKey: ROLE_SOURCE, objectTypeKey, objectCommitment: commitment,
        parentObjectId: 0n, subjectId: SUBJ_SOURCE, evidenceReceiptId: id, disclosurePolicyId,
        metadataHash: commitment, authorityId: SUBJ_SOURCE, uri: `urn:ava:bench:obj:${i}`,
      }],
    });
    const formRes = await runStage('formChallengeableState', wallets.verifier, {
      address: kernel, abi: kernelSourceAbi, functionName: 'formChallengeableState',
      args: [
        { governedObjectId: id, roleKey: ROLE_VERIFIER, authorityId: SUBJ_VERIFIER, stage: Stage.Verification, status: RecognitionStatus.Provisional, reasonHash, reasonURI: `urn:ava:bench:form:${i}` },
        reasonHash,
        `urn:ava:bench:challengeable:${i}`,
      ],
    });
    const vestRes = await runStage('vestRecognisedState', wallets.verifier, {
      address: kernel, abi: kernelSourceAbi, functionName: 'vestRecognisedState',
      args: [{ recognisedStateId: id, roleKey: ROLE_VERIFIER, authorityId: SUBJ_VERIFIER, toStatus: RecognitionStatus.Vested, reasonHash, reasonURI: `urn:ava:bench:vest:${i}` }],
    });
    const reqRes = await runStage('createRequest', wallets.source, {
      address: requests, abi: requestsSourceAbi, functionName: 'createRequest',
      args: [{ recognisedStateId: id, executor: executorAddress, responseClass, parametersHash: paramsHash, burdenHash, validUntil }, ROLE_SOURCE, SUBJ_SOURCE],
    });
    const approveRes = await runStage('approveRequest', wallets.allocator, {
      address: requests, abi: requestsSourceAbi, functionName: 'approve',
      args: [id, ROLE_ALLOCATOR, SUBJ_ALLOCATOR],
    });

    const execution = [];
    if (executorMode === 'PackingExecutorFixture') {
      execution.push(await sendAndMeasure(wallets.trigger, publicClient, {
        address: executorAddress, abi: executorAbi, functionName: 'run',
        args: [requests, id, responseClass, paramsHash, effectHash],
      }));
    } else {
      execution.push(await sendAndMeasure(impWallet, publicClient, {
        address: requests, abi: requestsSourceAbi, functionName: 'consume',
        args: [id, responseClass, paramsHash, ANVIL_ACCOUNTS.trigger.address],
      }));
      execution.push(await sendAndMeasure(impWallet, publicClient, {
        address: requests, abi: requestsSourceAbi, functionName: 'complete',
        args: [id, effectHash],
      }));
    }
    stages.consumeAndComplete.ms.push(execution.reduce((sum, tx) => sum + tx.ms, 0));
    stages.consumeAndComplete.gas.push(execution.reduce((sum, tx) => sum + tx.gasUsed, 0n));

    const explainStart = performance.now();
    const explanation = await explainRequestOnChain(publicClient, sdk, id);
    stages.explainRequestOnChain.ms.push(performance.now() - explainStart);
    assert.equal(explanation.request.completed, true, 'Expected completed request in explanation');
    assert.equal(explanation.request.consumed, true, 'Expected consumed request in explanation');

    stages.closedLoopEndToEnd.ms.push(performance.now() - iterStart);
    const writes = [evRes, objRes, formRes, vestRes, reqRes, approveRes, ...execution];
    stages.closedLoopEndToEnd.gas.push(writes.reduce((sum, tx) => sum + tx.gasUsed, 0n));
    if (i === 1) firstLoopHashes = writes.map(tx => tx.hash);
  }

  // Measure actual input bytes outside the timed loop. The fallback uses two execution calls.
  const firstLoop = await Promise.all(firstLoopHashes.map(hash => publicClient.getTransaction({ hash })));
  const stageSummary = Object.fromEntries(
    Object.entries(stages).map(([name, data]) => [
      name,
      { latency: summarizeMs(data.ms), ...(data.gas.length > 0 ? { gas: summarizeGas(data.gas) } : {}) },
    ]),
  );

  return {
    chainId: BENCH_CHAIN_ID,
    executorMode,
    iterations,
    coreDeployment: {
      txCount: core.deployTxs.length,
      totalGas: core.totalGas,
      totalMs: round(core.totalMs, 2),
      maxRuntimeContract: Object.entries(runtimeSizes).reduce(
        (best, [name, info]) => (info.bytes > best.bytes ? { name, ...info } : best),
        { name: '', bytes: 0, headroomBytes: EIP_170_LIMIT },
      ),
      runtimeSizes,
    },
    sharedPolicyDeployment: {
      txCount: policyDeploySteps.length,
      totalGas: policyDeploySteps.reduce((acc, s) => acc + s.gasUsed, 0),
      totalMs: round(policyDeploySteps.reduce((acc, s) => acc + s.ms, 0), 2),
      steps: policyDeploySteps,
    },
    applicationSetup: {
      txCount: setupSteps.length,
      totalGas: setupTotalGas,
      totalMs: round(setupTotalMs, 2),
      steps: setupSteps,
    },
    firstLoop: {
      txCount: firstLoop.length,
      calldataBytes: firstLoop.reduce((sum, tx) => sum + size(tx.input), 0),
    },
    closedLoopStages: stageSummary,
  };
  } finally {
    await stopChild(anvil.child);
  }
}

const CURATED_GAS_ROWS = [
  ['Event-Time & Authority', 'Same-second shared timeline check', 'AVAEventTimeTest:testSameSecondRequiresSharedTimeline'],
  ['Event-Time & Authority', 'Authority batch grant & revoke', 'AuthorityBatchTest:testBatchGrantAndRevokePreserveCanonicalAuthority'],
  ['Verification & Dependencies', 'Compound formation + transition storage cost', 'KernelCompoundTest:testTransitionStorageFormationCost'],
  ['Verification & Dependencies', 'Dependency DAG stress test (fan-out 16)', 'AdversarialDependencyCostTest:testAdversarialCostDistinctFanout16'],
  ['Decisions & Support Pools', 'Decision gas (representative workload)', 'DecisionGasRepresentativeTest:testPublicDecisionGasBudgetAndOnceOnlyGates'],
  ['Decisions & Support Pools', 'Decision gas (shared maximum workload)', 'DecisionGasSharedMaximumTest:testPublicDecisionGasBudgetAndOnceOnlyGates'],
  ['Decisions & Support Pools', 'Decision gas (independent maximum workload)', 'DecisionGasIndependentMaximumTest:testPublicDecisionGasBudgetAndOnceOnlyGates'],
  ['Allocation, Execution & Corrections', 'Atomic request allocation lifecycle', 'RequestAllocationTest:testSuccessfulAtomicLifecycleStoresOriginalAllocatorAndTrigger'],
  ['Allocation, Execution & Corrections', 'Split execution recovery after a no-effect failure', 'ExecutionRecoveryTest:testNoEffectFailureRecoversOnceAndAppliesOneRealEffect'],
  ['Allocation, Execution & Corrections', 'Independent correction review withdrawal', 'CoreCorrectionReviewTest:testIndependentWithdrawalSurvivesOrdinaryVetoAndHistoricalInputLoss'],
  ['Delegation v1 & v2', 'Single-hop L2 scoped execution + quota (v1)', 'AgentDelegationTest:testL2ScopedEvidenceAndGovernedObjectExecutionWithQuotaAndRelayedSignature'],
  ['Delegation v1 & v2', 'Single-hop L1 ERC-1271 off-chain receipt (v1)', 'AgentDelegationTest:testL1DelegatedOffchainReceiptAndSignedEvidenceWithErc1271AndOwnerCompatibility'],
  ['Delegation v1 & v2', 'Multi-hop depth-4 hierarchical execution (v2)', 'HierarchicalDelegationTest:testMaxDelegationDepthFourSucceedsAndDepthFiveReverts'],
  ['Delegation v1 & v2', 'Multi-hop L1 off-chain receipt & signed evidence (v2)', 'HierarchicalDelegationTest:testMultiHopL1OffchainReceiptAndSignedEvidenceVerification'],
  ['Liveness, Lease & Keeper', 'Deadline timeout outcomes & batch sweep', 'LivenessAndLeaseExtensionTest:testAllThreeTimeoutOutcomesAndBatchSweepAfterDeadline'],
  ['Liveness, Lease & Keeper', 'Operational lease policy over authority matrix', 'LivenessAndLeaseExtensionTest:testLeasePolicyCoreAuthorityIntegrationBoundariesRenewalsAndRevocations'],
  ['Cross-Kernel Recognition', 'End-to-end dual-kernel recognition & allocation', 'CrossKernelRecognitionTest:testEndToEndDualKernelRecognitionAndAllocation'],
  ['Cross-Kernel Recognition', 'Upstream correction revocation & downstream invalidation', 'CrossKernelRecognitionTest:testUpstreamCorrectionRevocationInvalidatesDownstreamWhilePreservingHistory'],
  ['Institutional Patterns', 'Separation of duties & conflict recusal', 'SeparationAndRecusalPatternTest:testPositiveSeparationOfDutiesFlow'],
  ['Institutional Patterns', 'Quorum 2-of-3 multi-stage synthesis', 'QuorumMultiStagePatternTest:testPositiveTwoOfThreeDistinctVerifiersFormSynthesisAndAllocate'],
  ['Institutional Patterns', 'Multi-level appeal & constitutional override', 'MultiLevelAppealPatternTest:testLevel1DomainChallengeAndLevel2ConstitutionalOverrideWhenDomainBlocks'],
  ['Institutional Patterns', 'Rule revision under correction (v1 -> v2)', 'RuleRevisionUnderCorrectionPatternTest:testCorrectionDrivenRuleRevisionActivatesV2InheritsBindingsAndPreservesV1History'],
  ['Institutional Patterns', 'Bounded AI verifier pass + boundary check', 'BoundedAIVerifierPatternTest:testBoundedAIEvaluatorPassAllowsAuthorisedVerificationAndAllocationWhileAIBoundaryHolds'],
];

async function parseGasSnapshot() {
  assert.equal(existsSync(GAS_SNAPSHOT_PATH), true, `Missing ${GAS_SNAPSHOT_PATH}`);
  const raw = await readFile(GAS_SNAPSHOT_PATH, 'utf8');
  const entries = new Map();
  for (const [fullKey, gasStr] of parseRawGasSnapshot(raw)) {
    const key = fullKey.endsWith('()') ? fullKey.slice(0, -2) : fullKey;
    entries.set(key, Number(gasStr));
  }
  return {
    snapshotFile: '.gas-snapshot',
    totalSnapshotEntries: entries.size,
    rows: CURATED_GAS_ROWS.map(([surface, label, testEntry]) => ({
      surface, label, testEntry, gas: entries.get(testEntry) ?? null,
    })),
  };
}

function locateCustodyBinary() {
  const candidates = [
    { path: resolve(REPO_ROOT, 'packages/ava-service/dist/bin/ava-custody'), profile: 'release-bundled' },
    { path: resolve(REPO_ROOT, '.build/rust-target/release/ava-custody'), profile: 'release' },
    { path: resolve(REPO_ROOT, '.build/rust-target/debug/ava-custody'), profile: 'debug' },
  ];
  return candidates.find(c => existsSync(c.path)) ?? null;
}

async function benchmarkRustCustody(cryptoIterations, runDir, spawned, { signal } = {}) {
  throwIfAborted(signal, 'Aborted Rust custody benchmark');
  const found = locateCustodyBinary();
  if (!found) {
    return {
      status: 'unavailable',
      reason: 'No compiled ava-custody binary found. Build with "npm run build:runtime" or "npm run test:rust" to enable Rust crypto benchmarks.',
    };
  }

  const binInfo = await stat(found.path);
  const custodyRoot = resolve(runDir, 'custody');
  await mkdir(custodyRoot, { recursive: true, mode: 0o700 });
  const realCustodyRoot = await realpath(custodyRoot);
  const vaultPath = join(realCustodyRoot, 'vault');
  const masterKeyFile = join(realCustodyRoot, 'master.key');
  await writeFile(masterKeyFile, randomBytes(32), { mode: 0o600 });
  await chmod(masterKeyFile, 0o600);

  const samplePayload = randomBytes(4096);
  const samplePayloadBase64 = samplePayload.toString('base64');
  throwIfAborted(signal, 'Aborted Rust custody benchmark');
  const started = performance.now();
  const worker = spawn(found.path, ['material-custody', '--worker'], {
    cwd: realCustodyRoot,
    env: { ...process.env, AVA_CUSTODY_ROOT: realCustodyRoot },
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: true,
  });
  spawned.push({ child: worker });
  const rl = createInterface({ input: worker.stdout });
  const lineQueue = [];
  const waiters = [];
  const workerStderr = createBoundedTextCollector(16_384);
  let workerClosedErr = null;
  const failWaiters = err => {
    if (!workerClosedErr) workerClosedErr = err;
    while (waiters.length > 0) waiters.shift().reject(workerClosedErr);
  };
  const onAbort = () => {
    const err = signal?.reason instanceof Error ? signal.reason : new Error('Aborted Rust custody benchmark');
    failWaiters(err);
  };
  worker.stderr.on('data', chunk => workerStderr.push(chunk));
  worker.stdin.on('error', err => failWaiters(new Error(`ava-custody worker stdin error: ${err.message}`)));
  worker.stdout.on('error', err => failWaiters(new Error(`ava-custody worker stdout error: ${err.message}`)));
  worker.on('error', err => failWaiters(new Error(`ava-custody worker error: ${err.message}`)));
  worker.on('exit', (code, exitSignal) => {
    const detail = workerStderr.text().trim();
    failWaiters(new Error(
      `ava-custody worker exited unexpectedly (${exitSignal ? `signal ${exitSignal}` : `code ${code}`}${detail ? `: ${detail}` : ''})`,
    ));
  });
  rl.on('close', () => failWaiters(new Error('ava-custody worker stdout closed before response')));
  rl.on('line', line => {
    if (waiters.length > 0) waiters.shift().resolve(line);
    else lineQueue.push(line);
  });

  const callWorker = async payload => {
    if (workerClosedErr) throw workerClosedErr;
    const t0 = performance.now();
    worker.stdin.write(`${JSON.stringify(payload)}\n`);
    const line = lineQueue.length > 0
      ? lineQueue.shift()
      : await new Promise((resolveLine, rejectLine) => {
        if (workerClosedErr) rejectLine(workerClosedErr);
        else waiters.push({ resolve: resolveLine, reject: rejectLine });
      });
    const ms = performance.now() - t0;
    const parsed = JSON.parse(line);
    assert.equal(parsed.ok, true, `ava-custody worker operation "${payload.operation}" failed`);
    return { result: parsed.result, ms };
  };

  signal?.addEventListener('abort', onAbort, { once: true });
  if (signal?.aborted) onAbort();
  try {
    // Match LocalMaterialCustody's first write on a new worker, including Vault setup.
    const check = await callWorker({ operation: 'check', vaultPath, masterKeyFile });
    assert.equal(check.result.mode, 'legacy');
    assert.equal(check.result.writeVaultVersion, 2);
    const startupAndCheckMs = performance.now() - started;
    let timeToFirstPutMs;
    const appId = `0x${'11'.repeat(32)}`;
    const materialClass = `0x${'22'.repeat(32)}`;
    const timings = { vaultPut: [], pqKeygen: [], pqSeal: [], pqOpen: [] };
    let lastSuite = null;
    let lastTransferBytes = 0;

    for (let i = 1; i <= cryptoIterations; i += 1) {
      const caseId = `0x${i.toString(16).padStart(64, '0')}`;
      const recipientKeyFile = join(realCustodyRoot, `recipient-${i}.key.json`);

      const putRes = await callWorker({
        operation: 'put', vaultPath, masterKeyFile, appId, caseId, materialClass,
        payloadBase64: samplePayloadBase64, metadata: { iteration: i, payloadBytes: samplePayload.length },
      });
      if (i === 1) timeToFirstPutMs = performance.now() - started;
      timings.vaultPut.push(putRes.ms);

      const keygenRes = await callWorker({ operation: 'generate-recipient-key', recipientKeyFile });
      timings.pqKeygen.push(keygenRes.ms);
      lastSuite = keygenRes.result.suite;

      const sealRes = await callWorker({
        operation: 'seal-transfer', vaultPath, masterKeyFile, receipt: putRes.result, recipientPublicKey: keygenRes.result,
      });
      timings.pqSeal.push(sealRes.ms);
      if (i === cryptoIterations) lastTransferBytes = Buffer.byteLength(JSON.stringify(sealRes.result), 'utf8');

      const openRes = await callWorker({ operation: 'open-transfer', recipientKeyFile, transfer: sealRes.result });
      timings.pqOpen.push(openRes.ms);
      assert.equal(openRes.result.payloadBase64, samplePayloadBase64, 'Opened transfer payload mismatch');
    }

    worker.stdin.end();
    if (worker.exitCode === null && worker.signalCode === null && !signal?.aborted) {
      await new Promise(resolveExit => {
        const done = () => {
          clearTimeout(timer);
          signal?.removeEventListener('abort', done);
          worker.off('exit', done);
          resolveExit();
        };
        const timer = setTimeout(done, 500);
        timer.unref?.();
        signal?.addEventListener('abort', done, { once: true });
        worker.once('exit', done);
      });
    }
    throwIfAborted(signal, 'Aborted Rust custody benchmark');

    return {
      status: 'ok',
      binaryPath: relative(REPO_ROOT, found.path),
      profile: found.profile,
      ...(found.profile === 'debug'
        ? { warning: 'Measured with an unoptimized debug binary; run "npm run build:runtime" for representative release latency.' }
        : {}),
      binarySizeBytes: binInfo.size,
      suite: lastSuite,
      payloadBytes: samplePayload.length,
      sealedBundleBytes: lastTransferBytes,
      iterations: cryptoIterations,
      startupAndCheckMs: round(startupAndCheckMs),
      firstPutMs: round(timings.vaultPut[0]),
      timeToFirstPutMs: round(timeToFirstPutMs),
      operations: {
        vaultPutAes256Gcm: summarizeMs(timings.vaultPut),
        pqKeygen: summarizeMs(timings.pqKeygen),
        pqSeal: summarizeMs(timings.pqSeal),
        pqOpen: summarizeMs(timings.pqOpen),
      },
    };
  } finally {
    signal?.removeEventListener('abort', onAbort);
    rl.close();
    await stopChild(worker);
    workerStderr.clear();
  }
}

function buildThreeTierProjections(steadyClosedLoopGas, coreDeployTotalGas, executorMode) {
  const ethPriceScenarios = [2500, 3500];
  const calcUsd = (gas, gwei, ethUsd) => (gas * gwei * 1e-9) * ethUsd;
  const priceMap = (gas, gwei, digits) => Object.fromEntries(
    ethPriceScenarios.map(p => [`eth_${p}`, gwei === 0 ? 0 : round(calcUsd(gas, gwei, p), digits)]),
  );
  const l2Finality = 'Soft confirmation ~0.25-2 s; L1-settled finality ~12-15 min (or dispute window)';
  const l1Finality = '12 s slot; ~12.8 min (2 epochs) Casper FFG finality';
  const specs = [
    ['Tier 1: Local / Single-Org QBFT', 'Zero gas fee (permissioned)', 'Immediate single-validator block (~1-2 s); requires upward anchoring for external reliance', 0, 0, 0],
    ['Tier 2: Consortium QBFT (N>=4 for f>=1 BFT)', 'Zero gas fee (permissioned)', 'Deterministic 1-block finality (~2 s) once ceil(2N/3) commit seals gather (N=3 is crash-only f=0; N>=4 required for BFT safety f>=1)', 0, 0, 0],
    ['Tier 3: Public L2 Rollup (0.01 gwei execution)', '0.01 gwei execution gas (L1 DA blob fee varies separately)', l2Finality, 0.01, 6, 4],
    ['Tier 3: Public L2 Rollup (0.1 gwei execution)', '0.1 gwei execution gas (L1 DA blob fee varies separately)', l2Finality, 0.1, 5, 2],
    ['Tier 3: Public L1 Mainnet (1 gwei)', '1 gwei execution gas', l1Finality, 1, 4, 2],
    ['Tier 3: Public L1 Mainnet (10 gwei)', '10 gwei execution gas', l1Finality, 10, 2, 2],
    ['Tier 3: Public L1 Mainnet (30 gwei)', '30 gwei execution gas', l1Finality, 30, 2, 2],
  ];

  const fallbackExecutorWarning = executorMode !== 'PackingExecutorFixture'
    ? 'Measured with the two-transaction fallback executor (consume + complete) because the single-transaction executor fixture was unavailable, adding base transaction gas (~21,000+ gas) and an extra RPC round trip per workflow.'
    : null;

  return {
    note: 'Fee estimates use local gas measurements and the prices shown. L2 estimates exclude L1 data fees.',
    ...(fallbackExecutorWarning ? { fallbackExecutorWarning } : {}),
    basisGas: { steadyClosedLoopGas, coreDeployTotalGas },
    ethPriceScenariosUsd: ethPriceScenarios,
    tiers: specs.map(([tier, feeModel, finalityModel, gwei, clDigits, depDigits]) => ({
      tier,
      feeModel,
      finalityModel,
      gwei,
      closedLoopUsdByEthPrice: priceMap(steadyClosedLoopGas, gwei, clDigits),
      coreDeployUsdByEthPrice: priceMap(coreDeployTotalGas, gwei, depDigits),
    })),
  };
}

function renderMarkdown(report) {
  const cryptoIterationsArg = report.rustCustody.status === 'ok'
    ? ` --crypto-iterations ${report.rustCustody.iterations}`
    : '';
  const lines = [
    '# AVA Protocol benchmarks',
    '',
    `- **Timestamp (UTC)**: \`${report.timestampUtc}\``,
    `- **Environment**: \`${report.environment.platform}/${report.environment.arch}\` (OS \`${report.environment.osRelease}\`), \`${report.environment.cpuModel}\` (${report.environment.cpuCount} cores), ${report.environment.memoryGiB} GiB RAM, Node \`${report.environment.nodeVersion}\``,
    `- **Command**: \`node scripts/benchmark_trust_tiers.mjs --iterations ${report.evm.iterations}${cryptoIterationsArg}\``,
    '',
    '## Local EVM measurements on Anvil (Cancun)',
    '',
    `- **Core and extension deployment**: ${report.evm.coreDeployment.txCount} transactions, **${fmtNum(report.evm.coreDeployment.totalGas)} gas**, ${report.evm.coreDeployment.totalMs} ms elapsed`,
    `- **Shared default policy deployment**: ${report.evm.sharedPolicyDeployment.txCount} transactions, **${fmtNum(report.evm.sharedPolicyDeployment.totalGas)} gas**, ${report.evm.sharedPolicyDeployment.totalMs} ms elapsed`,
    `- **Largest Core or extension contract by runtime size**: \`${report.evm.coreDeployment.maxRuntimeContract.name}\` at **${fmtNum(report.evm.coreDeployment.maxRuntimeContract.bytes)} B** (${fmtNum(report.evm.coreDeployment.maxRuntimeContract.headroomBytes)} B below the EIP-170 limit of 24,576 B)`,
    `- **Application and rule package setup (including application module deployment)**: ${report.evm.applicationSetup.txCount} transactions, **${fmtNum(report.evm.applicationSetup.totalGas)} gas**, ${report.evm.applicationSetup.totalMs} ms total`,
    `- **Executor**: ${report.evm.executorMode === 'PackingExecutorFixture' ? 'Single-transaction executor contract' : 'Two-transaction fallback executor (`consume` + `complete`; adds base gas and one extra RPC round trip)'}`,
    `- **First run**: ${report.evm.firstLoop.txCount} transactions, ${fmtNum(report.evm.firstLoop.calldataBytes)} B calldata`,
    '',
    `### Workflow gas and latency (${report.evm.iterations} iterations)`,
    '',
    'The median gas figure excludes the first run unless it is the only run. Latency includes all runs.\n\n| Stage | First run (gas) | p50 gas | p50 (ms) | p95 (ms) |',
    '| --- | ---: | ---: | ---: | ---: |',
  ];
  const stageLabels = [
    ['registerEvidence', 'Register evidence (`registerEvidence`)'],
    ['registerGovernedObject', 'Register the governed object (`registerGovernedObject`)'],
    ['formChallengeableState', 'Form a challengeable state (`formChallengeableState`)'],
    ['vestRecognisedState', 'Vest the recognised state (`vestRecognisedState`)'],
    ['createRequest', 'Create the request (`createRequest`)'],
    ['approveRequest', 'Approve the allocation (`approve`)'],
    ['consumeAndComplete', 'Consume the request and record completion'],
    ['explainRequestOnChain', 'Explain the request (`explainRequestOnChain`)'],
    ['closedLoopEndToEnd', `**Full workflow (${report.evm.firstLoop.txCount} transactions and one SDK query)**`],
  ];
  for (const [key, label] of stageLabels) {
    const s = report.evm.closedLoopStages[key];
    lines.push(`| ${label} | ${s.gas ? fmtNum(s.gas.firstGas) : '— (read)'} | ${s.gas ? fmtNum(s.gas.steadyP50Gas) : '— (read)'} | ${s.latency.p50Ms.toFixed(2)} | ${s.latency.p95Ms.toFixed(2)} |`);
  }
  lines.push(
    '',
    `## Foundry gas snapshot (\`${report.gasProfile.snapshotFile}\`, ${fmtNum(report.gasProfile.totalSnapshotEntries)} entries)`,
    '',
    'Each row gives the gas for a complete Foundry test. A test can include several calls.\n\n| Component | Workload | Gas |',
    '| --- | --- | ---: |',
    ...report.gasProfile.rows.map(row => `| ${row.surface} | ${row.label} | ${row.gas !== null ? fmtNum(row.gas) : 'missing'} |`),
    '',
    '## Local custody and hybrid encryption latency',
    '',
  );
  if (report.rustCustody.status !== 'ok') {
    lines.push(`- **Status**: \`${report.rustCustody.status}\` — ${report.rustCustody.reason}`);
  } else {
    lines.push(
      `- **Binary**: \`${report.rustCustody.binaryPath}\` (\`${report.rustCustody.profile}\`, **${fmtNum(report.rustCustody.binarySizeBytes)} B** / ${(report.rustCustody.binarySizeBytes / 1024).toFixed(1)} KiB)`,
      ...(report.rustCustody.profile === 'debug'
        ? ['', `> **Warning**: ${report.rustCustody.warning}`, '']
        : []),
      `- **Encryption and payload**: \`${report.rustCustody.suite}\` (\`X25519 + ML-KEM-768\` + AES-256-GCM), ${fmtNum(report.rustCustody.payloadBytes)} B of plaintext, ${fmtNum(report.rustCustody.sealedBundleBytes)} B in the sealed bundle, ${report.rustCustody.iterations} iterations with one persistent \`--worker\` process`,
      `- **First write**: ${report.rustCustody.timeToFirstPutMs} ms from launch to receipt, including ${report.rustCustody.startupAndCheckMs} ms for worker startup and Vault check. The first \`put\` took ${report.rustCustody.firstPutMs} ms and counts in the table.`,
      '',
      '| Operation | p50 (ms) | p95 (ms) | Mean (ms) | Max (ms) |',
      '| --- | ---: | ---: | ---: | ---: |',
    );
    for (const [k, label] of [
      ['vaultPutAes256Gcm', 'Vault `put` (AES-256-GCM and `fsync`)'],
      ['pqKeygen', '`pq-keygen` (`generate-recipient-key`, X25519 + ML-KEM-768)'],
      ['pqSeal', '`pq-seal` (`seal-transfer`, encapsulate a shared secret and wrap the data key)'],
      ['pqOpen', '`pq-open` (`open-transfer`, recover the shared secret and decrypt the bundle)'],
    ]) {
      const m = report.rustCustody.operations[k];
      lines.push(`| ${label} | ${m.p50Ms.toFixed(2)} | ${m.p95Ms.toFixed(2)} | ${m.meanMs.toFixed(2)} | ${m.maxMs.toFixed(2)} |`);
    }
  }
  lines.push(
    '',
    '## Estimated fees and assumed finality by deployment tier',
    '',
    `> ${report.projections.note}`,
    ...(report.projections.fallbackExecutorWarning
      ? ['', `> **Warning**: ${report.projections.fallbackExecutorWarning}`]
      : []),
    '',
    `These estimates use **${fmtNum(report.projections.basisGas.steadyClosedLoopGas)}** gas per workflow and **${fmtNum(report.projections.basisGas.coreDeployTotalGas)}** gas for Core and extension deployment. They exclude shared default policies and application setup.`,
    '',
    '| Fee scenario | Workflow at $2,500/ETH | Workflow at $3,500/ETH | Deployment at $2,500/ETH | Assumed finality |',
    '| --- | ---: | ---: | ---: | --- |',
  );
  for (const t of report.projections.tiers) {
    const cl2500 = t.gwei === 0 ? '$0.00' : fmtUsd(t.closedLoopUsdByEthPrice.eth_2500);
    const cl3500 = t.gwei === 0 ? '$0.00' : fmtUsd(t.closedLoopUsdByEthPrice.eth_3500);
    const dep2500 = t.gwei === 0 ? '$0.00' : fmtUsd(t.coreDeployUsdByEthPrice.eth_2500);
    lines.push(`| ${t.tier} | ${cl2500} | ${cl3500} | ${dep2500} | ${t.finalityModel} |`);
  }
  return lines.join('\n');
}

async function main() {
  const { format, iterations, cryptoIterations } = parseArgs(process.argv.slice(2));
  await withTempScope(TEMP_PREFIX, async (spawned, runDir, signal) => {
    // Run EVM and Rust custody benchmarks sequentially to avoid CPU and fsync contention skewing latencies.
    const gasProfile = await parseGasSnapshot();
    const evm = await benchmarkLocalEvm(iterations, runDir, spawned, { signal });
    const rustCustody = await benchmarkRustCustody(cryptoIterations, runDir, spawned, { signal });
    const projections = buildThreeTierProjections(
      evm.closedLoopStages.closedLoopEndToEnd.gas.steadyP50Gas,
      evm.coreDeployment.totalGas,
      evm.executorMode,
    );
    const cpuList = cpus();
    const report = {
      schemaVersion: 1,
      timestampUtc: new Date().toISOString(),
      environment: {
        platform: platform(),
        arch: arch(),
        osRelease: release(),
        cpuModel: cpuList[0]?.model ?? 'unknown',
        cpuCount: cpuList.length,
        memoryGiB: round(totalmem() / (1024 ** 3), 1),
        nodeVersion: process.version,
      },
      evm,
      gasProfile,
      rustCustody,
      projections,
    };
    console.log(format === 'json' ? JSON.stringify(report, null, 2) : renderMarkdown(report));
  });
}

await main();
