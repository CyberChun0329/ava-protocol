import assert from 'node:assert/strict';
import { setImmediate } from 'node:timers/promises';
import { test } from 'node:test';
import {
  createPublicClient, custom, decodeFunctionData, encodeErrorResult, encodeFunctionResult, keccak256, parseAbi,
  zeroAddress, zeroHash, type Abi, type AbiParameter, type Address, type Hex,
} from 'viem';
import {
  AvaSdk, AvaExtensions, AvaSigningError, avaAbis, avaExtensionAbis, correctionsAbi, executionAbi,
  withCanonicalSnapshot, type CoreAddresses,
} from '../src/index.ts';

const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const correctionAddress = address(90), executionAddress = address(91), dependenciesAddress = address(92);
const point = { blockHash: `0x${'41'.repeat(32)}` as Hex, requireCanonical: true as const };
const sdk = new AvaSdk({ chainId: 31337, addresses });

function empty(p: AbiParameter): unknown {
  if (p.type.endsWith('[]')) return [];
  if ('components' in p) return Object.fromEntries(p.components.map(c => [c.name, empty(c)]));
  if (p.type === 'address') return zeroAddress;
  if (p.type === 'bool') return false;
  if (p.type === 'string') return '';
  if (p.type === 'bytes') return '0x';
  if (p.type.startsWith('bytes')) return `0x${'00'.repeat(Number(p.type.slice(5)))}`;
  return 0n;
}

const depsAbi = parseAbi([
  'function GOVERNANCE_KERNEL() view returns (address)',
  'function getDependencies(uint256 objectId) view returns ((uint256 recognisedStateId,uint256 transitionId)[])',
]);

test('simulate decodes core, extension, fixed-helper, and custom application errors without mutating caller ABI', async () => {
  const customAppAbi = parseAbi([
    'function noop()',
    'error CustomStageOneFailure(uint256 code)',
  ]);
  const snapshotBefore = JSON.stringify(customAppAbi);
  const cases: { label: string; abi: Abi; errorName: string; args: readonly unknown[]; appAbi?: Abi }[] = [
    { label: 'core', abi: avaAbis.applications, errorName: 'UnknownReference', args: [7n] },
    { label: 'extension', abi: avaExtensionAbis.decisions, errorName: 'UnknownReference', args: [8n] },
    { label: 'corrections', abi: correctionsAbi, errorName: 'UnknownReference', args: [9n] },
    { label: 'execution', abi: executionAbi, errorName: 'UnknownReference', args: [10n] },
    { label: 'application', abi: customAppAbi, errorName: 'CustomStageOneFailure', args: [42n], appAbi: customAppAbi },
  ];
  for (const item of cases) {
    const data = encodeErrorResult({ abi: item.abi, errorName: item.errorName, args: item.args });
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async () => { throw { code: 3, message: 'execution reverted', data }; },
      }, { retryCount: 0 }),
    });
    await assert.rejects(
      sdk.simulate(client, address(50), { to: addresses.kernel, data: '0x12345678' }, item.appAbi),
      error => error instanceof AvaSigningError && error.stage === 'simulation'
        && error.code === 'contract_reverted' && error.errorName === item.errorName,
      item.label,
    );
  }
  assert.equal(JSON.stringify(customAppAbi), snapshotBefore);
});

test('withPinnedHelpers reuses immutable helper discovery only within one block-hash scope and retries on failure', async () => {
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    [correctionAddress.toLowerCase()]: correctionsAbi,
    [executionAddress.toLowerCase()]: executionAbi,
    [dependenciesAddress.toLowerCase()]: depsAbi,
  };
  let failNextCorrections = false;
  const counts: Record<string, number> = {};
  const makeClient = () => createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()];
        const { functionName, args = [] } = decodeFunctionData({ abi, data });
        counts[functionName] = (counts[functionName] ?? 0) + 1;
        await setImmediate();
        if (functionName === 'CORRECTIONS' && failNextCorrections) {
          failNextCorrections = false;
          throw { code: -32603, message: 'transient helper failure' };
        }
        const item = abi.find(i => i.type === 'function' && i.name === functionName)!;
        assert.equal(item.type, 'function');
        const vals = item.outputs.map(empty);
        let result: unknown = vals.length === 1 ? vals[0] : vals;
        if (functionName === 'CORRECTIONS') result = correctionAddress;
        else if (functionName === 'EXECUTION') result = executionAddress;
        else if (functionName === 'DEPENDENCIES') result = dependenciesAddress;
        else if (functionName === 'GOVERNANCE_KERNEL') result = addresses.kernel;
        else if (functionName === 'REQUEST_ALLOCATION') result = addresses.requests;
        else if (functionName === 'getRequest') result = { ...(result as object), id: args[0] };
        else if (functionName === 'getCase') result = { ...(result as object), id: args[0] };
        else if (functionName === 'getDependencies') result = [{ recognisedStateId: 1n, transitionId: 2n }];
        return encodeFunctionResult({ abi, functionName, result });
      },
    }, { retryCount: 0 }),
  });

  const clientA = makeClient();
  const clientB = makeClient();
  // Calls at the same block hash reuse helper addresses while this operation is active.
  await sdk.withPinnedHelpers(point, async pinned => {
    assert.deepEqual(pinned, point);
    await Promise.all([
      sdk.request(clientA, 1n, pinned),
      sdk.request(clientA, 2n, pinned),
      sdk.request(clientA, 3n, pinned),
    ]);
    await Promise.all([
      sdk.correctionCase(clientA, 1n, pinned),
      sdk.correctionCase(clientA, 2n, pinned),
    ]);
    await Promise.all([
      sdk.objectDependencies(clientA, 1n, pinned),
      sdk.objectDependencies(clientA, 2n, pinned),
    ]);
    // Each client reads its own helper addresses even within one operation.
    await sdk.request(clientB, 1n, pinned);
  });
  assert.equal(counts.EXECUTION, 2, 'clientA reuses EXECUTION once; clientB discovers independently');
  assert.equal(counts.CORRECTIONS, 1, 'clientA reuses CORRECTIONS once across all cases');
  assert.equal(counts.DEPENDENCIES, 1, 'clientA reuses DEPENDENCIES once across all objects');

  // A separate operation resolves its own helper addresses.
  await sdk.withPinnedHelpers(point, async pinned => {
    await sdk.request(clientA, 1n, pinned);
  });
  assert.equal(counts.EXECUTION, 3, 'new scope must not reuse prior scope');

  // A failed helper lookup can be retried during the same operation.
  failNextCorrections = true;
  await sdk.withPinnedHelpers(point, async pinned => {
    await assert.rejects(sdk.corrections(clientA, pinned));
    const recovered = await sdk.corrections(clientA, pinned);
    assert.equal(recovered.address.toLowerCase(), correctionAddress.toLowerCase());
  });
  assert.equal(counts.CORRECTIONS, 3);
});

test('withCanonicalSnapshot automatically reuses immutable helpers within one snapshot and isolates the next', async () => {
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    [executionAddress.toLowerCase()]: executionAbi,
  };
  let executionReads = 0;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_getBlockByNumber') {
          return { number: '0x2a', hash: point.blockHash, timestamp: '0x1', transactions: [] };
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()];
        const { functionName, args = [] } = decodeFunctionData({ abi, data });
        if (functionName === 'EXECUTION') executionReads++;
        const item = abi.find(i => i.type === 'function' && i.name === functionName)!;
        assert.equal(item.type, 'function');
        const vals = item.outputs.map(empty);
        let result: unknown = vals.length === 1 ? vals[0] : vals;
        if (functionName === 'EXECUTION') result = executionAddress;
        else if (functionName === 'getRequest') result = { ...(result as object), id: args[0] };
        return encodeFunctionResult({ abi, functionName, result });
      },
    }, { retryCount: 0 }),
  });

  await withCanonicalSnapshot(client, async snapshot => {
    await Promise.all([
      sdk.request(client, 1n, snapshot.point),
      sdk.request(client, 2n, snapshot.point),
      sdk.request(client, 3n, snapshot.point),
    ]);
  });
  assert.equal(executionReads, 1, 'one canonical snapshot discovers EXECUTION once');

  await withCanonicalSnapshot(client, async snapshot => {
    await sdk.request(client, 1n, snapshot.point);
  });
  assert.equal(executionReads, 2, 'next canonical snapshot discovers EXECUTION freshly');
});

test('AvaExtensions.verify drains REVIEW_POLICY reads and reports the earlier linked decision error', async () => {
  const decisions = address(20), procedure = address(21), policy = address(22);
  let failLookup = true;
  let policyStarted = false;
  let releasePolicy!: () => void;
  const policyGate = new Promise<void>(resolve => { releasePolicy = resolve; });
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    [correctionAddress.toLowerCase()]: correctionsAbi,
    [executionAddress.toLowerCase()]: executionAbi,
    [decisions.toLowerCase()]: avaExtensionAbis.decisions,
    [procedure.toLowerCase()]: avaExtensionAbis.procedure,
    [policy.toLowerCase()]: avaExtensionAbis.decisions,
  };
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as Address[];
          if (target!.toLowerCase() === policy.toLowerCase()) {
            policyStarted = true;
            await policyGate;
            throw new Error('REVIEW_POLICY_RPC_UNAVAILABLE');
          }
          return '0x6000';
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()];
        const { functionName } = decodeFunctionData({ abi, data });
        if (failLookup && to.toLowerCase() === procedure.toLowerCase() && functionName === 'REVIEW_POLICY') {
          throw { code: -32603, message: 'REVIEW_POLICY_RPC_UNAVAILABLE' };
        }
        const map: Record<string, unknown> = {
          APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
          AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
          EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
          GOVERNANCE_KERNEL: to.toLowerCase() === decisions.toLowerCase() ? address(99) : addresses.kernel,
          REQUEST_ALLOCATION: addresses.requests, CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
          DECISION_REGISTRY: decisions, REVIEW_POLICY: policy, REVIEW_POLICY_IDENTITY: point.blockHash,
          moduleIdentityHash: point.blockHash, isAuthorisedSubject: false,
        };
        return encodeFunctionResult({ abi, functionName, result: map[functionName] });
      },
    }, { retryCount: 0 }),
  });
  const extensions = new AvaExtensions(sdk, { procedure });
  await assert.rejects(extensions.verify(client, point), /decisions GOVERNANCE_KERNEL mismatch/);
  failLookup = false;
  let finished = false;
  const verifying = assert.rejects(extensions.verify(client, point), /decisions GOVERNANCE_KERNEL mismatch/)
    .then(() => { finished = true; });
  try {
    await setImmediate();
    assert.equal(policyStarted, true);
    assert.equal(finished, false);
  } finally {
    releasePolicy();
    await verifying;
  }
});

test('sdk.verify overlaps CORRECTIONS and EXECUTION discovery while preserving corrections-first error precedence', async () => {
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    [correctionAddress.toLowerCase()]: correctionsAbi,
    [executionAddress.toLowerCase()]: executionAbi,
  };
  const pending = new Set<string>(), overlaps: string[][] = [];
  const missingCode = new Set<string>();
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [to] = params as [Address];
          const label = `code:${to.toLowerCase()}`;
          pending.add(label); overlaps.push([...pending]);
          await setImmediate();
          pending.delete(label);
          return missingCode.has(to.toLowerCase()) ? '0x' : '0x6000';
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()];
        const { functionName } = decodeFunctionData({ abi, data });
        pending.add(functionName); overlaps.push([...pending]);
        await setImmediate();
        pending.delete(functionName);
        const map: Record<string, Address> = {
          APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
          AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
          EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
          GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
          CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
        };
        return encodeFunctionResult({ abi, functionName, result: map[functionName] });
      },
    }, { retryCount: 0 }),
  });
  await sdk.verify(client, point);
  assert.ok(
    overlaps.some(names => names.includes('CORRECTIONS') && names.includes('EXECUTION')),
    'CORRECTIONS and EXECUTION discovery must overlap',
  );
  assert.ok(
    overlaps.some(names => names.includes(`code:${correctionAddress.toLowerCase()}`) && names.includes(`code:${executionAddress.toLowerCase()}`)),
    'corrections and execution code checks must overlap',
  );
  // When both code checks fail, report the correction registry error first.
  missingCode.add(correctionAddress.toLowerCase());
  missingCode.add(executionAddress.toLowerCase());
  await assert.rejects(sdk.verify(client, point), /No code at corrections/);
  // When only execution has no code, execution error is thrown.
  missingCode.delete(correctionAddress.toLowerCase());
  await assert.rejects(sdk.verify(client, point), /No code at execution/);
});

test('parallel installation checks respect the concurrency limit and report findings in a stable order', async () => {
  const optional = Object.fromEntries(Object.keys(avaExtensionAbis).map((name, i) => [name, address(20 + i)])) as Record<keyof typeof avaExtensionAbis, Address>;
  const extensions = new AvaExtensions(sdk, optional);
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    ...Object.fromEntries(Object.keys(avaExtensionAbis).map(k => [optional[k as keyof typeof avaExtensionAbis].toLowerCase(), avaExtensionAbis[k as keyof typeof avaExtensionAbis]])),
    [correctionAddress.toLowerCase()]: correctionsAbi,
    [executionAddress.toLowerCase()]: executionAbi,
  };
  const appId = `0x${'a1'.repeat(32)}` as Hex;
  const workflowKey = `0x${'b2'.repeat(32)}` as Hex;
  const roles = [1, 2, 3].map(i => `0x${`1${i}`.repeat(32)}` as Hex);
  const subjects = [1, 2, 3].map(i => `0x${`2${i}`.repeat(32)}` as Hex);
  const actions = Array.from({ length: 10 }, (_, i) => `0x${(0x30 + i).toString(16).repeat(32)}` as Hex);
  const capKeys = [1, 2, 3, 4].map(i => `0x${`4${i}`.repeat(32)}` as Hex);
  const expected = {
    appId, workflowKey, activePackageId: 7n,
    historicalPackageIds: [5n, 6n],
    modules: [
      { capabilityKey: capKeys[0], module: optional.decisions },
      { capabilityKey: capKeys[1], module: optional.procedure },
      { packageId: 6n, capabilityKey: capKeys[2], module: optional.privacy },
      { packageId: 6n, capabilityKey: capKeys[3], module: optional.evidenceBindings },
    ],
    requiredSubjects: [
      { account: address(50), roleKey: roles[0], subjectId: subjects[0], actionKeys: actions.slice(0, 4) },
      { account: address(51), roleKey: roles[1], subjectId: subjects[1], actionKeys: actions.slice(4, 8) },
      { account: address(52), roleKey: roles[2], subjectId: subjects[2], actionKeys: actions.slice(8, 10) },
    ],
    forbiddenPermissions: [
      { account: address(51), roleKey: roles[1], actionKey: actions[9] },
      { account: address(52), roleKey: roles[2], actionKey: actions[0] },
    ],
    administration: { root: address(60), application: address(61), pendingRoot: zeroAddress, pendingApplication: zeroAddress },
    correctionOrigins: [addresses.requests, optional.procedure],
    sourceCorrectionBindings: [
      { packageId: 7n, requester: addresses.challenges, guard: addresses.challenges, hook: zeroAddress },
      { packageId: 6n, requester: addresses.challenges, guard: addresses.challenges, hook: zeroAddress },
    ],
    governanceController: optional.ruleGovernance,
  };

  let failEverything = false;
  const originPin = keccak256('0x6000');
  let waves = 0, inflight = 0, maxConcurrent = 0;
  const delayFor = (fn: string): number => {
    if (!failEverything) return 2;
    // Delay the first sections so they finish out of report order.
    if (fn === 'getApplication') return 18;
    if (fn === 'ADMIN') return 15;
    if (fn === 'getActivePackageId') return 12;
    if (fn === 'getVerifiedPackageContext') return 9;
    if (fn === 'getVerifiedModulesCompact') return 6;
    return 1;
  };
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (inflight === 0) waves++;
        inflight++;
        if (inflight > maxConcurrent) maxConcurrent = inflight;
        try {
          if (method === 'eth_chainId') { await new Promise(r => setTimeout(r, 2)); return '0x7a69'; }
          if (method === 'eth_getCode') { await new Promise(r => setTimeout(r, 2)); return '0x6000'; }
          assert.equal(method, 'eth_call');
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = abis[to.toLowerCase()];
          const { functionName, args = [] } = decodeFunctionData({ abi, data });
          await new Promise(r => setTimeout(r, delayFor(functionName)));
          const item = abi.find(i => i.type === 'function' && i.name === functionName)!;
          assert.equal(item.type, 'function');
          const vals = item.outputs.map(empty);
          let res: unknown = vals.length === 1 ? vals[0] : vals;
          const ctx = { packageId: 7n, appId, workflowKey, version: 1n, compatibilityKey: zeroHash, authorityId: subjects[0] };
          const map: Record<string, unknown> = {
            APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
            AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
            EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
            GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
            CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
            DECISION_REGISTRY: optional.decisions, PRIVACY_REGISTRY: optional.privacy,
            EVIDENCE_BINDINGS: optional.evidenceBindings, REVIEW_POLICY: optional.decisions,
            REVIEW_POLICY_IDENTITY: point.blockHash, moduleIdentityHash: failEverything ? zeroHash : point.blockHash,
            APP_ID: appId, WORKFLOW_KEY: failEverything ? zeroHash : workflowKey,
            getApplication: { appId: failEverything ? zeroHash : appId, applicationIdentityHash: zeroHash, authorityId: subjects[0], uri: 'x', registeredBy: address(60) },
            ADMIN: failEverything ? address(99) : address(60),
            applicationAdmin: address(61), pendingAdmin: zeroAddress, pendingApplicationAdmin: zeroAddress,
            getActivePackageId: failEverything ? 99n : 7n,
            sourceBoundTransitionRequesterByPackage: addresses.challenges,
            transitionGuardByPackage: addresses.challenges,
            postTransitionHookByPackage: zeroAddress,
            requestOriginCodeHash: failEverything ? zeroHash : originPin,
            requestOriginDisabled: false,
            getGovernanceBinding: { controller: optional.ruleGovernance, identityHash: point.blockHash, bootstrapPackageId: 6n },
            isAuthorisedSubject: false,
          };
          if (functionName in map) res = map[functionName];
          else if (functionName === 'getVerifiedPackageContext') res = { ...ctx, packageId: args[0], appId: failEverything && args[0] === 6n ? zeroHash : appId };
          else if (functionName === 'getVerifiedModulesCompact') {
            const pid = args[0] as bigint;
            res = [{ ...ctx, packageId: pid, appId: failEverything && pid === 6n ? zeroHash : appId }, pid === 7n
              ? [failEverything ? zeroAddress : optional.decisions, optional.procedure]
              : [optional.privacy, optional.evidenceBindings]];
          } else if (functionName === 'getSubjectContext') {
            const sid = args[0] as Hex;
            const i = subjects.indexOf(sid);
            res = { subjectId: sid, appId, roleKey: roles[i], account: address(50 + i), active: true };
          } else if (functionName === 'subjectOf') {
            const idx = [address(50), address(51), address(52)].indexOf(args[0] as Address);
            res = subjects[idx];
          } else if (functionName === 'isAuthorised') {
            const [acct, , , act] = args as [Address, Hex, Hex, Hex];
            const forbidden = (acct === address(51) && act === actions[9]) || (acct === address(52) && act === actions[0]);
            res = failEverything ? forbidden : !forbidden;
          }
          return encodeFunctionResult({ abi, functionName, result: res });
        } finally {
          inflight--;
        }
      },
    }, { retryCount: 0 }),
  });

  // Bound the number of successive RPC batches and check that independent reads overlap.
  const verified = await extensions.verifyInstallation(client, expected, point);
  assert.equal(verified.ready, true);
  assert.ok(waves <= 10, `Expected <= 10 RPC waves, observed ${waves}`);
  assert.ok(maxConcurrent >= 10, `Expected high concurrency, observed maxConcurrent=${maxConcurrent}`);

  // The report keeps its order even when later reads finish first.
  failEverything = true;
  const failed = await extensions.verifyInstallation(client, expected, point);
  assert.equal(failed.ready, false);
  const checks = failed.findings.map(f => f.check);
  assert.equal(checks.filter(check => check.endsWith(':codePin')).length, 2);
  const expectedOrder = [
    'application',
    'administration:root',
    'activePackage',
    'package:6:app',
    `module:7:${capKeys[0]}`,
    `permission:${subjects[0]}:${actions[0]}`,
    `permission:forbidden:${address(51)}:${roles[1]}:${actions[9]}`,
    'governanceController:identity',
    'governedDisclosure:workflow',
  ];
  let prev = -1;
  for (const name of expectedOrder) {
    const idx = checks.indexOf(name);
    assert.ok(idx > prev, `Expected ${name} after index ${prev}, found at ${idx} in ${JSON.stringify(checks)}`);
    prev = idx;
  }
});

test('AvaSdk.verify registers in-flight CORRECTIONS and EXECUTION reads so concurrent callers share a single RPC', async () => {
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    [correctionAddress.toLowerCase()]: correctionsAbi,
    [executionAddress.toLowerCase()]: executionAbi,
  };
  const counts: Record<string, number> = {};
  let releaseHelpers!: () => void;
  let helperGate = new Promise<void>(resolve => { releaseHelpers = resolve; });
  let correctionsStarted!: () => void;
  let correctionsStartedPromise = new Promise<void>(resolve => { correctionsStarted = resolve; });

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()];
        const { functionName } = decodeFunctionData({ abi, data });
        counts[functionName] = (counts[functionName] ?? 0) + 1;
        if (functionName === 'CORRECTIONS') {
          correctionsStarted();
          await helperGate;
        } else if (functionName === 'EXECUTION') {
          await helperGate;
        }
        const map: Record<string, Address> = {
          APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
          AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
          EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
          GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
          CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
        };
        return encodeFunctionResult({ abi, functionName, result: map[functionName] });
      },
    }, { retryCount: 0 }),
  });

  // Start sdk.verify, wait until its CORRECTIONS call is in-flight, then invoke sdk.corrections and sdk.execution concurrently.
  await sdk.withPinnedHelpers(point, async pinned => {
    const verifyTask = sdk.verify(client, pinned);
    await correctionsStartedPromise;
    const correctionsTask = sdk.corrections(client, pinned);
    const executionTask = sdk.execution(client, pinned);
    releaseHelpers();
    const [, corr, exec] = await Promise.all([verifyTask, correctionsTask, executionTask]);
    assert.equal(corr.address.toLowerCase(), correctionAddress.toLowerCase());
    assert.equal(exec.address.toLowerCase(), executionAddress.toLowerCase());
  });
  assert.equal(counts.CORRECTIONS, 1, 'concurrent sdk.corrections must reuse sdk.verify in-flight CORRECTIONS call');
  assert.equal(counts.EXECUTION, 1, 'concurrent sdk.execution must reuse sdk.verify in-flight EXECUTION call');

  // Also verify Multicall3 batched helper path in sdk.verify registers both in-flight helpers.
  const multicall3Addr = address(200);
  const multicall3Abi = parseAbi([
    'struct Call3 { address target; bool allowFailure; bytes callData; }',
    'struct Result { bool success; bytes returnData; }',
    'function aggregate3(Call3[] calls) payable returns (Result[] returnData)',
  ]);
  const mcCounts: Record<string, number> = {};
  let releaseMc!: () => void;
  const mcGate = new Promise<void>(resolve => { releaseMc = resolve; });
  let mcStarted!: () => void;
  const mcStartedPromise = new Promise<void>(resolve => { mcStarted = resolve; });
  const mcSdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress: multicall3Addr });
  const mcClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicall3Addr.toLowerCase()) {
          const decoded = decodeFunctionData({ abi: multicall3Abi, data });
          const results = [];
          for (const call of decoded.args[0]) {
            const innerAbi = abis[call.target.toLowerCase()];
            const { functionName } = decodeFunctionData({ abi: innerAbi, data: call.callData });
            mcCounts[functionName] = (mcCounts[functionName] ?? 0) + 1;
            if (functionName === 'CORRECTIONS') {
              mcStarted();
              await mcGate;
            }
            const map: Record<string, Address> = {
              APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
              AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
              EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
              GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
              CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
            };
            results.push({ success: true, returnData: encodeFunctionResult({ abi: innerAbi, functionName, result: map[functionName] }) });
          }
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        const innerAbi = abis[to.toLowerCase()];
        const { functionName } = decodeFunctionData({ abi: innerAbi, data });
        mcCounts[functionName] = (mcCounts[functionName] ?? 0) + 1;
        const map: Record<string, Address> = { CORRECTIONS: correctionAddress, EXECUTION: executionAddress };
        return encodeFunctionResult({ abi: innerAbi, functionName, result: map[functionName] });
      },
    }, { retryCount: 0 }),
  });

  await mcSdk.withPinnedHelpers(point, async pinned => {
    const verifyTask = mcSdk.verify(mcClient, pinned);
    await mcStartedPromise;
    const correctionsTask = mcSdk.corrections(mcClient, pinned);
    const executionTask = mcSdk.execution(mcClient, pinned);
    releaseMc();
    const [, corr, exec] = await Promise.all([verifyTask, correctionsTask, executionTask]);
    assert.equal(corr.address.toLowerCase(), correctionAddress.toLowerCase());
    assert.equal(exec.address.toLowerCase(), executionAddress.toLowerCase());
  });
  assert.equal(mcCounts.CORRECTIONS, 1, 'multicall sdk.verify must deduplicate concurrent sdk.corrections');
  assert.equal(mcCounts.EXECUTION, 1, 'multicall sdk.verify must deduplicate concurrent sdk.execution');
});

test('AvaSdk.verify isolates concurrent CORRECTIONS and EXECUTION lookups from unrelated verify failures and evicts failed helper lookups', async () => {
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    [correctionAddress.toLowerCase()]: correctionsAbi,
    [executionAddress.toLowerCase()]: executionAbi,
  };
  const helperValues: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
  };
  const multicall3Addr = address(200);
  const multicall3Abi = parseAbi([
    'struct Call3 { address target; bool allowFailure; bytes callData; }',
    'struct Result { bool success; bytes returnData; }',
    'function aggregate3(Call3[] calls) payable returns (Result[] returnData)',
  ]);

  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);
  try {
    // (a) Direct transport: missing code at applications rejects verify without failing concurrent helper lookups.
    {
      const counts: Record<string, number> = {};
      let releaseHelpers!: () => void;
      const helperGate = new Promise<void>(resolve => { releaseHelpers = resolve; });
      let correctionsStarted!: () => void;
      const correctionsStartedPromise = new Promise<void>(resolve => { correctionsStarted = resolve; });
      const client = createPublicClient({
        cacheTime: 0,
        transport: custom({
          request: async ({ method, params }) => {
            if (method === 'eth_chainId') return '0x7a69';
            if (method === 'eth_getCode') {
              const [to] = params as [Address];
              return to.toLowerCase() === addresses.applications.toLowerCase() ? '0x' : '0x6000';
            }
            assert.equal(method, 'eth_call');
            const [{ to, data }] = params as [{ to: Address; data: Hex }];
            const abi = abis[to.toLowerCase()];
            const { functionName } = decodeFunctionData({ abi, data });
            counts[functionName] = (counts[functionName] ?? 0) + 1;
            if (functionName === 'CORRECTIONS') {
              correctionsStarted();
              await helperGate;
            } else if (functionName === 'EXECUTION') {
              await helperGate;
            }
            return encodeFunctionResult({ abi, functionName, result: helperValues[functionName] });
          },
        }, { retryCount: 0 }),
      });

      await sdk.withPinnedHelpers(point, async pinned => {
        const verifyTask = sdk.verify(client, pinned);
        await correctionsStartedPromise;
        const correctionsTask = sdk.corrections(client, pinned);
        const executionTask = sdk.execution(client, pinned);
        releaseHelpers();
        const [verifyRes, corrRes, execRes] = await Promise.allSettled([verifyTask, correctionsTask, executionTask]);
        assert.equal(verifyRes.status, 'rejected');
        assert.match(String(verifyRes.reason), /No code at applications/);
        assert.equal(corrRes.status, 'fulfilled');
        assert.equal(corrRes.value.address.toLowerCase(), correctionAddress.toLowerCase());
        assert.equal(execRes.status, 'fulfilled');
        assert.equal(execRes.value.address.toLowerCase(), executionAddress.toLowerCase());
      });
      assert.equal(counts.CORRECTIONS, 1);
      assert.equal(counts.EXECUTION, 1);
    }

    // (b) Multicall3 batched path: missing code at applications isolates concurrent helper lookups identically.
    {
      const mcCounts: Record<string, number> = {};
      let releaseMc!: () => void;
      const mcGate = new Promise<void>(resolve => { releaseMc = resolve; });
      let mcStarted!: () => void;
      const mcStartedPromise = new Promise<void>(resolve => { mcStarted = resolve; });
      const mcSdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress: multicall3Addr });
      const mcClient = createPublicClient({
        cacheTime: 0,
        transport: custom({
          request: async ({ method, params }) => {
            if (method === 'eth_chainId') return '0x7a69';
            if (method === 'eth_getCode') {
              const [to] = params as [Address];
              return to.toLowerCase() === addresses.applications.toLowerCase() ? '0x' : '0x6000';
            }
            assert.equal(method, 'eth_call');
            const [{ to, data }] = params as [{ to: Address; data: Hex }];
            if (to.toLowerCase() === multicall3Addr.toLowerCase()) {
              const decoded = decodeFunctionData({ abi: multicall3Abi, data });
              const results = [];
              for (const call of decoded.args[0]) {
                const innerAbi = abis[call.target.toLowerCase()];
                const { functionName } = decodeFunctionData({ abi: innerAbi, data: call.callData });
                mcCounts[functionName] = (mcCounts[functionName] ?? 0) + 1;
                if (functionName === 'CORRECTIONS') {
                  mcStarted();
                  await mcGate;
                }
                results.push({ success: true, returnData: encodeFunctionResult({ abi: innerAbi, functionName, result: helperValues[functionName] }) });
              }
              return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
            }
            const innerAbi = abis[to.toLowerCase()];
            const { functionName } = decodeFunctionData({ abi: innerAbi, data });
            mcCounts[functionName] = (mcCounts[functionName] ?? 0) + 1;
            return encodeFunctionResult({ abi: innerAbi, functionName, result: helperValues[functionName] });
          },
        }, { retryCount: 0 }),
      });

      await mcSdk.withPinnedHelpers(point, async pinned => {
        const verifyTask = mcSdk.verify(mcClient, pinned);
        await mcStartedPromise;
        const correctionsTask = mcSdk.corrections(mcClient, pinned);
        const executionTask = mcSdk.execution(mcClient, pinned);
        releaseMc();
        const [verifyRes, corrRes, execRes] = await Promise.allSettled([verifyTask, correctionsTask, executionTask]);
        assert.equal(verifyRes.status, 'rejected');
        assert.match(String(verifyRes.reason), /No code at applications/);
        assert.equal(corrRes.status, 'fulfilled');
        assert.equal(corrRes.value.address.toLowerCase(), correctionAddress.toLowerCase());
        assert.equal(execRes.status, 'fulfilled');
        assert.equal(execRes.value.address.toLowerCase(), executionAddress.toLowerCase());
      });
      assert.equal(mcCounts.CORRECTIONS, 1);
      assert.equal(mcCounts.EXECUTION, 1);
    }

    // (c) Failure eviction: when CORRECTIONS itself throws during verify, verify and concurrent corrections reject,
    // and a subsequent sdk.corrections call retries and succeeds.
    {
      const counts: Record<string, number> = {};
      let failCorrections = true;
      let releaseHelpers!: () => void;
      const helperGate = new Promise<void>(resolve => { releaseHelpers = resolve; });
      let correctionsStarted!: () => void;
      const correctionsStartedPromise = new Promise<void>(resolve => { correctionsStarted = resolve; });
      const client = createPublicClient({
        cacheTime: 0,
        transport: custom({
          request: async ({ method, params }) => {
            if (method === 'eth_chainId') return '0x7a69';
            if (method === 'eth_getCode') return '0x6000';
            assert.equal(method, 'eth_call');
            const [{ to, data }] = params as [{ to: Address; data: Hex }];
            const abi = abis[to.toLowerCase()];
            const { functionName } = decodeFunctionData({ abi, data });
            counts[functionName] = (counts[functionName] ?? 0) + 1;
            if (functionName === 'CORRECTIONS') {
              if (failCorrections) {
                correctionsStarted();
                await helperGate;
                throw { code: -32603, message: 'CORRECTIONS RPC unavailable' };
              }
            }
            return encodeFunctionResult({ abi, functionName, result: helperValues[functionName] });
          },
        }, { retryCount: 0 }),
      });

      await sdk.withPinnedHelpers(point, async pinned => {
        const verifyTask = sdk.verify(client, pinned);
        await correctionsStartedPromise;
        const correctionsTask = sdk.corrections(client, pinned);
        releaseHelpers();
        const [verifyRes, corrRes] = await Promise.allSettled([verifyTask, correctionsTask]);
        assert.equal(verifyRes.status, 'rejected');
        assert.match(String(verifyRes.reason), /CORRECTIONS RPC unavailable/);
        assert.equal(corrRes.status, 'rejected');
        assert.match(String(corrRes.reason), /CORRECTIONS RPC unavailable/);

        failCorrections = false;
        const recovered = await sdk.corrections(client, pinned);
        assert.equal(recovered.address.toLowerCase(), correctionAddress.toLowerCase());
      });
      assert.equal(counts.CORRECTIONS, 2);
    }

    await setImmediate();
    assert.equal(unhandled.length, 0, 'expected zero unhandled rejections');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

