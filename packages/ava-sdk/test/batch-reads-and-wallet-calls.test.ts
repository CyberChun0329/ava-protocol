import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import test from 'node:test';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeErrorResult,
  encodeFunctionResult,
  keccak256,
  parseAbi,
  parseAbiParameters,
  toHex,
  zeroHash,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaSdk,
  executionAbi,
  extraCoreErrorsAbi,
  getWalletBatchStatus,
  getWalletCapabilities,
  readContractsCanonical,
  readContractsCanonicalSettled,
  requestsAbi,
  rpcClient,
  sendWalletBatchCalls,
  verifyHistoricalMessageSignature,
  verifyHistoricalTypedDataSignature,
  waitForWalletBatchCalls,
  type CoreAddresses,
  type HistoricalCheckpoint,
} from '../src/index.js';

const ACCOUNT = privateKeyToAccount(generatePrivateKey());
const coreAddresses = Object.fromEntries(
  ['applications', 'identities', 'authority', 'packages', 'disclosure', 'evidence', 'kernel', 'requests', 'challenges']
    .map((name, i) => [name, `0x${(i + 0x20).toString(16).padStart(40, '0')}` as Address]),
) as CoreAddresses;
const CHECKPOINT: HistoricalCheckpoint = {
  blockNumber: 123n,
  blockHash: `0x${'ab'.repeat(32)}`,
  timestamp: 1_700_000_000n,
};
const ERC6492_MAGIC = '6492649264926492649264926492649264926492649264926492649264926492';

test('extraCoreErrorsAbi exposes previously missing Core and Extension custom errors', () => {
  const names = new Set(extraCoreErrorsAbi.map(item => item.name));
  assert.ok(names.has('UnknownApplication'));
  assert.ok(names.has('InvalidRequestPolicyContext'));
  assert.ok(names.has('InvalidDecisionBinding'));
});

test('rpcClient keeps single-object default and accepts opt-in HTTP batching', () => {
  const plain = rpcClient('http://127.0.0.1:8545');
  const batched = rpcClient('http://127.0.0.1:8545', { batch: { batchSize: 16, wait: 5 } });
  assert.ok(plain && batched);
});

test('direct reads preserve the canonical block hash when batching is unavailable', async () => {
  const sampleAbi = parseAbi(['function value() view returns (uint256)']);
  const seenParams: unknown[] = [];
  const fakeClient = {
    request: async (args: { method: string; params?: unknown[] }) => {
      seenParams.push(args);
      if (args.method === 'eth_call') {
        return encodeAbiParameters(parseAbiParameters('uint256'), [42n]);
      }
      throw new Error(`Unexpected method ${args.method}`);
    },
  } as unknown as PublicClient;

  const point = { blockHash: CHECKPOINT.blockHash, requireCanonical: true as const };
  const results = await readContractsCanonical(fakeClient, [
    { address: '0x0000000000000000000000000000000000000001', abi: sampleAbi, functionName: 'value' },
    { address: '0x0000000000000000000000000000000000000002', abi: sampleAbi, functionName: 'value' },
  ], point);

  assert.deepEqual(results, [42n, 42n]);
  assert.equal(seenParams.length, 2);
  for (const call of seenParams as { params: unknown[] }[]) {
    assert.deepEqual(call.params[1], point);
  }
});

const MULTICALL3_ADDRESS = '0xcA11bde05977b3631167028862bE2a173976CA11' as Address;
const EXPLICIT_MULTICALL3_ADDRESS = '0x000000000000000000000000000000000000cA11' as Address;
const AGGREGATE3_ABI = parseAbi([
  'function aggregate3((address target, bool allowFailure, bytes callData)[] calls) view returns ((bool success, bytes returnData)[])',
]);
const VALUE_ABI = parseAbi(['function value() view returns (uint256)']);
const CORE_VERIFY_PROBE_ABI = parseAbi([
  'function APPLICATION_REGISTRY() view returns (address)',
  'function IDENTITY_REGISTRY() view returns (address)',
  'function AUTHORITY_MATRIX() view returns (address)',
  'function RULE_PACKAGE_REGISTRY() view returns (address)',
  'function EVIDENCE_REGISTRY() view returns (address)',
  'function DISCLOSURE_REGISTRY() view returns (address)',
  'function GOVERNANCE_KERNEL() view returns (address)',
  'function CORRECTIONS() view returns (address)',
  'function EXECUTION() view returns (address)',
  'function REQUEST_ALLOCATION() view returns (address)',
]);

function chainWithMulticall(address: Address): Chain {
  return {
    id: 31337,
    name: 'ava-test-multicall',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
    contracts: { multicall3: { address } },
  };
}

test('readContractsCanonicalSettled and AvaSdk.verify fall back transparently when Multicall3 aggregate3 fails', async () => {
  const point = { blockHash: CHECKPOINT.blockHash, requireCanonical: true as const };
  const t1 = '0x0000000000000000000000000000000000000001' as Address;
  const t2 = '0x0000000000000000000000000000000000000002' as Address;
  const correctionsAddr = '0x00000000000000000000000000000000000000a0' as Address;
  const executionAddr = '0x00000000000000000000000000000000000000a1' as Address;
  const coreGetterValues: Record<string, Address> = {
    APPLICATION_REGISTRY: coreAddresses.applications,
    IDENTITY_REGISTRY: coreAddresses.identities,
    AUTHORITY_MATRIX: coreAddresses.authority,
    RULE_PACKAGE_REGISTRY: coreAddresses.packages,
    EVIDENCE_REGISTRY: coreAddresses.evidence,
    DISCLOSURE_REGISTRY: coreAddresses.disclosure,
    GOVERNANCE_KERNEL: coreAddresses.kernel,
    CORRECTIONS: correctionsAddr,
    EXECUTION: executionAddr,
    REQUEST_ALLOCATION: coreAddresses.requests,
  };

  const cases = [
    {
      label: 'chain Multicall3 revert',
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      multicallTarget: MULTICALL3_ADDRESS,
      batchOptions: undefined,
      failAggregate3: () => { throw Object.assign(new Error('execution reverted'), { code: 3 }); },
    },
    {
      label: 'explicit multicallAddress raw RPC/transport error',
      chain: undefined,
      multicallTarget: EXPLICIT_MULTICALL3_ADDRESS,
      batchOptions: { multicallAddress: EXPLICIT_MULTICALL3_ADDRESS },
      failAggregate3: () => { throw new Error('upstream RPC transport error'); },
    },
    {
      label: 'chain Multicall3 missing at historical block (empty 0x)',
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      multicallTarget: MULTICALL3_ADDRESS,
      batchOptions: undefined,
      failAggregate3: () => '0x' as Hex,
    },
  ] as const;

  for (const tc of cases) {
    const ethCallTargets: Address[] = [];
    const client = createPublicClient({
      cacheTime: 0,
      ...(tc.chain ? { chain: tc.chain } : {}),
      transport: custom({
        request: async ({ method, params }) => {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getCode') return '0x6000';
          assert.equal(method, 'eth_call', tc.label);
          const [{ to, data }, block] = params as [{ to: Address; data: Hex }, unknown];
          assert.deepEqual(block, point, tc.label);
          const target = to.toLowerCase() as Address;
          ethCallTargets.push(target);
          if (target === tc.multicallTarget.toLowerCase()) return tc.failAggregate3();
          if (target === t1) return encodeAbiParameters(parseAbiParameters('uint256'), [11n]);
          if (target === t2) return encodeAbiParameters(parseAbiParameters('uint256'), [22n]);
          const decoded = decodeFunctionData({ abi: CORE_VERIFY_PROBE_ABI, data });
          const resolved = coreGetterValues[decoded.functionName];
          assert.ok(resolved, `Unexpected core getter ${decoded.functionName}`);
          return encodeFunctionResult({ abi: CORE_VERIFY_PROBE_ABI, functionName: decoded.functionName, result: resolved });
        },
      }, { retryCount: 0 }),
    });

    const settled = await readContractsCanonicalSettled(client, [
      { address: t1, abi: VALUE_ABI, functionName: 'value' },
      { address: t2, abi: VALUE_ABI, functionName: 'value' },
    ], point, tc.batchOptions);
    assert.deepEqual(settled, [
      { status: 'success', result: 11n },
      { status: 'success', result: 22n },
    ], tc.label);
    assert.deepEqual(ethCallTargets, [tc.multicallTarget.toLowerCase(), t1, t2], tc.label);

    ethCallTargets.length = 0;
    const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses }, tc.batchOptions);
    await sdk.verify(client, point);
    assert.equal(
      ethCallTargets.filter(t => t === tc.multicallTarget.toLowerCase()).length,
      2,
      `${tc.label}: expected 2 aggregate3 attempts (helper discovery + link checks)`,
    );
    // 2 helper discovery fallback reads (CORRECTIONS + EXECUTION) + 12 individual link fallback reads = 14 non-multicall calls.
    assert.equal(
      ethCallTargets.filter(t => t !== tc.multicallTarget.toLowerCase()).length,
      14,
      `${tc.label}: expected fallback individual link reads`,
    );
  }
});

test('readContractsCanonicalSettled does not issue fallback RPCs when Multicall3 succeeds with partial or total sub-call reverts', async () => {
  const point = { blockHash: CHECKPOINT.blockHash, requireCanonical: true as const };
  const t1 = '0x0000000000000000000000000000000000000001' as Address;
  const t2 = '0x0000000000000000000000000000000000000002' as Address;
  const t3 = '0x0000000000000000000000000000000000000003' as Address;
  const encoded42 = encodeAbiParameters(parseAbiParameters('uint256'), [42n]);

  // A subcall revert leaves the successful aggregate response usable without direct RPC reads.
  {
    const targets: Address[] = [];
    const client = createPublicClient({
      cacheTime: 0,
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [{ to }] = params as [{ to: Address; data: Hex }];
          targets.push(to.toLowerCase() as Address);
          assert.equal(to.toLowerCase(), MULTICALL3_ADDRESS.toLowerCase(), 'unexpected fallback eth_call');
          return encodeFunctionResult({
            abi: AGGREGATE3_ABI,
            functionName: 'aggregate3',
            result: [
              { success: true, returnData: encoded42 },
              { success: false, returnData: '0x' },
            ],
          });
        },
      }, { retryCount: 0 }),
    });

    const res = await readContractsCanonicalSettled(client, [
      { address: t1, abi: VALUE_ABI, functionName: 'value' },
      { address: t2, abi: VALUE_ABI, functionName: 'value' },
    ], point);
    assert.deepEqual(targets, [MULTICALL3_ADDRESS.toLowerCase()]);
    assert.deepEqual(res[0], { status: 'success', result: 42n });
    assert.equal(res[1]?.status, 'failure');
    assert.ok(res[1]?.status === 'failure' && res[1].error instanceof Error);
  }

  // Keep each subcall error even when all subcalls revert in a successful aggregate.
  {
    const targets: Address[] = [];
    const client = createPublicClient({
      cacheTime: 0,
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [{ to }] = params as [{ to: Address; data: Hex }];
          targets.push(to.toLowerCase() as Address);
          assert.equal(to.toLowerCase(), MULTICALL3_ADDRESS.toLowerCase(), 'unexpected spurious fallback eth_call');
          return encodeFunctionResult({
            abi: AGGREGATE3_ABI,
            functionName: 'aggregate3',
            result: [
              { success: false, returnData: '0x' },
              { success: false, returnData: '0x' },
              { success: false, returnData: '0x' },
            ],
          });
        },
      }, { retryCount: 0 }),
    });

    const res = await readContractsCanonicalSettled(client, [
      { address: t1, abi: VALUE_ABI, functionName: 'value' },
      { address: t2, abi: VALUE_ABI, functionName: 'value' },
      { address: t3, abi: VALUE_ABI, functionName: 'value' },
    ], point);
    assert.deepEqual(targets, [MULTICALL3_ADDRESS.toLowerCase()]);
    assert.equal(res.length, 3);
    assert.ok(res.every(entry => entry.status === 'failure'));
    const errors = res.map(entry => (entry.status === 'failure' ? entry.error : undefined));
    assert.notEqual(errors[0], errors[1]);
    assert.notEqual(errors[1], errors[2]);
    assert.notEqual(errors[0], errors[2]);
  }
});

test('pinned canonical reads keep one caller for strict fallback and preserve successful settled chunks', async () => {
  const point = { blockHash: CHECKPOINT.blockHash, requireCanonical: true as const };
  const t1 = '0x0000000000000000000000000000000000000001' as Address;
  const t2 = '0x0000000000000000000000000000000000000002' as Address;
  const t3 = '0x0000000000000000000000000000000000000003' as Address;
  const t4 = '0x0000000000000000000000000000000000000004' as Address;
  const valueByTarget: Record<Address, bigint> = { [t1]: 101n, [t2]: 102n, [t3]: 103n, [t4]: 104n };

  // t1 reports a different value for Multicall3 than for a direct caller. t2 reverts inside
  // Multicall3 and the second batch fails as a whole.
  {
    const callerDependentValue = 901n;
    const directTargets: Address[] = [];
    let multicallChunks = 0;
    const client = createPublicClient({
      cacheTime: 0,
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      batch: { multicall: { batchSize: 8 } },
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [{ to, data }, block] = params as [{ to: Address; data: Hex }, unknown];
          assert.deepEqual(block, point);
          const target = to.toLowerCase() as Address;
          if (target === MULTICALL3_ADDRESS.toLowerCase()) {
            multicallChunks += 1;
            const decoded = decodeFunctionData({ abi: AGGREGATE3_ABI, data });
            const calls = decoded.args[0];
            if (calls.some(c => c.target.toLowerCase() === t3)) {
              throw new Error('chunk 2 aggregate3 RPC failure');
            }
            return encodeFunctionResult({
              abi: AGGREGATE3_ABI,
              functionName: 'aggregate3',
              result: calls.map(c => (c.target.toLowerCase() === t2
                ? { success: false, returnData: '0x' as Hex }
                : { success: true, returnData: encodeAbiParameters(parseAbiParameters('uint256'), [callerDependentValue]) })),
            });
          }
          directTargets.push(target);
          return encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[target]!]);
        },
      }, { retryCount: 0 }),
    });

    const res = await readContractsCanonicalSettled(client, [
      { address: t1, abi: VALUE_ABI, functionName: 'value' },
      { address: t2, abi: VALUE_ABI, functionName: 'value' },
      { address: t3, abi: VALUE_ABI, functionName: 'value' },
      { address: t4, abi: VALUE_ABI, functionName: 'value' },
    ], point);
    assert.equal(multicallChunks, 2);
    assert.deepEqual(directTargets, [t3, t4], 'chunk 1 targets must not be re-fetched');
    assert.deepEqual(res[0], { status: 'success', result: callerDependentValue });
    assert.equal(res[1]?.status, 'failure');
    assert.deepEqual(res[2], { status: 'success', result: 103n });
    assert.deepEqual(res[3], { status: 'success', result: 104n });

    // A fixed block alone does not make msg.sender identical across both read paths.
    directTargets.length = 0;
    const calls = [t1, t2, t3, t4].map(address => ({ address, abi: VALUE_ABI, functionName: 'value' }));
    assert.deepEqual(await readContractsCanonical(client, calls, point), [101n, 102n, 103n, 104n]);
    assert.deepEqual(directTargets, [t1, t2, t3, t4]);
  }

  // When only the batch containing t3 fails, distinguish the aggregate failure from a t3 revert.
  {
    const directTargets: Address[] = [];
    let multicallChunks = 0;
    const client = createPublicClient({
      cacheTime: 0,
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      batch: { multicall: { batchSize: 8 } },
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [{ to, data }, block] = params as [{ to: Address; data: Hex }, unknown];
          assert.deepEqual(block, point);
          const target = to.toLowerCase() as Address;
          if (target === MULTICALL3_ADDRESS.toLowerCase()) {
            multicallChunks += 1;
            const decoded = decodeFunctionData({ abi: AGGREGATE3_ABI, data });
            const calls = decoded.args[0];
            if (calls.some(c => c.target.toLowerCase() === t3)) {
              throw Object.assign(new Error('execution reverted'), { code: 3 });
            }
            return encodeFunctionResult({
              abi: AGGREGATE3_ABI,
              functionName: 'aggregate3',
              result: calls.map(c => ({
                success: true,
                returnData: encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[c.target.toLowerCase() as Address]!]),
              })),
            });
          }
          directTargets.push(target);
          return encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[target]!]);
        },
      }, { retryCount: 0 }),
    });

    const res = await readContractsCanonicalSettled(client, [
      { address: t1, abi: VALUE_ABI, functionName: 'value' },
      { address: t2, abi: VALUE_ABI, functionName: 'value' },
      { address: t3, abi: VALUE_ABI, functionName: 'value' },
    ], point);
    assert.equal(multicallChunks, 2);
    assert.deepEqual(directTargets, [t3], 'only failed singleton chunk 2 should fall back');
    assert.deepEqual(res, [
      { status: 'success', result: 101n },
      { status: 'success', result: 102n },
      { status: 'success', result: 103n },
    ]);

    directTargets.length = 0;
    const calls = [t1, t2, t3].map(address => ({ address, abi: VALUE_ABI, functionName: 'value' }));
    assert.deepEqual(await readContractsCanonical(client, calls, point), [101n, 102n, 103n]);
    assert.deepEqual(directTargets, [t1, t2, t3]);
  }
});

test('readContractsCanonical and readContractsCanonicalSettled bypass viem call multicall re-batching on bigint ReadPoint fallback', async () => {
  const blockPoint = 123n;
  const expectedBlockHex = '0x7b';
  const t1 = '0x0000000000000000000000000000000000000001' as Address;
  const t2 = '0x0000000000000000000000000000000000000002' as Address;
  const t3 = '0x0000000000000000000000000000000000000003' as Address;
  const valueByTarget: Record<Address, bigint> = { [t1]: 11n, [t2]: 22n, [t3]: 33n };

  // With automatic multicall enabled, both helpers must bypass it when retrying a failed aggregate with direct reads.
  {
    const ethCallTargets: Address[] = [];
    const client = createPublicClient({
      cacheTime: 0,
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      batch: { multicall: true },
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [txObj, block] = params as [Record<string, unknown> & { to: Address; data: Hex }, unknown];
          assert.equal(block, expectedBlockHex);
          assert.equal('batch' in txObj, false, 'batch: false must not leak into eth_call params');
          const target = txObj.to.toLowerCase() as Address;
          ethCallTargets.push(target);
          if (target === MULTICALL3_ADDRESS.toLowerCase()) {
            throw Object.assign(new Error('execution reverted'), { code: 3 });
          }
          return encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[target]!]);
        },
      }, { retryCount: 0 }),
    });

    const calls = [
      { address: t1, abi: VALUE_ABI, functionName: 'value' },
      { address: t2, abi: VALUE_ABI, functionName: 'value' },
    ] as const;

    const canonical = await readContractsCanonical(client, calls, blockPoint);
    assert.deepEqual(canonical, [11n, 22n]);
    assert.deepEqual(ethCallTargets, [MULTICALL3_ADDRESS.toLowerCase(), t1, t2]);

    ethCallTargets.length = 0;
    const settled = await readContractsCanonicalSettled(client, calls, blockPoint);
    assert.deepEqual(settled, [
      { status: 'success', result: 11n },
      { status: 'success', result: 22n },
    ]);
    assert.deepEqual(ethCallTargets, [MULTICALL3_ADDRESS.toLowerCase(), t1, t2]);
  }

  // If one batch fails, read its target directly and keep the successful batch results.
  {
    const directTargets: Address[] = [];
    let multicallChunks = 0;
    const client = createPublicClient({
      cacheTime: 0,
      chain: chainWithMulticall(MULTICALL3_ADDRESS),
      batch: { multicall: { batchSize: 8 } },
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [txObj, block] = params as [Record<string, unknown> & { to: Address; data: Hex }, unknown];
          assert.equal(block, expectedBlockHex);
          assert.equal('batch' in txObj, false, 'batch: false must not leak into eth_call params');
          const target = txObj.to.toLowerCase() as Address;
          if (target === MULTICALL3_ADDRESS.toLowerCase()) {
            multicallChunks += 1;
            const decoded = decodeFunctionData({ abi: AGGREGATE3_ABI, data: txObj.data });
            const chunk = decoded.args[0];
            if (chunk.some(c => c.target.toLowerCase() === t3)) {
              throw new Error('chunk 2 aggregate3 failure');
            }
            return encodeFunctionResult({
              abi: AGGREGATE3_ABI,
              functionName: 'aggregate3',
              result: chunk.map(c => ({
                success: true,
                returnData: encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[c.target.toLowerCase() as Address]!]),
              })),
            });
          }
          directTargets.push(target);
          return encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[target]!]);
        },
      }, { retryCount: 0 }),
    });

    const settled = await readContractsCanonicalSettled(client, [
      { address: t1, abi: VALUE_ABI, functionName: 'value' },
      { address: t2, abi: VALUE_ABI, functionName: 'value' },
      { address: t3, abi: VALUE_ABI, functionName: 'value' },
    ], blockPoint);
    assert.equal(multicallChunks, 2, 'fallback must not re-enter aggregate3');
    assert.deepEqual(directTargets, [t3]);
    assert.deepEqual(settled, [
      { status: 'success', result: 11n },
      { status: 'success', result: 22n },
      { status: 'success', result: 33n },
    ]);
  }
});

test('verifyHistoricalTypedDataSignature verifies EOA EIP-712 and enforces checkpoint canonicality', async () => {
  const typedData = {
    domain: {
      name: 'AVA Intent',
      version: '1',
      chainId: 31337,
      verifyingContract: '0x0000000000000000000000000000000000000011' as Address,
    },
    types: {
      Approval: [
        { name: 'requestId', type: 'uint256' },
        { name: 'action', type: 'string' },
      ],
    },
    primaryType: 'Approval' as const,
    message: { requestId: 7n, action: 'approve' },
  };
  const signature = await ACCOUNT.signTypedData(typedData);
  let blockChecks = 0;
  let codeChecks = 0;
  const fakeClient = {
    getBlock: async () => {
      blockChecks += 1;
      return { number: CHECKPOINT.blockNumber, hash: CHECKPOINT.blockHash, timestamp: CHECKPOINT.timestamp };
    },
    getCode: async () => {
      codeChecks += 1;
      return '0x';
    },
  } as unknown as PublicClient;

  const valid = await verifyHistoricalTypedDataSignature(fakeClient, {
    account: ACCOUNT.address,
    typedData,
    signature,
    checkpoint: CHECKPOINT,
  });
  assert.equal(valid, true);
  assert.equal(blockChecks, 1);
  assert.equal(codeChecks, 0);

  const tampered = await verifyHistoricalTypedDataSignature(fakeClient, {
    account: ACCOUNT.address,
    typedData: { ...typedData, message: { requestId: 8n, action: 'approve' } },
    signature,
    checkpoint: CHECKPOINT,
  });
  assert.equal(tampered, false);
  assert.equal(blockChecks, 3);
  assert.equal(codeChecks, 1);
});

test('counterfactual ERC-6492 verification pins eth_call to the canonical block hash', async () => {
  const wrappedSig = `0x${'12'.repeat(64)}${ERC6492_MAGIC}` as Hex;
  const calls: { method: string; params?: unknown[] }[] = [];
  const fakeClient = {
    getBlock: async () => ({ number: CHECKPOINT.blockNumber, hash: CHECKPOINT.blockHash, timestamp: CHECKPOINT.timestamp }),
    getCode: async () => '0x',
    request: async (args: { method: string; params?: unknown[] }) => {
      calls.push(args);
      return '0x01';
    },
  } as unknown as PublicClient;

  // Disabled by default -> counterfactual 6492 signature returns false without firing eth_call.
  assert.equal(await verifyHistoricalMessageSignature(fakeClient, {
    account: ACCOUNT.address,
    message: 'hello counterfactual',
    signature: wrappedSig,
    checkpoint: CHECKPOINT,
  }), false);
  assert.equal(calls.length, 0);

  // With deployless multicall enabled, the simulated call uses the requested canonical block hash.
  assert.equal(await verifyHistoricalMessageSignature(fakeClient, {
    account: ACCOUNT.address,
    message: 'hello counterfactual',
    signature: wrappedSig,
    checkpoint: CHECKPOINT,
    allowCounterfactualErc6492: true,
  }), true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, 'eth_call');
  assert.deepEqual(calls[0].params?.[1], { blockHash: CHECKPOINT.blockHash, requireCanonical: true });

  // Raw JSON-RPC execution revert (code 3) inside ERC-6492 validator returns false (not 'read_unavailable').
  const revertingClient = {
    getBlock: async () => ({ number: CHECKPOINT.blockNumber, hash: CHECKPOINT.blockHash, timestamp: CHECKPOINT.timestamp }),
    getCode: async () => '0x',
    request: async () => { throw Object.assign(new Error('execution reverted'), { code: 3 }); },
  } as unknown as PublicClient;
  assert.equal(await verifyHistoricalMessageSignature(revertingClient, {
    account: ACCOUNT.address,
    message: 'hello counterfactual',
    signature: wrappedSig,
    checkpoint: CHECKPOINT,
    allowCounterfactualErc6492: true,
  }), false);
});

test('EIP-5792 sendWalletBatchCalls and waitForWalletBatchCalls validate payloads and poll status', async () => {
  const requests: { method: string; params?: readonly unknown[] }[] = [];
  let statusPolls = 0;
  const wallet = {
    request: async (args: { method: string; params?: readonly unknown[] }) => {
      requests.push(args);
      if (args.method === 'wallet_sendCalls') return { id: 'batch-001' };
      if (args.method === 'wallet_getCallsStatus') {
        statusPolls += 1;
        if (statusPolls === 1) return { status: 100, receipts: [] };
        return {
          status: 200,
          atomic: true,
          receipts: [{
            transactionHash: keccak256(toHex('tx1')),
            blockHash: CHECKPOINT.blockHash,
            blockNumber: '0x7b',
            status: '0x1',
          }],
        };
      }
      throw new Error(`Unexpected ${args.method}`);
    },
  };

  const sent = await sendWalletBatchCalls(wallet, [
    { to: '0x0000000000000000000000000000000000000001', data: '0x1234' },
    { to: '0x0000000000000000000000000000000000000002', data: '0x5678', value: 10n },
  ], { chainId: 84532, from: ACCOUNT.address, atomicRequired: true });
  assert.equal(sent.id, 'batch-001');

  const finalStatus = await waitForWalletBatchCalls(wallet, sent.id, { pollIntervalMs: 5, timeoutMs: 2_000 });
  assert.equal(finalStatus.status, 'confirmed');
  assert.equal(finalStatus.atomic, true);
  assert.equal(finalStatus.receipts.length, 1);
  assert.equal(statusPolls, 2);

  await assert.rejects(() => sendWalletBatchCalls(wallet, [], { chainId: 84532 }), /At least one call/);
  // Reject odd-length calldata hex.
  await assert.rejects(() => sendWalletBatchCalls(wallet, [
    { to: '0x0000000000000000000000000000000000000001', data: '0x123' as Hex },
  ], { chainId: 84532 }), /Invalid batch call target or calldata/);
});

test('EIP-5792 v2 status checks validate supplied IDs and require successful receipts for confirmation', async () => {
  const okReceipt = {
    transactionHash: keccak256(toHex('tx-ok')),
    blockHash: CHECKPOINT.blockHash,
    blockNumber: '0x7b',
    status: '0x1',
  };
  const revertedReceipt = {
    transactionHash: keccak256(toHex('tx-revert')),
    blockHash: CHECKPOINT.blockHash,
    blockNumber: '0x7b',
    status: '0x0',
  };

  // Extensible numeric status ranges: 1xx pending, 2xx confirmed, 4xx offchain, 5xx reverted, 6xx partial_revert.
  for (const [code, expectedStatus, expectedFailureKind, receipts] of [
    [100, 'pending', undefined, []],
    [199, 'pending', undefined, []],
    [200, 'confirmed', undefined, [okReceipt]],
    [299, 'confirmed', undefined, [okReceipt]],
    [400, 'failed', 'offchain', []],
    [499, 'failed', 'offchain', []],
    [500, 'failed', 'reverted', [revertedReceipt]],
    [599, 'failed', 'reverted', []],
    [600, 'failed', 'partial_revert', [okReceipt, revertedReceipt]],
    [699, 'failed', 'partial_revert', []],
  ] as const) {
    const res = await getWalletBatchStatus(
      {
        request: async () => ({
          id: 'batch-v2',
          chainId: '0x14A34',
          status: code,
          receipts,
        }),
      },
      'batch-v2',
      { expectedChainId: 84532 },
    );
    assert.equal(res.status, expectedStatus, `status ${code}`);
    assert.equal(res.rawStatus, code, `rawStatus ${code}`);
    assert.equal(res.failureKind, expectedFailureKind, `failureKind ${code}`);
  }

  // Reject non-integers, 300..399, < 100, >= 700.
  for (const invalidStatus of [0, 99, -1, 200.5, Number.NaN, Number.POSITIVE_INFINITY, 300, 350, 399, 700, 999]) {
    await assert.rejects(
      () => getWalletBatchStatus(
        { request: async () => ({ status: invalidStatus, receipts: [okReceipt] }) },
        'batch-bad',
      ),
      /Unrecognised wallet_getCallsStatus status/,
      `invalid status ${String(invalidStatus)}`,
    );
  }

  // A confirmed batch needs a nonempty set of successful receipts.
  await assert.rejects(
    () => getWalletBatchStatus(
      { request: async () => ({ id: 'batch-empty', status: 200, receipts: [] }) },
      'batch-empty',
    ),
    /at least one receipt/,
  );
  await assert.rejects(
    () => getWalletBatchStatus(
      { request: async () => ({ id: 'batch-reverted', status: 201, receipts: [okReceipt, revertedReceipt] }) },
      'batch-reverted',
    ),
    /reverted receipt/,
  );

  // Check batch and chain IDs when supplied. Wallets that omit both fields remain supported.
  await assert.rejects(
    () => getWalletBatchStatus(
      { request: async () => ({ id: 'wrong-id', status: 200, receipts: [okReceipt] }) },
      'expected-id',
    ),
    /batch ID mismatch/,
  );
  await assert.rejects(
    () => waitForWalletBatchCalls(
      { request: async () => ({ id: 'batch-chain', chainId: '0x1', status: 200, receipts: [okReceipt] }) },
      'batch-chain',
      { expectedChainId: 84532, pollIntervalMs: 5, timeoutMs: 500 },
    ),
    /chain ID mismatch/,
  );
  await assert.rejects(
    () => getWalletBatchStatus(
      { request: async () => ({ id: 'batch-chain', chainId: 'not-hex', status: 200, receipts: [okReceipt] }) },
      'batch-chain',
      { expectedChainId: 84532 },
    ),
    /chain ID mismatch/,
  );
  const v1Compat = await waitForWalletBatchCalls(
    { request: async () => ({ status: 'CONFIRMED', receipts: [okReceipt] }) },
    'v1-batch',
    { expectedChainId: 84532, pollIntervalMs: 5, timeoutMs: 500 },
  );
  assert.equal(v1Compat.status, 'confirmed');
  assert.equal(v1Compat.id, 'v1-batch');

  // getWalletBatchStatus and waitForWalletBatchCalls snapshot expectedChainId before wallet RPC yields.
  const singleOpts = { expectedChainId: 84532 };
  await assert.rejects(
    () => getWalletBatchStatus(
      {
        request: async () => {
          singleOpts.expectedChainId = 1;
          return { id: 'batch-single', chainId: '0x1', status: 200, receipts: [okReceipt] };
        },
      },
      'batch-single',
      singleOpts,
    ),
    /chain ID mismatch/,
  );

  let pollCount = 0;
  const mutableOpts = { expectedChainId: 84532, pollIntervalMs: 5, timeoutMs: 500 };
  await assert.rejects(
    () => waitForWalletBatchCalls(
      {
        request: async () => {
          pollCount += 1;
          if (pollCount === 1) {
            mutableOpts.expectedChainId = 1;
            return { id: 'batch-snap', chainId: '0x14a34', status: 100, receipts: [] };
          }
          return { id: 'batch-snap', chainId: '0x1', status: 200, receipts: [okReceipt] };
        },
      },
      'batch-snap',
      mutableOpts,
    ),
    /chain ID mismatch/,
  );

  // Reject pollIntervalMs and timeoutMs above the 32-bit signed timer limit before issuing any wallet RPC.
  let overflowCalls = 0;
  const overflowWallet = {
    request: async () => {
      overflowCalls += 1;
      return { status: 'CONFIRMED', receipts: [okReceipt] };
    },
  };
  await assert.rejects(
    () => waitForWalletBatchCalls(overflowWallet, 'overflow-poll', { pollIntervalMs: 2_147_483_648 }),
    RangeError,
  );
  await assert.rejects(
    () => waitForWalletBatchCalls(overflowWallet, 'overflow-timeout', { timeoutMs: 2_147_483_648 }),
    RangeError,
  );
  assert.equal(overflowCalls, 0);

  // sendWalletBatchCalls preserves optional capabilities returned by wallet_sendCalls and strips prototype keys.
  const sentWithCaps = await sendWalletBatchCalls(
    {
      request: async () => JSON.parse(
        '{"id":"batch-caps","capabilities":{"paymasterService":{"supported":true},"__proto__":{"polluted":true}}}',
      ),
    },
    [{ to: '0x0000000000000000000000000000000000000001', data: '0x1234' }],
    { chainId: 84532 },
  );
  assert.equal(sentWithCaps.id, 'batch-caps');
  assert.deepEqual(sentWithCaps.capabilities, { paymasterService: { supported: true } });
  assert.equal(({} as Record<string, unknown>).polluted, undefined);

  // getWalletCapabilities: fallback to 1-arg [account] ONLY on JSON-RPC -32602; prototype-safe merge of '0x0' under chainId.
  const capCalls: (readonly unknown[])[] = [];
  const capsMerged = await getWalletCapabilities(
    {
      request: async ({ params }) => {
        capCalls.push(params ?? []);
        if ((params?.length ?? 0) === 2) {
          throw Object.assign(new Error('Invalid params'), { code: -32602 });
        }
        return JSON.parse(
          '{"0x0":{"atomic":{"status":"ready"},"auxiliaryFunds":{"supported":true},"__proto__":{"pollutedGlobal":true},"constructor":{"bad":1}},'
          + '"0x14a34":{"atomic":{"status":"supported"},"paymasterService":{"supported":true},"prototype":{"bad":2}}}',
        );
      },
    },
    ACCOUNT.address,
    84532,
  );
  assert.equal(capCalls.length, 2);
  assert.deepEqual(capCalls[0], [ACCOUNT.address, ['0x14a34']]);
  assert.deepEqual(capCalls[1], [ACCOUNT.address]);
  assert.deepEqual(capsMerged, {
    atomic: { status: 'supported' },
    auxiliaryFunds: { supported: true },
    paymasterService: { supported: true },
  });
  assert.equal(({} as Record<string, unknown>).pollutedGlobal, undefined);
  assert.equal(Object.hasOwn(capsMerged, '__proto__'), false);
  assert.equal(Object.hasOwn(capsMerged, 'constructor'), false);
  assert.equal(Object.hasOwn(capsMerged, 'prototype'), false);

  // Propagate user rejection and transport errors without retrying with legacy parameters.
  for (const err of [
    Object.assign(new Error('User rejected'), { code: 4001 }),
    new Error('Network transport failed'),
  ]) {
    let calls = 0;
    await assert.rejects(
      () => getWalletCapabilities(
        {
          request: async () => {
            calls += 1;
            throw err;
          },
        },
        ACCOUNT.address,
        84532,
      ),
      thrown => thrown === err,
    );
    assert.equal(calls, 1, 'must not retry 1-arg fallback on non--32602 errors');
  }
});

test('concurrent requests share EXECUTION reads, isolate request errors and retry failed lookups', async () => {
  const point = { blockHash: CHECKPOINT.blockHash, requireCanonical: true as const };
  const executionAddr = '0x00000000000000000000000000000000000000b1' as Address;
  const makeRequest = (id: bigint) => ({
    id,
    input: {
      recognisedStateId: 8n, executor: coreAddresses.authority, responseClass: zeroHash,
      parametersHash: CHECKPOINT.blockHash, burdenHash: zeroHash, validUntil: 999n,
    },
    recognisedStateTransitionId: 12n, supersedesRequestId: 0n, appId: zeroHash,
    workflowKey: zeroHash, packageId: 2n, subjectId: zeroHash, evidenceReceiptId: 6n,
    creator: coreAddresses.identities, creatorRoleKey: zeroHash, creatorAuthorityId: zeroHash,
    allocator: coreAddresses.packages, allocatorRoleKey: zeroHash, allocatorAuthorityId: zeroHash,
    triggeredBy: coreAddresses.evidence, cancelled: false, consumed: false, completed: false,
    effectHash: zeroHash, createdAt: 1n, approvedAt: 2n, consumedAt: 0n, completedAt: 0n,
  });

  let executionCalls = 0;
  let failExecution = false;
  const client = createPublicClient({
    cacheTime: 0,
    chain: chainWithMulticall(MULTICALL3_ADDRESS),
    transport: custom({
      request: async ({ method, params }) => {
        assert.equal(method, 'eth_call');
        const [{ to, data }, block] = params as [{ to: Address; data: Hex }, unknown];
        assert.deepEqual(block, point);
        assert.equal(to.toLowerCase(), MULTICALL3_ADDRESS.toLowerCase(), 'all reads should batch via Multicall3');
        const decoded = decodeFunctionData({ abi: AGGREGATE3_ABI, data });
        const subCalls = decoded.args[0];
        await setImmediate();
        const results = subCalls.map(sub => {
          const target = sub.target.toLowerCase() as Address;
          if (target === coreAddresses.requests.toLowerCase()) {
            const fn = decodeFunctionData({ abi: requestsAbi, data: sub.callData });
            if (fn.functionName === 'EXECUTION') {
              executionCalls += 1;
              if (failExecution) return { success: false, returnData: '0x' as Hex };
              return {
                success: true,
                returnData: encodeFunctionResult({ abi: requestsAbi, functionName: 'EXECUTION', result: executionAddr }),
              };
            }
            if (fn.functionName === 'getRequest') {
              const reqId = fn.args[0];
              if (reqId === 999n) {
                return {
                  success: false,
                  returnData: encodeErrorResult({ abi: requestsAbi, errorName: 'UnknownReference', args: [reqId] }),
                };
              }
              return {
                success: true,
                returnData: encodeFunctionResult({ abi: requestsAbi, functionName: 'getRequest', result: makeRequest(reqId) }),
              };
            }
            if (fn.functionName === 'lastResolutionIdByRequest') {
              return {
                success: true,
                returnData: encodeFunctionResult({ abi: requestsAbi, functionName: 'lastResolutionIdByRequest', result: 0n }),
              };
            }
          }
          if (target === executionAddr.toLowerCase()) {
            const fn = decodeFunctionData({ abi: executionAbi, data: sub.callData });
            if (fn.functionName === 'isSplit') {
              return {
                success: true,
                returnData: encodeFunctionResult({ abi: executionAbi, functionName: 'isSplit', result: false }),
              };
            }
            if (fn.functionName === 'getDeclaration') {
              return { success: false, returnData: '0x' as Hex };
            }
          }
          throw new Error(`Unexpected aggregate3 sub-call to ${sub.target}`);
        });
        return encodeFunctionResult({ abi: AGGREGATE3_ABI, functionName: 'aggregate3', result: results });
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);
  try {
    // (a) Concurrent valid sdk.request() calls under a pinned scope discover EXECUTION() once via Multicall3.
    executionCalls = 0;
    const [r1, r2, r3] = await sdk.withPinnedHelpers(point, pinned =>
      Promise.all([sdk.request(client, 1n, pinned), sdk.request(client, 2n, pinned), sdk.request(client, 3n, pinned)]));
    assert.deepEqual([r1.record.id, r2.record.id, r3.record.id], [1n, 2n, 3n]);
    assert.equal(executionCalls, 1, 'concurrent Multicall3 requests must share one EXECUTION() lookup');

    // A missing request leaves concurrent valid request and execution lookups unaffected.
    executionCalls = 0;
    await sdk.withPinnedHelpers(point, async pinned => {
      const badReq = sdk.request(client, 999n, pinned);
      const goodReq = sdk.request(client, 1n, pinned);
      await Promise.resolve();
      const exec = sdk.execution(client, pinned);
      const [badRes, goodRes, execRes] = await Promise.allSettled([badReq, goodReq, exec]);
      if (badRes.status !== 'rejected') assert.fail('expected badReq to reject');
      assert.match(String(badRes.reason), /UnknownReference/);
      if (goodRes.status !== 'fulfilled') assert.fail('expected goodReq to fulfill');
      assert.equal(goodRes.value.record.id, 1n);
      if (execRes.status !== 'fulfilled') assert.fail('expected exec to fulfill');
      assert.equal(execRes.value.address.toLowerCase(), executionAddr.toLowerCase());
    });
    assert.equal(executionCalls, 1, 'isolated getRequest revert must still share the single successful EXECUTION()');

    // A failed execution-helper lookup can be retried in the same operation without an unhandled rejection.
    executionCalls = 0;
    failExecution = true;
    await sdk.withPinnedHelpers(point, async pinned => {
      await assert.rejects(() => sdk.request(client, 1n, pinned));
      assert.equal(executionCalls, 1);
      failExecution = false;
      const retried = await sdk.request(client, 1n, pinned);
      assert.equal(retried.record.id, 1n);
      assert.equal(executionCalls, 2, 'evicted EXECUTION() failure must retry on next call');
      const reused = await sdk.execution(client, pinned);
      assert.equal(reused.address.toLowerCase(), executionAddr.toLowerCase());
      assert.equal(executionCalls, 2, 'successful retry must populate the pinned scope');
    });
    await setImmediate();
    assert.equal(unhandled.length, 0, 'expected zero unhandled rejections');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('AvaSdk.request waits for direct request and execution reads before reporting a failure', async () => {
  const point = { blockHash: CHECKPOINT.blockHash, requireCanonical: true as const };
  const sdk = new AvaSdk({ chainId: 31337, addresses: coreAddresses });
  for (const slow of ['getRequest', 'EXECUTION']) {
    const finished: string[] = [];
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ params }) => {
          const [{ data }, block] = params as [{ data: Hex }, unknown];
          assert.deepEqual(block, point);
          const { functionName } = decodeFunctionData({ abi: requestsAbi, data });
          if (functionName === slow) await setImmediate();
          finished.push(functionName);
          if (functionName === 'lastResolutionIdByRequest') return zeroHash;
          throw new Error(`${functionName} unavailable`);
        },
      }, { retryCount: 0 }),
    });
    await assert.rejects(() => sdk.request(client, 1n, point), /getRequest unavailable/);
    assert.deepEqual(finished.sort(), ['EXECUTION', 'getRequest', 'lastResolutionIdByRequest']);
  }
});

test('readContractsCanonical drains all sibling direct eth_call RPCs before rejecting in non-Multicall3 mode', async () => {
  const point = { blockHash: CHECKPOINT.blockHash, requireCanonical: true as const };
  const t1 = '0x0000000000000000000000000000000000000001' as Address;
  const t2 = '0x0000000000000000000000000000000000000002' as Address;

  // Case 1: call 0 fails fast while call 1 is slow -> call 1 finishes before readContractsCanonical rejects.
  {
    let inFlightRpcCount = 0;
    let slowFinished = false;
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [{ to }] = params as [{ to: Address; data: Hex }];
          inFlightRpcCount += 1;
          try {
            if (to.toLowerCase() === t1) {
              await delay(2);
              throw new Error('call0_fast_rpc_failure');
            }
            await delay(25);
            slowFinished = true;
            return encodeAbiParameters(parseAbiParameters('uint256'), [22n]);
          } finally {
            inFlightRpcCount -= 1;
          }
        },
      }, { retryCount: 0 }),
    });

    await assert.rejects(
      () => readContractsCanonical(client, [
        { address: t1, abi: VALUE_ABI, functionName: 'value' },
        { address: t2, abi: VALUE_ABI, functionName: 'value' },
      ], point),
      /call0_fast_rpc_failure/,
    );
    assert.equal(inFlightRpcCount, 0, 'inFlightRpcCount must be 0 when readContractsCanonical rejects');
    assert.equal(slowFinished, true, 'slower sibling readSingle must complete before rejection');
  }

  // Case 2: call 1 fails fast while call 0 fails slower -> drains both and throws call 0's error (call-order precedence).
  {
    let inFlightRpcCount = 0;
    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method, params }) => {
          assert.equal(method, 'eth_call');
          const [{ to }] = params as [{ to: Address; data: Hex }];
          inFlightRpcCount += 1;
          try {
            if (to.toLowerCase() === t1) {
              await delay(25);
              throw new Error('call0_ordered_failure');
            }
            await delay(2);
            throw new Error('call1_fast_failure');
          } finally {
            inFlightRpcCount -= 1;
          }
        },
      }, { retryCount: 0 }),
    });

    await assert.rejects(
      () => readContractsCanonical(client, [
        { address: t1, abi: VALUE_ABI, functionName: 'value' },
        { address: t2, abi: VALUE_ABI, functionName: 'value' },
      ], point),
      /call0_ordered_failure/,
    );
    assert.equal(inFlightRpcCount, 0, 'inFlightRpcCount must be 0 when both calls fail');
  }
});

test('wallet-batch hex quantity checks reject oversized hex strings before BigInt parsing while accepting 32-byte padded hex', async () => {
  const paddedChain = `0x${(84532).toString(16).padStart(64, '0')}`;
  const paddedStatus = `0x${'0'.repeat(63)}1`;
  const paddedBlock = `0x${'0'.repeat(62)}10`;
  const receipt = {
    transactionHash: CHECKPOINT.blockHash,
    blockHash: CHECKPOINT.blockHash,
    blockNumber: paddedBlock,
    status: paddedStatus,
  };
  const okStatus = await getWalletBatchStatus(
    { request: async () => ({ id: 'b1', chainId: paddedChain, status: 200, receipts: [receipt] }) },
    'b1',
    { expectedChainId: 84532 },
  );
  assert.equal(okStatus.status, 'confirmed');

  const giantHex = `0x${'0'.repeat(200_000)}1`;
  const giantChain = `0x${'f'.repeat(200_000)}`;
  const t0 = performance.now();
  await assert.rejects(
    () => getWalletBatchStatus(
      { request: async () => ({ id: 'b1', chainId: giantChain, status: 200, receipts: [receipt] }) },
      'b1',
      { expectedChainId: 84532 },
    ),
    /chain ID mismatch/,
  );
  await assert.rejects(
    () => getWalletBatchStatus(
      { request: async () => ({ id: 'b1', status: 200, receipts: [{ ...receipt, status: giantHex }] }) },
      'b1',
    ),
    /Invalid receipt/,
  );
  await assert.rejects(
    () => getWalletBatchStatus(
      { request: async () => ({ id: 'b1', status: 200, receipts: [{ ...receipt, blockNumber: giantHex }] }) },
      'b1',
    ),
    /Invalid receipt/,
  );
  const caps = await getWalletCapabilities(
    {
      request: async () => ({
        [giantChain]: { atomic: { status: 'supported' } },
        [paddedChain]: { paymasterService: { supported: true } },
      }),
    },
    ACCOUNT.address,
    84532,
  );
  assert.deepEqual(caps, { paymasterService: { supported: true } });
  assert.ok(performance.now() - t0 < 250, 'oversized hex quantities must be rejected fast');
});

test('readContractsCanonical skips chain Multicall3 before blockCreated while honoring explicit multicallAddress', async () => {
  const t1 = '0x0000000000000000000000000000000000000001' as Address;
  const t2 = '0x0000000000000000000000000000000000000002' as Address;
  const valueByTarget: Record<Address, bigint> = { [t1]: 11n, [t2]: 22n };
  const chain: Chain = {
    id: 31337,
    name: 'ava-test-multicall-created',
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
    contracts: { multicall3: { address: MULTICALL3_ADDRESS, blockCreated: 100 } },
  };
  const ethCallTargets: Address[] = [];
  const client = createPublicClient({
    cacheTime: 0,
    chain,
    transport: custom({
      request: async ({ method, params }) => {
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const target = to.toLowerCase() as Address;
        ethCallTargets.push(target);
        if (target === MULTICALL3_ADDRESS.toLowerCase() || target === EXPLICIT_MULTICALL3_ADDRESS.toLowerCase()) {
          const decoded = decodeFunctionData({ abi: AGGREGATE3_ABI, data });
          return encodeFunctionResult({
            abi: AGGREGATE3_ABI,
            functionName: 'aggregate3',
            result: decoded.args[0].map(c => ({
              success: true,
              returnData: encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[c.target.toLowerCase() as Address]!]),
            })),
          });
        }
        return encodeAbiParameters(parseAbiParameters('uint256'), [valueByTarget[target]!]);
      },
    }, { retryCount: 0 }),
  });
  const calls = [
    { address: t1, abi: VALUE_ABI, functionName: 'value' },
    { address: t2, abi: VALUE_ABI, functionName: 'value' },
  ] as const;

  assert.deepEqual(await readContractsCanonical(client, calls, 99n), [11n, 22n]);
  assert.deepEqual(ethCallTargets, [t1, t2]);

  ethCallTargets.length = 0;
  assert.deepEqual(await readContractsCanonicalSettled(client, calls, 99n), [
    { status: 'success', result: 11n },
    { status: 'success', result: 22n },
  ]);
  assert.deepEqual(ethCallTargets, [t1, t2]);

  ethCallTargets.length = 0;
  assert.deepEqual(await readContractsCanonical(client, calls, 100n), [11n, 22n]);
  assert.deepEqual(ethCallTargets, [MULTICALL3_ADDRESS.toLowerCase()]);

  ethCallTargets.length = 0;
  assert.deepEqual(await readContractsCanonical(client, calls, 99n, { multicallAddress: EXPLICIT_MULTICALL3_ADDRESS }), [11n, 22n]);
  assert.deepEqual(ethCallTargets, [EXPLICIT_MULTICALL3_ADDRESS.toLowerCase()]);
});

test('waitForWalletBatchCalls timeout keeps the event loop alive with a stalled request in an isolated process', async () => {
  const sdkEntry = new URL('../src/index.ts', import.meta.url).href;
  const script = [
    `import { waitForWalletBatchCalls } from ${JSON.stringify(sdkEntry)};`,
    'const wallet = { request: () => new Promise(() => {}) };',
    'try {',
    "  await waitForWalletBatchCalls(wallet, 'batch-1', { timeoutMs: 90 });",
    "  console.log('resolved unexpectedly');",
    '  process.exitCode = 1;',
    '} catch (error) {',
    "  console.log(`caught: ${error instanceof Error ? error.message : String(error)}`);",
    '}',
  ].join('\n');
  const result = await new Promise<{ status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', script], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    child.once('error', reject);
    child.once('close', (status, signal) => resolve({ status, signal, stdout, stderr }));
  });
  assert.equal(result.signal, null, `unexpected signal ${result.signal}: ${result.stderr}`);
  assert.equal(result.status, 0, `expected exit 0, got ${result.status}; stdout=${result.stdout}; stderr=${result.stderr}`);
  assert.match(result.stdout, /Timed out waiting for EIP-5792 batch confirmation/);
});
