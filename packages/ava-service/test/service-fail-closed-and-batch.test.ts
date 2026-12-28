import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { test } from 'node:test';
import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeErrorResult,
  encodeEventTopics,
  encodeFunctionResult,
  keccak256,
  multicall3Abi,
  toHex,
  zeroHash,
  type Abi,
  type Address,
  type Hex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaExtensions,
  AvaReadError,
  AvaSdk,
  OffchainReceiptKind,
  avaAbis,
  avaExtensionAbis,
  correctionsAbi,
  executionAbi,
  explainDependenciesAbi,
  offchainAnchorAbi,
  requestsAbi,
  signOffchainReceipt,
  type CoreAddresses,
  type OffchainReceipt,
} from '@ava-protocol/sdk';
import { resolveSettledSupports } from '../src/batch-readers.ts';
import { resolveIndexedStateHistory } from '../src/explain-route.ts';
import { AvaOffchainStore, OffchainReceiptValidationError } from '../src/offchain-store.ts';
import { AvaQuery, QueryFilterError } from '../src/query.ts';
import { buildAvaService } from '../src/server.ts';
import { defaultResult } from './_abi-defaults.ts';

const TOKEN = 'fail-closed-batch-regression-token-32-chars';
const SIGNER = privateKeyToAccount(generatePrivateKey());
const GENESIS = `0x${'11'.repeat(32)}` as Hex;
const BLOCK1 = `0x${'22'.repeat(32)}` as Hex;
const BLOCK2 = `0x${'33'.repeat(32)}` as Hex;
const ZERO_BLOOM = `0x${'00'.repeat(256)}` as Hex;
const APP_ID = keccak256(toHex('fail-closed-batch.app.v1'));
const WORKFLOW_KEY = keccak256(toHex('fail-closed-batch.wf.v1'));
const AUTH_ID = keccak256(toHex('fail-closed-batch.auth.v1'));
const ROLE_KEY = keccak256(toHex('fail-closed-batch.role.v1'));
const ACTION_KEY = keccak256(toHex('fail-closed-batch.action.v1'));

const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;

function makeDeployment() {
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, addr(i + 1)]),
  ) as CoreAddresses;
  const corrections = addr(90);
  const execution = addr(91);
  const dependencies = addr(92);
  const delegation = addr(93);
  const offchainAnchor = addr(95);
  const multicall3 = addr(99);
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: corrections,
    EXECUTION: execution,
    DEPENDENCIES: dependencies,
  };
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(
      Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]]),
    ),
    [corrections.toLowerCase()]: correctionsAbi,
    [execution.toLowerCase()]: executionAbi,
    [dependencies.toLowerCase()]: explainDependenciesAbi,
    [delegation.toLowerCase()]: avaExtensionAbis.delegation,
    [offchainAnchor.toLowerCase()]: offchainAnchorAbi,
  };
  return { addresses, corrections, execution, dependencies, delegation, offchainAnchor, multicall3, links, abis };
}

function rpcBlock(num: bigint, hash: Hex, parentHash: Hex, timestamp = 1_700_000_000n) {
  return {
    number: toHex(num),
    hash,
    parentHash,
    timestamp: toHex(timestamp),
    logsBloom: ZERO_BLOOM,
    transactions: [],
  };
}

function makeEmptyRevertError(): Error {
  const revert = new ContractFunctionRevertedError({
    abi: requestsAbi,
    functionName: 'validateCurrentSupport',
  });
  return new BaseError('Execution reverted without data', { cause: revert });
}

test('GET /v1/delegation/mandates/:id fails closed with 503 on confirmation RPC outage and uses batch:false on direct fallback', async t => {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const dir = await mkdtemp(resolve(parent, 'mandate-fail-closed-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeDeployment();
  let mode: 'revert-outage' | 'revert-confirmed' | 'undecoded-revert-fallback' = 'revert-outage';
  let directMandateCalls = 0;
  let multicallCalls = 0;

  const unknownRefData = encodeErrorResult({
    abi: avaExtensionAbis.delegation,
    errorName: 'UnknownReference',
    args: [1n],
  });

  const handleCall = (to: Address, data: Hex, isMulticallSubcall: boolean): { ok: true; data: Hex } | { ok: false; data: Hex; code?: number } => {
    const abi = dep.abis[to.toLowerCase()];
    assert.ok(abi, `unexpected contract ${to}`);
    const { functionName } = decodeFunctionData({ abi, data });
    if (to.toLowerCase() === dep.delegation.toLowerCase() && functionName === 'getMandate') {
      if (!isMulticallSubcall) directMandateCalls += 1;
      if (mode === 'revert-outage' || mode === 'revert-confirmed') {
        return { ok: false, data: unknownRefData };
      }
      if (directMandateCalls === 1) {
        // Return a non-code-3 undecoded revert so resolveSettledRead triggers its direct fallback.
        return { ok: false, data: '0x', code: -32603 };
      }
      const base = defaultResult(abi, 'getMandate') as Record<string, unknown>;
      return {
        ok: true,
        data: encodeFunctionResult({
          abi,
          functionName: 'getMandate',
          result: { ...base, id: 1n, principalAccount: SIGNER.address },
        }),
      };
    }
    if (to.toLowerCase() === dep.delegation.toLowerCase() && functionName === 'isMandateActive') {
      if (mode === 'revert-outage' || mode === 'revert-confirmed') {
        return { ok: false, data: unknownRefData };
      }
      return {
        ok: true,
        data: encodeFunctionResult({ abi, functionName: 'isMandateActive', result: true }),
      };
    }
    if (to.toLowerCase() === dep.delegation.toLowerCase() && functionName === 'principalEpoch') {
      return {
        ok: true,
        data: encodeFunctionResult({ abi, functionName: 'principalEpoch', result: 3n }),
      };
    }
    if (functionName in dep.links) {
      return { ok: true, data: encodeFunctionResult({ abi, functionName, result: dep.links[functionName] }) };
    }
    const base = defaultResult(abi, functionName);
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: base }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    batch: { multicall: { batchSize: 1024, wait: 10 } },
    chain: {
      id: 31337,
      name: 'local',
      nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
      contracts: { multicall3: { address: dep.multicall3 } },
    },
    transport: custom({
      async request({ method, params }: { method: string; params?: unknown[] }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string, boolean];
          if (tag === '0x0') return rpcBlock(0n, GENESIS, zeroHash);
          if (tag === 'latest') return rpcBlock(1n, BLOCK1, GENESIS);
          if (tag === '0x1') {
            if (mode === 'revert-outage') {
              throw new Error('upstream RPC unavailable during snapshot confirmation');
            }
            return rpcBlock(1n, BLOCK1, GENESIS);
          }
          return null;
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          if (to.toLowerCase() === dep.multicall3.toLowerCase()) {
            multicallCalls += 1;
            if (mode === 'undecoded-revert-fallback') {
              throw new Error('multicall3 unavailable');
            }
            const decoded = decodeFunctionData({ abi: multicall3Abi, data });
            assert.equal(decoded.functionName, 'aggregate3');
            const calls = decoded.args[0] as readonly { target: Address; callData: Hex }[];
            const results = calls.map(call => {
              const res = handleCall(call.target, call.callData, true);
              return { success: res.ok, returnData: res.data };
            });
            return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
          }
          const res = handleCall(to, data, false);
          if (!res.ok) {
            throw { code: res.code ?? 3, message: 'execution reverted', data: res.data };
          }
          return res.data;
        }
        throw new Error(`unexpected RPC method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const extensions = new AvaExtensions(sdk, { delegation: dep.delegation });
  const service = await buildAvaService({
    client,
    sdk,
    extensions,
    databasePath: resolve(dir, 'mandate.sqlite'),
    token: TOKEN,
    startBlock: 10n,
    readFreshness: 'cached',
  });
  t.after(() => service.app.close());

  // Fresh/unsynced index: asOf.indexedBlock is undefined, exercising the withCanonicalSnapshot path.
  assert.equal(service.query.health().indexedBlock, undefined);

  mode = 'revert-outage';
  const outageRes = await service.app.inject({ method: 'GET', url: '/v1/delegation/mandates/1' });
  assert.equal(outageRes.statusCode, 503, `expected 503 on confirmation outage, got ${outageRes.statusCode}: ${outageRes.body}`);
  assert.equal(outageRes.json().error, 'chain_or_query_unavailable');

  mode = 'revert-confirmed';
  const notFoundRes = await service.app.inject({ method: 'GET', url: '/v1/delegation/mandates/1' });
  assert.equal(notFoundRes.statusCode, 404, notFoundRes.body);
  assert.equal(notFoundRes.json().error, 'mandate_not_found');

  mode = 'undecoded-revert-fallback';
  directMandateCalls = 0;
  multicallCalls = 0;
  const okRes = await service.app.inject({ method: 'GET', url: '/v1/delegation/mandates/1' });
  assert.equal(okRes.statusCode, 200, okRes.body);
  assert.equal(multicallCalls, 1, 'only the initial wave should attempt Multicall3; direct fallbacks must pass batch:false');
  assert.equal(directMandateCalls, 2, 'undecoded revert must retry getMandate directly with batch:false without re-entering Multicall3');
  const body = okRes.json();
  assert.equal(body.active, true);
  assert.equal(body.currentPrincipalEpoch, '3');
});

test('AvaOffchainStore.submit() fails closed with AvaReadError/503 instead of false 400 when confirmation RPC fails', async t => {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const dir = await mkdtemp(resolve(parent, 'offchain-fail-closed-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeDeployment();
  let failBlock1OnCall: number | null = null;
  let block1CallCount = 0;

  const client = createPublicClient({
    cacheTime: 0,
    chain: {
      id: 31337,
      name: 'local',
      nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
      contracts: { multicall3: { address: dep.multicall3 } },
    },
    transport: custom({
      async request({ method, params }: { method: string; params?: unknown[] }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string, boolean];
          if (tag === '0x0') return rpcBlock(0n, GENESIS, zeroHash, 1_700_000_000n);
          if (tag === 'latest') return rpcBlock(1n, BLOCK1, GENESIS, 1_700_000_000n);
          if (tag === '0x1') {
            block1CallCount += 1;
            if (failBlock1OnCall !== null && block1CallCount === failBlock1OnCall) {
              throw new Error('RPC outage during trailing confirmCanonicalSnapshot');
            }
            return rpcBlock(1n, BLOCK1, GENESIS, 1_700_000_000n);
          }
          return null;
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          if (to.toLowerCase() === dep.multicall3.toLowerCase()) {
            const decoded = decodeFunctionData({ abi: multicall3Abi, data });
            const calls = decoded.args[0] as readonly { target: Address; callData: Hex }[];
            const results = calls.map(call => {
              const abi = dep.abis[call.target.toLowerCase()]!;
              const { functionName } = decodeFunctionData({ abi, data: call.callData });
              const result = functionName in dep.links
                ? dep.links[functionName]
                : functionName === 'isAuthorisedSubject'
                  ? false
                  : defaultResult(abi, functionName);
              return { success: true, returnData: encodeFunctionResult({ abi, functionName, result }) };
            });
            return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
          }
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          const result = functionName in dep.links
            ? dep.links[functionName]
            : functionName === 'isAuthorisedSubject'
              ? false
              : defaultResult(abi, functionName);
          return encodeFunctionResult({ abi, functionName, result });
        }
        throw new Error(`unexpected RPC method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const receipt: OffchainReceipt = {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: AUTH_ID,
    commitment: keccak256(toHex('offchain-content')),
    scopeHash: keccak256(toHex('offchain-context')),
    parentReceiptHash: zeroHash,
    issuedAt: 1_699_999_000n,
    expiresAt: 1_800_000_000n,
    nonce: keccak256(toHex('offchain-nonce-1')),
    uri: 'ava://offchain/fail-closed-1',
  };
  const signed = await signOffchainReceipt(SIGNER, {
    chainId: 31337,
    verifyingContract: dep.offchainAnchor,
  }, receipt);

  const store = new AvaOffchainStore({
    databasePath: resolve(dir, 'offchain.sqlite'),
    client,
    chainId: 31337,
    anchorAddress: dep.offchainAnchor,
    authorityMatrixAddress: dep.addresses.authority,
    identityRegistryAddress: dep.addresses.identities,
    rulePackageRegistryAddress: dep.addresses.packages,
  });
  t.after(() => store.close());

  // Outage during trailing confirmCanonicalSnapshot MUST fail closed with AvaReadError, not OffchainReceiptValidationError.
  // Local 65-byte EOA verification skips the inner getBlock; call #1 to eth_getBlockByNumber('0x1') is the trailing confirmCanonicalSnapshot.
  block1CallCount = 0;
  failBlock1OnCall = 1;
  await assert.rejects(
    store.submit(signed),
    (error: unknown) => error instanceof AvaReadError && !(error instanceof OffchainReceiptValidationError),
  );
  assert.equal(block1CallCount, 1, 'trailing confirmCanonicalSnapshot call must have executed and failed');

  // Expired receipt fails immediately inside callback without calling verifyHistoricalDigestSignature; call #1 is trailing confirmCanonicalSnapshot.
  const expiredSigned = await signOffchainReceipt(SIGNER, {
    chainId: 31337,
    verifyingContract: dep.offchainAnchor,
  }, { ...receipt, expiresAt: 1_699_999_999n, nonce: keccak256(toHex('offchain-nonce-expired')) });
  block1CallCount = 0;
  failBlock1OnCall = 1;
  await assert.rejects(
    store.submit(expiredSigned),
    (error: unknown) => error instanceof AvaReadError && !(error instanceof OffchainReceiptValidationError),
  );
  assert.equal(block1CallCount, 1);

  // Once canonical confirmation succeeds, the same unauthorised receipt fails with OffchainReceiptValidationError.
  block1CallCount = 0;
  failBlock1OnCall = null;
  await assert.rejects(
    store.submit(signed),
    (error: unknown) => error instanceof OffchainReceiptValidationError
      && error.message.includes('Signer is not currently authorised'),
  );

  // Verify HTTP surface maps trailing confirmation outage to 503 and confirmed validation error to 400.
  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const extensions = new AvaExtensions(sdk, { offchainAnchor: dep.offchainAnchor });
  const service = await buildAvaService({
    client,
    sdk,
    extensions,
    databasePath: resolve(dir, 'service-offchain.sqlite'),
    token: TOKEN,
    readFreshness: 'cached',
    enableOffchainReceipts: true,
  });
  t.after(() => service.app.close());

  const wireBody = JSON.stringify({ receipt: signed }, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
  block1CallCount = 0;
  failBlock1OnCall = 1;
  const http503 = await service.app.inject({
    method: 'POST',
    url: '/v1/offchain/receipts',
    headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
    payload: wireBody,
  });
  assert.equal(http503.statusCode, 503, http503.body);
  assert.equal(http503.json().error, 'chain_or_query_unavailable');

  block1CallCount = 0;
  failBlock1OnCall = null;
  const http400 = await service.app.inject({
    method: 'POST',
    url: '/v1/offchain/receipts',
    headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
    payload: wireBody,
  });
  assert.equal(http400.statusCode, 400, http400.body);
  assert.equal(http400.json().error, 'invalid_offchain_receipt');
});

test('resolveSettledSupports and GET /v1/recognitions/:id/impact fall back with batch:false on multicall-batched clients', async t => {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const dir = await mkdtemp(resolve(parent, 'direct-fallback-batch-false-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeDeployment();
  let supportMulticallHits = 0;
  let supportDirectHits = 0;
  let impactMulticallHits = 0;
  let impactDirectKernelHits = 0;

  const invalidStateData = encodeErrorResult({
    abi: requestsAbi,
    errorName: 'InvalidState',
    args: [2n],
  });
  const unknownRefData = encodeErrorResult({
    abi: avaAbis.kernel,
    errorName: 'UnknownReference',
    args: [999n],
  });

  // 1) resolveSettledSupports on a batch:{multicall:true} client must bypass Multicall3 and classify reverts/outages.
  const supportClient = createPublicClient({
    batch: { multicall: { batchSize: 1024, wait: 10 } },
    chain: {
      id: 31337,
      name: 'local',
      nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
      contracts: { multicall3: { address: dep.multicall3 } },
    },
    transport: custom({
      async request({ method, params }: { method: string; params?: unknown[] }) {
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          if (to.toLowerCase() === dep.multicall3.toLowerCase()) {
            supportMulticallHits += 1;
            throw new Error('fallback must not re-enter Multicall3');
          }
          supportDirectHits += 1;
          const { functionName, args = [] } = decodeFunctionData({ abi: requestsAbi, data });
          assert.equal(functionName, 'validateCurrentSupport');
          const reqId = args[0] as bigint;
          if (reqId === 1n) {
            return encodeFunctionResult({ abi: requestsAbi, functionName: 'validateCurrentSupport', result: zeroHash });
          }
          if (reqId === 2n) {
            const err = new Error('execution reverted') as Error & { code: number; data: Hex };
            err.code = 3;
            err.data = invalidStateData;
            throw err;
          }
          throw new Error('upstream RPC socket closed');
        }
        throw new Error(`unexpected method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const point = { blockHash: BLOCK1, requireCanonical: true as const };

  const settledTwo = await resolveSettledSupports(
    supportClient,
    sdk,
    [1n, 2n],
    [
      { status: 'failure', error: makeEmptyRevertError() },
      { status: 'failure', error: makeEmptyRevertError() },
    ],
    point,
  );
  assert.equal(supportMulticallHits, 0, 'resolveSettledSupports fallback must never re-enter Multicall3');
  assert.equal(supportDirectHits, 2);
  assert.deepEqual(settledTwo[0], { usable: true });
  assert.equal(settledTwo[1]!.usable, false);
  if (!settledTwo[1]!.usable) {
    assert.equal(settledTwo[1]!.errorName, 'InvalidState');
  }

  // Non-revert RPC failure during direct fallback must still map to AvaReadError.
  await assert.rejects(
    resolveSettledSupports(
      supportClient,
      sdk,
      [3n],
      [{ status: 'failure', error: makeEmptyRevertError() }],
      point,
    ),
    AvaReadError,
  );
  assert.equal(supportMulticallHits, 0);

  // 2) GET /v1/recognitions/:id/impact on a batch:{multicall:true} client must retry getRecognisedState with batch:false.
  let impactPhase = false;
  const impactClient = createPublicClient({
    cacheTime: 0,
    batch: { multicall: { batchSize: 1024, wait: 10 } },
    chain: {
      id: 31337,
      name: 'local',
      nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
      contracts: { multicall3: { address: dep.multicall3 } },
    },
    transport: custom({
      async request({ method, params }: { method: string; params?: unknown[] }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string, boolean];
          if (tag === '0x0') return rpcBlock(0n, GENESIS, zeroHash);
          if (tag === '0x1' || tag === 'latest') return rpcBlock(1n, BLOCK1, GENESIS);
          return null;
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          if (to.toLowerCase() === dep.multicall3.toLowerCase()) {
            impactMulticallHits += 1;
            if (impactPhase) {
              throw new Error('multicall3 unavailable');
            }
            const decoded = decodeFunctionData({ abi: multicall3Abi, data });
            const calls = decoded.args[0] as readonly { target: Address; callData: Hex }[];
            const results = calls.map(call => {
              const abi = dep.abis[call.target.toLowerCase()]!;
              const { functionName } = decodeFunctionData({ abi, data: call.callData });
              const result = functionName in dep.links
                ? dep.links[functionName]
                : defaultResult(abi, functionName);
              return { success: true, returnData: encodeFunctionResult({ abi, functionName, result }) };
            });
            return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
          }
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          if (to.toLowerCase() === dep.addresses.kernel.toLowerCase() && functionName === 'getRecognisedState') {
            impactDirectKernelHits += 1;
            if (impactDirectKernelHits === 1) {
              throw { code: -32603, message: 'execution reverted', data: '0x' };
            }
            throw { code: 3, message: 'execution reverted', data: unknownRefData };
          }
          const result = functionName in dep.links ? dep.links[functionName] : defaultResult(abi, functionName);
          return encodeFunctionResult({ abi, functionName, result });
        }
        throw new Error(`unexpected method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const service = await buildAvaService({
    client: impactClient,
    sdk,
    databasePath: resolve(dir, 'impact.sqlite'),
    token: TOKEN,
    readFreshness: 'sync',
  });
  t.after(() => service.app.close());

  impactPhase = true;
  impactMulticallHits = 0;
  impactDirectKernelHits = 0;
  const res = await service.app.inject({ method: 'GET', url: '/v1/recognitions/999/impact' });
  assert.equal(res.statusCode, 404, res.body);
  assert.equal(res.json().error, 'recognition_not_found');
  assert.equal(impactMulticallHits, 1, 'only the initial wave should attempt Multicall3; fallback must pass batch:false');
  assert.equal(impactDirectKernelHits, 2, 'undecoded revert must retry getRecognisedState directly with batch:false');
});

test('AvaQuery.coreChallengeIdsForStates batches multi-state lookups with maxBlock and per-state truncation', async t => {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const dir = await mkdtemp(resolve(parent, 'batched-challenges-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeDeployment();
  const challengeEvent = avaAbis.challenges.find(i => i.type === 'event' && i.name === 'ChallengeFiled')!;
  const makeChallengeLog = (
    blockNumber: Hex,
    blockHash: Hex,
    logIndex: number,
    challengeId: bigint,
    stateId: bigint,
  ) => ({
    address: dep.addresses.challenges,
    topics: encodeEventTopics({
      abi: [challengeEvent],
      eventName: 'ChallengeFiled',
      args: { challengeId, challengedRecognisedStateId: stateId, appId: APP_ID },
    }),
    data: encodeAbiParameters(
      [
        { type: 'uint256' },
        { type: 'uint256' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'address' },
      ],
      [100n + challengeId, 1n, 1n, AUTH_ID, 1n, SIGNER.address],
    ),
    blockNumber,
    blockHash,
    transactionHash: `0x${challengeId.toString(16).padStart(64, 'a')}` as Hex,
    transactionIndex: '0x0',
    logIndex: toHex(logIndex),
    removed: false,
  });

  const block1Logs = [
    makeChallengeLog('0x1', BLOCK1, 0, 10n, 1n),
    makeChallengeLog('0x1', BLOCK1, 1, 11n, 1n),
    makeChallengeLog('0x1', BLOCK1, 2, 20n, 2n),
    makeChallengeLog('0x1', BLOCK1, 3, 21n, 2n),
    makeChallengeLog('0x1', BLOCK1, 4, 22n, 2n),
  ];
  const block2Logs = [
    makeChallengeLog('0x2', BLOCK2, 0, 12n, 1n),
    makeChallengeLog('0x2', BLOCK2, 1, 30n, 3n),
  ];

  const client = createPublicClient({
    cacheTime: 0,
    chain: {
      id: 31337,
      name: 'local',
      nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 },
      rpcUrls: { default: { http: ['http://127.0.0.1:8545'] } },
    },
    transport: custom({
      async request({ method, params }: { method: string; params?: unknown[] }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x2';
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string, boolean];
          if (tag === '0x0') return rpcBlock(0n, GENESIS, zeroHash);
          if (tag === '0x1') return rpcBlock(1n, BLOCK1, GENESIS);
          if (tag === '0x2' || tag === 'latest') return rpcBlock(2n, BLOCK2, BLOCK1);
          return null;
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex; fromBlock?: Hex; toBlock?: Hex }];
          if (filter.blockHash === GENESIS) return [];
          if (filter.blockHash === BLOCK1) return block1Logs;
          if (filter.blockHash === BLOCK2) return block2Logs;
          return [...block1Logs, ...block2Logs];
        }
        throw new Error(`unexpected method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const query = new AvaQuery({
    client,
    databasePath: resolve(dir, 'query.sqlite'),
    sources: {
      challenges: { address: dep.addresses.challenges, abi: avaAbis.challenges },
    },
    logFetchMode: 'per-block',
  });
  t.after(() => query.close());
  await query.sync();

  // Empty input returns empty map.
  assert.equal(query.coreChallengeIdsForStates([]).size, 0);

  // Validation errors match coreChallengeIdsForState.
  assert.throws(() => query.coreChallengeIdsForStates([0n]), QueryFilterError);
  assert.throws(() => query.coreChallengeIdsForStates([1n], -1n), QueryFilterError);
  assert.throws(() => query.coreChallengeIdsForStates([1n], 2n, 0), QueryFilterError);

  // Unbounded with per-state limit 2: state 1 (3 challenges -> truncated), state 2 (3 -> truncated),
  // state 3 (1 -> not truncated), state 99 (0 -> empty), deduplicated input [1n, 2n, 1n, 3n, 99n].
  const allRes = query.coreChallengeIdsForStates([1n, 2n, 1n, 3n, 99n], undefined, 2);
  assert.deepEqual(allRes.get(1n), { items: [10n, 11n], truncated: true });
  assert.deepEqual(allRes.get(2n), { items: [20n, 21n], truncated: true });
  assert.deepEqual(allRes.get(3n), { items: [30n], truncated: false });
  assert.deepEqual(allRes.get(99n), { items: [], truncated: false });

  // maxBlock = 1n excludes block 2 challenges (12n and 30n).
  const block1Res = query.coreChallengeIdsForStates([1n, 2n, 3n], 1n, 2);
  assert.deepEqual(block1Res.get(1n), { items: [10n, 11n], truncated: false });
  assert.deepEqual(block1Res.get(2n), { items: [20n, 21n], truncated: true });
  assert.deepEqual(block1Res.get(3n), { items: [], truncated: false });

  // resolveIndexedStateHistory uses one batched call for multiple states.
  let batchedCalls = 0;
  let singleCalls = 0;
  const spied = Object.assign(Object.create(query), {
    coreChallengeIdsForState: (...args: Parameters<typeof query.coreChallengeIdsForState>) => {
      singleCalls += 1;
      return query.coreChallengeIdsForState(...args);
    },
    coreChallengeIdsForStates: (...args: Parameters<typeof query.coreChallengeIdsForStates>) => {
      batchedCalls += 1;
      return query.coreChallengeIdsForStates(...args);
    },
  });
  const history = resolveIndexedStateHistory(spied, 2n, [1n, 2n, 3n], { includeTransitions: false });
  assert.equal(singleCalls, 0);
  assert.equal(batchedCalls, 1);
  assert.deepEqual(history.coreChallengeIds, [10n, 11n, 12n, 20n, 21n, 22n, 30n]);
  assert.equal(history.truncated, false);
});

test('non-batched GET /v1/requests decodes all 5 cross-kernel support error names identically to batched mode', async t => {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const dir = await mkdtemp(resolve(parent, 'non-batched-support-parity-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeDeployment();
  const expectedErrors: readonly { name: string; args: readonly unknown[] }[] = [
    { name: 'ForeignEvidenceNotLive', args: [7n, 8] },
    { name: 'ForeignProofNotRegistered', args: [APP_ID, BLOCK1] },
    { name: 'UnsupportedEvidenceType', args: [keccak256(toHex('unsupported.evidence'))] },
    { name: 'InvalidRequestPolicyContext', args: [4n] },
    { name: 'InnerModuleIdentityMismatch', args: [addr(77)] },
  ];
  const { requestsSupportAbi } = await import('../src/batch-readers.ts');
  const reqEvent = requestsAbi.find(i => i.type === 'event' && i.name === 'RequestCreated')!;
  const block1Logs = expectedErrors.map((_, idx) => ({
    address: dep.addresses.requests,
    topics: encodeEventTopics({
      abi: [reqEvent],
      eventName: 'RequestCreated',
      args: { requestId: BigInt(idx + 1), recognisedStateId: 1n, appId: APP_ID },
    }),
    data: encodeAbiParameters([{ type: 'address' }], [SIGNER.address]),
    blockNumber: '0x1',
    blockHash: BLOCK1,
    transactionHash: `0x${(idx + 1).toString(16).padStart(64, '0')}` as Hex,
    transactionIndex: toHex(idx),
    logIndex: toHex(idx),
    removed: false,
  }));

  const client = createPublicClient({
    cacheTime: 0,
    // Omit multicall3 on chain and batchOptions so GET /v1/requests takes the non-batched path.
    transport: custom({
      async request({ method, params }: { method: string; params?: unknown[] }) {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string, boolean];
          if (tag === '0x0') return rpcBlock(0n, GENESIS, zeroHash);
          if (tag === '0x1' || tag === 'latest') return rpcBlock(1n, BLOCK1, GENESIS);
          return null;
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === BLOCK1 ? block1Logs : [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()];
          assert.ok(abi, `unexpected contract ${to}`);
          const { functionName, args = [] } = decodeFunctionData({ abi, data });
          if (to.toLowerCase() === dep.addresses.requests.toLowerCase() && functionName === 'validateCurrentSupport') {
            const idx = Number(args[0] as bigint) - 1;
            const spec = expectedErrors[idx];
            assert.ok(spec, `unexpected requestId ${String(args[0])}`);
            throw {
              code: 3,
              message: 'execution reverted',
              data: encodeErrorResult({ abi: requestsSupportAbi, errorName: spec.name, args: spec.args }),
            };
          }
          if (to.toLowerCase() === dep.addresses.requests.toLowerCase() && functionName === 'getRequest') {
            const base = defaultResult(abi, 'getRequest') as Record<string, unknown>;
            return encodeFunctionResult({
              abi,
              functionName: 'getRequest',
              result: { ...base, id: args[0], appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n },
            });
          }
          const result = functionName in dep.links ? dep.links[functionName] : defaultResult(abi, functionName);
          return encodeFunctionResult({ abi, functionName, result });
        }
        throw new Error(`unexpected RPC method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const service = await buildAvaService({
    client,
    sdk,
    databasePath: resolve(dir, 'non-batched-requests.sqlite'),
    token: TOKEN,
    readFreshness: 'sync',
  });
  t.after(() => service.app.close());

  const res = await service.app.inject({ method: 'GET', url: `/v1/requests?appId=${APP_ID}&limit=10` });
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json() as { items: { record: { id: string }; support: { usable: boolean; reason?: string; errorName?: string } }[] };
  assert.equal(body.items.length, expectedErrors.length);
  for (let i = 0; i < expectedErrors.length; i++) {
    assert.equal(body.items[i]!.record.id, String(i + 1));
    assert.deepEqual(body.items[i]!.support, {
      usable: false,
      reason: 'contract_reverted',
      errorName: expectedErrors[i]!.name,
    });
  }
});
