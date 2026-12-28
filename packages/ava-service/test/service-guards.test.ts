import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, test } from 'node:test';
import { Readable } from 'node:stream';
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionResult,
  parseAbi,
  toHex,
  zeroAddress,
  type Abi,
  type AbiParameter,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import {
  AvaReadError,
  AvaSdk,
  avaAbis,
  correctionsAbi,
  executionAbi,
  requestsAbi,
  type CoreAddresses,
} from '@ava-protocol/sdk';
import { inspectAnvilState } from '../src/anvil-state.ts';
import { createBatchReaders } from '../src/batch-readers.ts';
import {
  MAX_SAFE_BIGINT,
  MAX_UINT256,
  isObjectRecord,
  isPlainObject,
  normalizeChainPin,
  parsePositiveUint256Input,
  parseUint256Input,
  sameBlockHash,
} from '../src/chain-policy.ts';
import { finishTestArtifacts } from '../src/test-artifacts.ts';
import { openWalDatabase } from '../src/sqlite.ts';
import { localChain } from '../src/local-chain.ts';
import { AvaOffchainStore, OffchainReceiptValidationError } from '../src/offchain-store.ts';
import { AvaQuery, QueryFilterError } from '../src/query.ts';
import { decodeBlockLogsSync, indexSourceEvents, type PendingCaseAttribution } from '../src/query-decoder.ts';
import { buildAvaService } from '../src/server.ts';
import { emptyForParam as zeroAbiValue } from './_abi-defaults.ts';

describe('service guards', { concurrency: 4 }, () => {
test('batchCoreRequests fails immediately on non-revert Wave 1 support error without issuing Wave 2/3 RPCs', async () => {
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, index) => [name, toHex(BigInt(index + 1), { size: 20 })]),
  ) as CoreAddresses;
  const correctionsAddress = toHex(10n, { size: 20 });
  const executionAddress = toHex(11n, { size: 20 });
  const getRequestFn = requestsAbi.find(
    item => item.type === 'function' && item.name === 'getRequest',
  );
  if (!getRequestFn || getRequestFn.type !== 'function') {
    throw new Error('Missing getRequest ABI entry');
  }
  const outputs: readonly AbiParameter[] = getRequestFn.outputs;
  const zeroRequest = outputs.length === 1
    ? zeroAbiValue(outputs[0]!)
    : outputs.map(zeroAbiValue);

  const seen: string[] = [];
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      retryCount: 0,
      request: async ({ method, params }) => {
        assert.equal(method, 'eth_call');
        const [call] = params as [{ to: Address; data: Hex }];
        const abi = call.to.toLowerCase() === executionAddress.toLowerCase() ? executionAbi : requestsAbi;
        const decoded = decodeFunctionData({ abi, data: call.data });
        seen.push(decoded.functionName);
        if (decoded.functionName === 'EXECUTION') {
          return encodeFunctionResult({ abi: requestsAbi, functionName: 'EXECUTION', result: executionAddress });
        }
        if (decoded.functionName === 'getRequest') {
          return encodeFunctionResult({ abi: requestsAbi, functionName: 'getRequest', result: zeroRequest as never });
        }
        if (decoded.functionName === 'lastResolutionIdByRequest') {
          return encodeFunctionResult({ abi: requestsAbi, functionName: 'lastResolutionIdByRequest', result: 9n });
        }
        if (decoded.functionName === 'isSplit') {
          return encodeFunctionResult({ abi: executionAbi, functionName: 'isSplit', result: true });
        }
        if (decoded.functionName === 'validateCurrentSupport') {
          throw Object.assign(new Error('rpc unavailable'), { code: -32005 });
        }
        throw new Error(`Unexpected Wave 2/3 RPC: ${decoded.functionName}`);
      },
    }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const { batchRequests } = createBatchReaders({
    client,
    sdk,
    correctionsAddress,
    executionAddress,
  });
  const pinned = { blockHash: `0x${'aa'.repeat(32)}` as Hex, requireCanonical: true as const };
  const controller = new AbortController();
  await assert.rejects(batchRequests(['1'], pinned, controller.signal), AvaReadError);
  assert.deepEqual(
    seen.filter(name => ['getRequestChallenge', 'getDeclaration', 'getAttempt', 'getReport', 'getRecovery'].includes(name)),
    [],
  );
  assert.equal(controller.signal.aborted, false);
});

test('normalizeChainPin rejects non-string expectedGenesisHash coercion and chainAnchorBlock above MAX_UINT256', () => {
  const validHash = `0x${'ab'.repeat(32)}` as Hex;
  assert.throws(
    () => normalizeChainPin({ expectedGenesisHash: [validHash] as unknown as Hex }),
    /Invalid expectedGenesisHash/,
  );
  assert.throws(
    () => normalizeChainPin({ expectedGenesisHash: validHash, chainAnchorBlock: MAX_UINT256 + 1n }),
    /Invalid chainAnchorBlock/,
  );
  assert.deepEqual(
    normalizeChainPin({
      expectedGenesisHash: validHash.toUpperCase().replace('0X', '0x') as Hex,
      chainAnchorBlock: MAX_UINT256,
    }),
    { expectedGenesisHash: validHash, chainAnchorBlock: MAX_UINT256 },
  );
});

test('decodeBlockLogsSync rejects malformed transactionHash and out-of-range logIndex', () => {
  const addr = '0x1111111111111111111111111111111111111111' as Address;
  const blockHash = `0x${'22'.repeat(32)}` as Hex;
  const pingAbi = parseAbi(['event Ping(uint256 value)']);
  const source = indexSourceEvents({ address: addr, abi: pingAbi });
  const sourceMap = new Map([[addr.toLowerCase(), ['test', source] as [string, typeof source]]]);
  const baseLog = {
    address: addr,
    blockHash,
    blockNumber: 1n,
    data: encodeAbiParameters([{ type: 'uint256' }], [42n]),
    logIndex: 0,
    removed: false,
    topics: encodeEventTopics({ abi: pingAbi, eventName: 'Ping' }),
    transactionHash: `0x${'33'.repeat(32)}` as Hex,
    transactionIndex: 0,
  };
  const decode = (log: Record<string, unknown>) => {
    const cases: PendingCaseAttribution[] = [];
    return decodeBlockLogsSync(1n, blockHash, [log] as unknown as Parameters<typeof decodeBlockLogsSync>[2], sourceMap, cases);
  };
  assert.equal(decode(baseLog).length, 1);
  for (const transactionHash of ['0x1234', `0x${'gg'.repeat(32)}`, '', null, [`0x${'33'.repeat(32)}`]]) {
    assert.throws(() => decode({ ...baseLog, transactionHash }), /inconsistent RPC log identity/);
  }
  for (const logIndex of [-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1, null, '0']) {
    assert.throws(() => decode({ ...baseLog, logIndex }), /inconsistent RPC log identity/);
  }
  for (const address of [null, 123, [addr]]) {
    assert.throws(() => decode({ ...baseLog, address }), /inconsistent RPC log identity/);
  }
  for (const topics of [null, '0x1234', {}, [null], [123], [baseLog.topics[0] ? [baseLog.topics[0]] : '']]) {
    assert.throws(() => decode({ ...baseLog, topics }), /inconsistent RPC log identity/);
  }
  for (const data of ['0x123', '0xzz', '1234', null, 123, ['0x']]) {
    assert.throws(() => decode({ ...baseLog, data }), /inconsistent RPC log identity/);
  }
  const extraTopics = [baseLog.topics[0]!, `0x${'01'.repeat(32)}`, `0x${'02'.repeat(32)}`, `0x${'03'.repeat(32)}`, `0x${'04'.repeat(32)}`];
  assert.throws(() => decode({ ...baseLog, topics: extraTopics }), /inconsistent RPC log identity/);

  // Validate topics[1] for both static and hashed indexed parameters, including sparse arrays.
  const indexedAbi = parseAbi([
    'event StaticIdx(uint256 indexed id, uint256 value)',
    'event HashedIdx(string indexed label, uint256 value)',
  ]);
  const indexedSource = indexSourceEvents({ address: addr, abi: indexedAbi });
  const indexedMap = new Map([[addr.toLowerCase(), ['idx', indexedSource] as [string, typeof indexedSource]]]);
  const staticTopics = encodeEventTopics({ abi: indexedAbi, eventName: 'StaticIdx', args: { id: 1n } });
  const hashedTopics = encodeEventTopics({ abi: indexedAbi, eventName: 'HashedIdx', args: { label: 'ok' } });
  for (const baseTopics of [staticTopics, hashedTopics]) {
    const sparseTopics: unknown[] = [baseTopics[0]];
    sparseTopics.length = 2;
    for (const badTopics of [
      sparseTopics,
      [baseTopics[0], null],
      [baseTopics[0], 123],
      [baseTopics[0], [baseTopics[1]]],
      [baseTopics[0], '0x1234'],
      [baseTopics[0], `0x${'zz'.repeat(32)}`],
    ]) {
      assert.throws(
        () => decodeBlockLogsSync(1n, blockHash, [{ ...baseLog, topics: badTopics }] as unknown as Parameters<typeof decodeBlockLogsSync>[2], indexedMap, []),
        /inconsistent RPC log identity/,
      );
    }
  }
  // Empty '0x' data is allowed for events with no non-indexed parameters.
  const emptyDataAbi = parseAbi(['event Marker(uint256 indexed id)']);
  const emptyDataSource = indexSourceEvents({ address: addr, abi: emptyDataAbi });
  const emptyDataMap = new Map([[addr.toLowerCase(), ['marker', emptyDataSource] as [string, typeof emptyDataSource]]]);
  const markerTopics = encodeEventTopics({ abi: emptyDataAbi, eventName: 'Marker', args: { id: 7n } });
  assert.equal(
    decodeBlockLogsSync(1n, blockHash, [{ ...baseLog, topics: markerTopics, data: '0x' }] as unknown as Parameters<typeof decodeBlockLogsSync>[2], emptyDataMap, []).length,
    1,
  );
});

test('AvaQuery range mode rejects null RPC log entries with inconsistent RPC log identity', async () => {
  const targetAddr = '0x1111111111111111111111111111111111111111' as Address;
  const zeroHash = `0x${'00'.repeat(32)}` as Hex;
  const block0Hash = `0x${'aa'.repeat(32)}` as Hex;
  const block1Hash = `0x${'bb'.repeat(32)}` as Hex;
  const abi = parseAbi(['event Ping(uint256 value)']);
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const tag = (params as [string])[0];
          const isZero = tag === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? block0Hash : block1Hash,
            parentHash: isZero ? zeroHash : block0Hash,
            timestamp: '0x1',
            transactions: [],
          };
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });
  client.getLogs = async () => [null] as never;
  const query = new AvaQuery({
    client,
    databasePath: ':memory:',
    sources: { ping: { address: targetAddr, abi } },
    logFetchMode: 'range',
    syncBatchSize: 2,
  });
  try {
    await assert.rejects(() => query.sync(), /^Error: inconsistent RPC log identity$/);
    const validLog = {
      address: targetAddr,
      blockNumber: 1n,
      blockHash: block1Hash,
      logIndex: 0,
      removed: false,
      topics: encodeEventTopics({ abi, eventName: 'Ping' }),
      data: encodeAbiParameters([{ type: 'uint256' }], [1n]),
      transactionHash: `0x${'33'.repeat(32)}` as Hex,
      transactionIndex: 0,
    };
    for (const badPatch of [
      { blockNumber: undefined },
      { blockNumber: '1' },
      { blockHash: '0x1234' },
      { blockHash: {} },
      { logIndex: undefined },
      { logIndex: -1 },
      { logIndex: 1.5 },
      { logIndex: Number.MAX_SAFE_INTEGER + 1 },
      { transactionHash: '0x1234' },
      { transactionHash: {} },
    ]) {
      client.getLogs = async () => [{ ...validLog, ...badPatch }] as never;
      await assert.rejects(
        () => query.sync(),
        /^Error: inconsistent RPC log identity$/,
        JSON.stringify(badPatch),
      );
    }
  } finally {
    query.close();
  }
});

test('AvaQuery validates nonzero contract addresses on sources and guards hasCanonicalBlock and sameBlockHash', async () => {
  const abi = parseAbi(['event Ping(uint256 value)']);
  const block0Hash = `0x${'aa'.repeat(32)}` as Hex;
  const zeroHash = `0x${'00'.repeat(32)}` as Hex;
  for (const badAddr of ['0x1234', zeroAddress, `0x${'00'.repeat(20)}`.toUpperCase().replace('0X', '0x')]) {
    assert.throws(
      () => new AvaQuery({
        client: {} as PublicClient,
        databasePath: ':memory:',
        sources: { bad: { address: badAddr as Address, abi } },
      }),
      /^Error: sources require nonzero contract addresses$/,
    );
  }
  assert.equal(sameBlockHash(block0Hash, block0Hash.toUpperCase().replace('0X', '0x')), true);
  assert.equal(sameBlockHash(block0Hash, zeroHash), false);
  for (const bad of [null, undefined, [], {}, 123]) {
    assert.equal(sameBlockHash(bad, block0Hash), false);
    assert.equal(sameBlockHash(block0Hash, bad as never), false);
    assert.equal(sameBlockHash(bad, bad as never), false);
  }

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x0';
        if (method === 'eth_getBlockByNumber') {
          return { number: '0x0', hash: block0Hash, parentHash: zeroHash, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') return [];
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const query = new AvaQuery({
    client,
    databasePath: ':memory:',
    sources: { ping: { address: '0x1111111111111111111111111111111111111111', abi } },
  });
  try {
    await query.sync();
    assert.equal(query.hasCanonicalBlock(0n, block0Hash), true);
    assert.equal(query.hasCanonicalBlock(null as never, block0Hash), false);
    assert.equal(query.hasCanonicalBlock([] as never, block0Hash), false);
    assert.equal(query.hasCanonicalBlock('0' as never, block0Hash), false);
    assert.equal(query.hasCanonicalBlock(-1n, block0Hash), false);
    assert.equal(query.hasCanonicalBlock(MAX_UINT256 + 1n, block0Hash), false);
    assert.equal(query.hasCanonicalBlock(0n, null as never), false);
    assert.equal(query.hasCanonicalBlock(0n, [] as never), false);
    assert.equal(query.hasCanonicalBlock(0n, '0x1234' as Hex), false);
  } finally {
    query.close();
  }
});

test('localChain rejects coercible array checkpoint head hash before overwriting checkpoint', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-local-chain-cp-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const statePath = join(dir, 'anvil-state.json');
  const checkpointPath = `${statePath}.checkpoint.json`;
  const validHash = `0x${'ab'.repeat(32)}`;
  const statePayload = JSON.stringify({
    best_block_number: '1',
    blocks: {
      '0': { header: { number: '0x0', timestamp: '0x1' } },
      '1': { header: { number: '0x1', timestamp: '0x2' } },
    },
  });
  const sha256 = createHash('sha256').update(statePayload).digest('hex');
  const initialPayload = JSON.stringify({
    version: 1,
    status: 'saved',
    sha256,
    head: { number: '1', hash: [validHash] },
  });
  await writeFile(statePath, statePayload, { mode: 0o600 });
  await writeFile(checkpointPath, initialPayload, { mode: 0o600 });

  await assert.rejects(() => localChain(6, { statePath }), /^Error: Invalid persisted Anvil state checkpoint$/);
  assert.equal(await readFile(checkpointPath, 'utf8'), initialPayload);

  // Missing claimed head block in state dump must fail closed before overwriting checkpoint.
  const missingHeadPayload = JSON.stringify({
    version: 1,
    status: 'saved',
    sha256,
    head: { number: '2', hash: validHash },
  });
  await writeFile(checkpointPath, missingHeadPayload, { mode: 0o600 });
  await assert.rejects(() => localChain(6, { statePath }), /^Error: Invalid persisted Anvil state checkpoint$/);
  assert.equal(await readFile(checkpointPath, 'utf8'), missingHeadPayload);
});

test('localChain accepts mixed-case checkpoint head hash when reopening saved state', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-local-chain-case-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const statePath = join(dir, 'anvil-state.json');
  const checkpointPath = `${statePath}.checkpoint.json`;
  const first = await localChain(6, { statePath });
  await first.close();

  const checkpoint = JSON.parse(await readFile(checkpointPath, 'utf8')) as {
    version: number; status: string; sha256: string; head: { number: string; hash: Hex };
  };
  const mixedHash = `0x${checkpoint.head.hash.slice(2).split('').map((ch, idx) => (idx % 2 === 0 ? ch.toUpperCase() : ch.toLowerCase())).join('')}` as Hex;
  assert.notEqual(mixedHash, checkpoint.head.hash);
  await writeFile(
    checkpointPath,
    JSON.stringify({ ...checkpoint, head: { ...checkpoint.head, hash: mixedHash } }),
    { mode: 0o600 },
  );

  const reopened = await localChain(6, { statePath });
  try {
    const block = await reopened.client.getBlock({ blockNumber: BigInt(checkpoint.head.number) });
    assert.equal(block.hash?.toLowerCase(), checkpoint.head.hash.toLowerCase());
  } finally {
    await reopened.close();
  }
});

test('AvaOffchainStore guards queryPage/prepareBatch inputs and skips malformed reconcileEvents entries', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-guards-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'offchain.sqlite');
  const appId = `0x${'11'.repeat(32)}` as Hex;
  const workflowKey = `0x${'22'.repeat(32)}` as Hex;
  const roleKey = `0x${'33'.repeat(32)}` as Hex;
  const authorityId = `0x${'44'.repeat(32)}` as Hex;
  const batchRoot = `0x${'55'.repeat(32)}` as Hex;
  const anchorAddress = '0x6666666666666666666666666666666666666666' as Address;
  const authorityMatrixAddress = '0x7777777777777777777777777777777777777777' as Address;
  const store = new AvaOffchainStore({
    client: {} as PublicClient,
    databasePath: dbPath,
    chainId: 31337,
    authorityMatrixAddress,
    anchorAddress,
  });
  t.after(() => store.close());

  for (const badFilter of [null, [], 'bad', 42]) {
    assert.throws(() => store.listPage(badFilter as never), QueryFilterError);
    assert.throws(() => store.listBatchesPage(badFilter as never), QueryFilterError);
    assert.throws(() => store.prepareBatch(badFilter as never), OffchainReceiptValidationError);
  }
  assert.throws(() => store.listPage({ appId: '' as Hex }), QueryFilterError);
  assert.throws(() => store.listPage({ appId: 123 as never }), QueryFilterError);
  assert.throws(() => store.listPage({ workflowKey: '' as Hex }), QueryFilterError);
  assert.throws(() => store.listPage({ status: '' }), QueryFilterError);
  assert.throws(() => store.listPage({ status: null as never }), QueryFilterError);
  assert.throws(() => store.listPage({ limit: null as never }), QueryFilterError);
  assert.throws(() => store.listBatchesPage({ appId: '' as Hex }), QueryFilterError);
  assert.throws(() => store.listBatchesPage({ limit: null as never }), QueryFilterError);
  assert.throws(
    () => store.prepareBatch({ appId, workflowKey, packageId: MAX_UINT256 + 1n, roleKey, authorityId }),
    OffchainReceiptValidationError,
  );
  assert.throws(
    () => store.prepareBatch({ appId, workflowKey, packageId: 1n, roleKey, authorityId, maxReceipts: null as never }),
    OffchainReceiptValidationError,
  );

  // Seed a prepared batch with packageId '0' and leafCount 1 to prove empty/malformed batchId/packageId/leafCount never coerce or throw.
  const db = new DatabaseSync(dbPath);
  try {
    db.prepare(`
      INSERT INTO o_batches (
        batch_id, app_id, workflow_key, package_id, merkle_root, leaf_count,
        window_start, window_end, status, chain_batch_id, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'prepared', NULL, ?)
    `).run('batch-zero', appId, workflowKey, '0', batchRoot, 1, '1', '1', '2026-01-01T00:00:00.000Z');
  } finally {
    db.close();
  }

  const baseEvent = {
    source: 'offchainAnchor',
    address: anchorAddress,
    blockNumber: '1',
    blockHash: `0x${'aa'.repeat(32)}` as Hex,
    parentHash: `0x${'bb'.repeat(32)}` as Hex,
    transactionHash: `0x${'cc'.repeat(32)}` as Hex,
    logIndex: 0,
  };
  const malformedEvents = [
    null,
    { ...baseEvent, event: 'OffchainBatchAnchored', args: null },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '', packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '-1', packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: -1, packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '01', packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: 'abc', packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: null, packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: true, packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: (1n << 256n).toString(), packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '5', packageId: '', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '5', packageId: '0', leafCount: true } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '5', packageId: '0', leafCount: '' } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '5', packageId: '0', leafCount: String(Number.MAX_SAFE_INTEGER + 1) } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot: [batchRoot], appId, workflowKey, batchId: '5', packageId: '0', leafCount: 1 } },
    { ...baseEvent, event: 'OffchainReceiptMaterialized', args: { receiptDigest: [batchRoot] } },
    { ...baseEvent, event: 'OffchainReceiptRevoked', args: { receiptDigest: batchRoot, appId: `0x${'00'.repeat(32)}`, actor: [anchorAddress] } },
  ];
  assert.doesNotThrow(() => store.reconcileEvents(malformedEvents as never));
  const stillPrepared = store.getBatch('batch-zero');
  assert.equal(stillPrepared?.status, 'prepared');
  assert.equal(stillPrepared?.chainBatchId, undefined);

  store.reconcileEvents([
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: '42', packageId: '0', leafCount: '1' } },
  ]);
  const anchored = store.getBatch('batch-zero');
  assert.equal(anchored?.status, 'anchored');
  assert.equal(anchored?.chainBatchId, '42');

  // Verify bigint leafCount parity and out-of-range bigint rejection on reconcileEvents.
  const db2 = new DatabaseSync(dbPath);
  try {
    db2.prepare(`
      INSERT INTO o_batches (
        batch_id, app_id, workflow_key, package_id, merkle_root, leaf_count,
        window_start, window_end, status, chain_batch_id, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'prepared', NULL, ?)
    `).run('batch-bigint', appId, workflowKey, '1', batchRoot, 3, '1', '1', '2026-01-01T00:00:00.000Z');
  } finally {
    db2.close();
  }
  store.reconcileEvents([
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: 99n, packageId: 1n, leafCount: -1n } },
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: 99n, packageId: 1n, leafCount: BigInt(Number.MAX_SAFE_INTEGER) + 1n } },
  ]);
  assert.equal(store.getBatch('batch-bigint')?.status, 'prepared');
  store.reconcileEvents([
    { ...baseEvent, event: 'OffchainBatchAnchored', args: { batchRoot, appId, workflowKey, batchId: 99n, packageId: 1n, leafCount: 3n } },
  ]);
  const anchoredBigint = store.getBatch('batch-bigint');
  assert.equal(anchoredBigint?.status, 'anchored');
  assert.equal(anchoredBigint?.chainBatchId, '99');
});

test('inspectAnvilState keeps best_block_number and blocks[].header strictly separated by path', async () => {
  const arrayMalformed = await inspectAnvilState(
    Readable.from([JSON.stringify({ best_block_number: '2', blocks: [{ header: '5' }] })]),
  );
  assert.equal(arrayMalformed.bestBlockNumber, 2n);
  assert.equal(arrayMalformed.genesisTimestamp, undefined);

  const arrayNoBest = await inspectAnvilState(
    Readable.from([JSON.stringify({ blocks: [{ header: '5' }] })]),
  );
  assert.equal(arrayNoBest.bestBlockNumber, undefined);

  const objectMalformed = await inspectAnvilState(
    Readable.from([JSON.stringify({ blocks: { '0': { header: '7' } } })]),
  );
  assert.equal(objectMalformed.bestBlockNumber, undefined);

  const badBestWithHeader = await inspectAnvilState(
    Readable.from([JSON.stringify({
      best_block_number: { number: '0x0', timestamp: '0x10' },
      blocks: { '0': { header: { number: '0x0', timestamp: '0x2a' } } },
    })]),
    0n,
  );
  assert.equal(badBestWithHeader.bestBlockNumber, undefined);
  assert.equal(badBestWithHeader.genesisTimestamp, 0x2an);
  assert.equal(badBestWithHeader.containsHead, true);
});
});

test('inspectAnvilState keeps pickedKinds bounded on large streams', async t => {
  const count = 3000;
  const blocks: Record<string, { header: { number: string; timestamp: string } }> = {};
  for (let i = 0; i < count; i += 1) {
    blocks[String(i)] = { header: { number: `0x${i.toString(16)}`, timestamp: `0x${(i + 10).toString(16)}` } };
  }
  const payload = JSON.stringify({ best_block_number: String(count - 1), blocks });
  const expectedSha = createHash('sha256').update(payload).digest('hex');

  const originalPush = Array.prototype.push;
  let pickedPushCount = 0;
  let maxPickedLength = 0;
  Array.prototype.push = function patchedPush(this: unknown[], ...items: unknown[]) {
    const newLen = originalPush.apply(this, items);
    if (
      items.length === 1
      && (items[0] === 'best' || items[0] === 'header')
      && (this[0] === 'best' || this[0] === 'header')
    ) {
      pickedPushCount += 1;
      if (newLen > maxPickedLength) maxPickedLength = newLen;
    }
    return newLen;
  };
  t.after(() => {
    Array.prototype.push = originalPush;
  });

  const result = await inspectAnvilState(Readable.from([payload]), BigInt(count - 1));
  assert.equal(result.sha256, expectedSha);
  assert.equal(result.bestBlockNumber, BigInt(count - 1));
  assert.equal(result.genesisTimestamp, 10n);
  assert.equal(result.containsHead, true);
  assert.equal(pickedPushCount, count + 1);
  assert.ok(maxPickedLength < 256, `expected pickedKinds length to stay bounded, saw ${maxPickedLength}`);
});

describe('service startup, chain-policy, and artifact guards', { concurrency: 4 }, () => {

test('buildAvaService rejects coercible non-string bearer tokens', async () => {
  const validToken = 'a'.repeat(40);
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, index) => [name, toHex(BigInt(index + 1), { size: 20 })]),
  ) as CoreAddresses;
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const stubClient = {} as PublicClient;

  for (const badToken of [[validToken], { toString: () => validToken }, 123, null, undefined]) {
    await assert.rejects(
      () => buildAvaService({
        client: stubClient,
        sdk,
        databasePath: ':memory:',
        token: badToken as string,
      }),
      /^Error: A random local bearer token is required$/,
    );
  }
});

test('chain-policy exports object/plain predicates and uint256 input parsers', () => {
  class Box {}
  for (const val of [{}, Object.create(null)]) {
    assert.equal(isObjectRecord(val), true);
    assert.equal(isPlainObject(val), true);
  }
  for (const val of [new Map(), new Set(), new Date(), new Box()]) {
    assert.equal(isObjectRecord(val), true);
    assert.equal(isPlainObject(val), false);
  }
  for (const val of [null, undefined, [], 'str', 1, true]) {
    assert.equal(isObjectRecord(val), false);
    assert.equal(isPlainObject(val), false);
  }
  assert.equal(MAX_SAFE_BIGINT, BigInt(Number.MAX_SAFE_INTEGER));
  assert.equal(parseUint256Input(0), 0n);
  assert.equal(parseUint256Input(0n), 0n);
  assert.equal(parseUint256Input('0'), 0n);
  assert.equal(parseUint256Input(MAX_UINT256), MAX_UINT256);
  assert.equal(parseUint256Input(MAX_UINT256 + 1n), undefined);
  assert.equal(parseUint256Input(-1), undefined);
  assert.equal(parseUint256Input(1.5), undefined);
  assert.equal(parseUint256Input('01'), undefined);
  assert.equal(parseUint256Input(Number.MAX_SAFE_INTEGER + 1), undefined);
  assert.equal(parsePositiveUint256Input(0), undefined);
  assert.equal(parsePositiveUint256Input(0n), undefined);
  assert.equal(parsePositiveUint256Input('0'), undefined);
  assert.equal(parsePositiveUint256Input(1), 1n);
  assert.equal(parsePositiveUint256Input(2n), 2n);
  assert.equal(parsePositiveUint256Input('3'), 3n);
});

test('openWalDatabase and buildAvaService reject invalid databasePath values before filesystem or RPC access', async () => {
  const validToken = 'a'.repeat(40);
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, index) => [name, toHex(BigInt(index + 1), { size: 20 })]),
  ) as CoreAddresses;
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const stubClient = {} as PublicClient;

  for (const badPath of ['', '   \t\n', 'bad\0path.sqlite', null, undefined, 123, []]) {
    assert.throws(
      () => openWalDatabase(badPath as string),
      /^Error: databasePath must be a non-empty string without null bytes$/,
    );
    await assert.rejects(
      () => buildAvaService({
        client: stubClient,
        sdk,
        databasePath: badPath as string,
        token: validToken,
      }),
      /^Error: databasePath must be a non-empty string without null bytes$/,
    );
  }
});

test('buildAvaService validates additionalSources is a plain object, rejects prototype keys, and rejects non-plain entries', async () => {
  const validToken = 'a'.repeat(40);
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, index) => [name, toHex(BigInt(index + 1), { size: 20 })]),
  ) as CoreAddresses;
  const correctionAddress = toHex(10n, { size: 20 });
  const executionAddress = toHex(11n, { size: 20 });
  const abis = new Map<string, Abi>(
    Object.entries(avaAbis).map(([name, abi]) => [addresses[name as keyof CoreAddresses].toLowerCase(), abi as Abi]),
  );
  abis.set(correctionAddress.toLowerCase(), correctionsAbi);
  abis.set(executionAddress.toLowerCase(), executionAbi);
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddress,
    EXECUTION: executionAddress,
  };
  const genesis = `0x${'33'.repeat(32)}` as Hex;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x0';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          return { number: '0x0', hash: genesis, parentHash: `0x${'00'.repeat(32)}`, transactions: [] };
        }
        if (method === 'eth_call') {
          const call = params[0] as { to: Address; data: Hex };
          const abi = abis.get(call.to.toLowerCase())!;
          const decoded = decodeFunctionData({ abi, data: call.data });
          return encodeFunctionResult({ abi, functionName: decoded.functionName, result: links[decoded.functionName]! });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const customAddr = toHex(99n, { size: 20 });

  for (const badAdditional of [null, [], new Map(), new Date(), 'bad', 123]) {
    await assert.rejects(
      () => buildAvaService({
        client,
        sdk,
        databasePath: ':memory:',
        token: validToken,
        additionalSources: badAdditional as never,
      }),
      /^Error: additionalSources must be a plain object$/,
    );
  }

  const protoPayload = JSON.parse(`{"__proto__":{"address":"${customAddr}","abi":[]}}`);
  for (const protoKeySources of [
    protoPayload,
    { constructor: { address: customAddr, abi: [] } },
    { prototype: { address: customAddr, abi: [] } },
    { toString: { address: customAddr, abi: [] } },
  ]) {
    await assert.rejects(
      () => buildAvaService({
        client,
        sdk,
        databasePath: ':memory:',
        token: validToken,
        additionalSources: protoKeySources as never,
      }),
      /^Error: Additional source cannot use a reserved property name$/,
    );
  }

  for (const badEntry of [null, 'bad', 42, [], new Date()]) {
    await assert.rejects(
      () => buildAvaService({
        client,
        sdk,
        databasePath: ':memory:',
        token: validToken,
        additionalSources: { custom: badEntry as never },
      }),
      /^Error: additionalSources entries must be plain objects$/,
    );
  }
});

test('finishTestArtifacts rejects non-object and malformed checkpoint JSON cleanly without TypeError', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-artifacts-guard-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const statePath = join(dir, 'state.json');
  const validHash = 'a'.repeat(64);
  await writeFile(statePath, 'payload');

  for (const badCheckpoint of ['null', '[]', '"str"', '123', JSON.stringify({ status: 'saved', sha256: [validHash] })]) {
    await writeFile(`${statePath}.checkpoint.json`, badCheckpoint);
    await assert.rejects(
      () => finishTestArtifacts({ passed: true, close: async () => {}, statePath }),
      /^Error: Test checkpoint is not sealed$/,
      badCheckpoint,
    );
  }
});
});
