import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { setImmediate as nextTurn, setTimeout as delay } from 'node:timers/promises';
import { createPublicClient, custom, encodeAbiParameters, encodeEventTopics, parseAbi, toHex, zeroHash } from 'viem';
import { AvaQuery } from '../src/query.js';

const hash = (number: bigint) => toHex(number + 1n, { size: 32 });
const sources = { fixture: { address: toHex(42n, { size: 20 }), abi: parseAbi(['event Empty(uint256 id)']) } };

test('sync rejects a wrong block height or malformed hash without advancing its checkpoint', async () => {
  let numberToMisreport: bigint | undefined;
  let malformedHash = false;
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') return '0x7a69';
    if (method === 'eth_blockNumber') return '0x1';
    if (method === 'eth_getLogs') return [];
    if (method === 'eth_getBlockByNumber') {
      const requested = BigInt((params as [string])[0]);
      const reported = requested === numberToMisreport ? requested + 1n : requested;
      return { number: toHex(reported), hash: malformedHash ? '0x01' : hash(requested), parentHash: requested ? hash(requested - 1n) : zeroHash,
        timestamp: '0x1', transactions: [] };
    }
    throw new Error(`unexpected RPC method ${method}`);
  } }, { retryCount: 0 }) });
  const query = new AvaQuery({ client, sources, databasePath: ':memory:', startBlock: 1n, expectedGenesisHash: hash(0n) });
  try {
    numberToMisreport = 0n;
    await assert.rejects(query.sync(), /inconsistent RPC block identity/);
    assert.equal(query.health().indexedBlock, undefined);

    numberToMisreport = undefined;
    malformedHash = true;
    await assert.rejects(query.sync(), /inconsistent RPC block identity/);
    assert.equal(query.health().indexedBlock, undefined);
    malformedHash = false;
    const completed = await query.sync();
    assert.equal(completed.indexedBlock, '1');
    assert.equal(completed.indexedBlockHash, hash(1n));

    numberToMisreport = 1n;
    await assert.rejects(query.sync(), /inconsistent RPC block identity/);
    assert.equal(query.health().status, 'unavailable');
    assert.equal(query.health().indexedBlockHash, completed.indexedBlockHash);
    assert.equal(query.health().lastSyncAt, completed.lastSyncAt);
    assert.deepEqual(query.events().items, []);

    numberToMisreport = undefined;
    assert.equal((await query.sync()).status, 'synced');
  } finally { query.close(); }
});

test('canonical event pagination survives a hash casing change and restart without reindexing history', async () => {
  const directory = await mkdtemp(resolve('.tmp/ava-query-hash-casing-'));
  const wireHash = (block: bigint) => toHex(0xaan + block, { size: 32 });
  const uppercase = (value: string) => `0x${value.slice(2).toUpperCase()}`;
  const topics = encodeEventTopics({ abi: sources.fixture.abi, eventName: 'Empty' });
  let uppercaseHeader = true;
  let logReads = 0;
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') return '0x7a69';
    if (method === 'eth_blockNumber') return '0x1';
    if (method === 'eth_getBlockByNumber') {
      const number = BigInt((params as [string])[0]);
      return { number: toHex(number), hash: uppercaseHeader && number === 1n ? uppercase(wireHash(number)) : wireHash(number),
        parentHash: wireHash(0n), timestamp: '0x1', transactions: [] };
    }
    if (method === 'eth_getLogs') {
      logReads++;
      const [{ blockHash }] = params as [{ blockHash: string }];
      return [0n, 1n].map(id => ({ address: sources.fixture.address, blockNumber: '0x1', blockHash,
        transactionHash: wireHash(2n), transactionIndex: '0x0', logIndex: toHex(id), removed: false,
        topics, data: encodeAbiParameters([{ type: 'uint256' }], [id]) }));
    }
    throw new Error(`unexpected RPC method ${method}`);
  } }, { retryCount: 0 }) });
  const options = { client, sources, databasePath: join(directory, 'query.sqlite'), startBlock: 1n };
  let query = new AvaQuery(options);
  try {
    await query.sync();
    const first = query.events({ limit: 1 });
    assert.deepEqual(first.items.map(item => item.args.id), ['0']);
    assert.ok(first.nextCursor);
    query.close();
    query = new AvaQuery(options);
    uppercaseHeader = false;

    assert.equal((await query.sync()).status, 'synced');
    assert.equal(logReads, 1, 'the restarted service must keep the existing canonical block and logs');
    const second = query.events({
      after: first.nextCursor, at: { blockNumber: 1n, blockHash: wireHash(1n) }, limit: 1,
    });
    assert.deepEqual(second.items.map(item => item.args.id), ['1']);
    assert.equal(second.nextCursor, undefined);
  } finally { query.close(); await rm(directory, { recursive: true, force: true }); }
});

test('failed catch-up drains started reads, keeps error order and leaves the window for retry', { timeout: 5000 }, async () => {
  let head = 1n;
  let fail = false;
  let settled = false;
  let releaseEarlier!: () => void;
  let reportLaterFailure!: () => void;
  const waitForRelease = new Promise<void>(resolve => { releaseEarlier = resolve; });
  const laterFailed = new Promise<void>(resolve => { reportLaterFailure = resolve; });
  const readHeights = new Set<bigint>();
  const topics = encodeEventTopics({ abi: sources.fixture.abi, eventName: 'Empty' });
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_chainId') return '0x7a69';
    if (method === 'eth_blockNumber') return toHex(head);
    if (method === 'eth_getLogs') {
      const number = BigInt((params as [{ blockHash: string }])[0].blockHash) - 1n;
      return [{ address: sources.fixture.address, blockNumber: toHex(number), blockHash: hash(number),
        transactionHash: hash(number + 100n), transactionIndex: '0x0', logIndex: '0x0', removed: false,
        topics, data: encodeAbiParameters([{ type: 'uint256' }], [number]) }];
    }
    if (method === 'eth_getBlockByNumber') {
      const number = BigInt((params as [string])[0]);
      readHeights.add(number);
      if (fail && number === 2n) {
        await waitForRelease;
        throw new Error('earlier block read failed');
      }
      if (fail && number === 3n) {
        reportLaterFailure();
        throw new Error('later block read failed');
      }
      return { number: toHex(number), hash: hash(number), parentHash: number ? hash(number - 1n) : zeroHash,
        timestamp: '0x1', transactions: [] };
    }
    throw new Error(`unexpected RPC method ${method}`);
  } }, { retryCount: 0 }) });
  const query = new AvaQuery({ client, sources, databasePath: ':memory:', startBlock: 1n, syncBatchSize: 96 });
  try {
    const before = await query.sync();
    head = 97n;
    fail = true;
    readHeights.clear();
    const rejected = assert.rejects(query.sync().finally(() => { settled = true; }), /earlier block read failed/);
    try {
      await laterFailed;
      await nextTurn();
      assert.equal(settled, false, 'sync must wait for the earlier read to settle');
    } finally {
      releaseEarlier();
      await rejected;
    }
    assert(!readHeights.has(head), 'a failed window must stop scheduling new reads');
    assert.equal(query.health().indexedBlock, before.indexedBlock);
    assert.equal(query.health().lastSyncAt, before.lastSyncAt);
    assert.deepEqual(query.events({ limit: 100 }).items.map(event => event.args.id), ['1']);

    fail = false;
    assert.equal((await query.sync()).indexedBlock, '97');
    assert.deepEqual(query.events({ limit: 100 }).items.map(event => event.args.id),
      Array.from({ length: 97 }, (_, i) => String(i + 1)));
  } finally { query.close(); }
});

test('unchanged canonical sync refreshes health in memory and preserves the durable checkpoint', async () => {
  const directory = await mkdtemp(resolve('.tmp/ava-query-checkpoint-'));
  let fail = false;
  const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (fail) throw new Error('RPC outage');
    if (method === 'eth_chainId') return '0x7a69';
    if (method === 'eth_blockNumber') return '0x1';
    if (method === 'eth_getLogs') return [];
    if (method === 'eth_getBlockByNumber') {
      const number = BigInt((params as [string])[0]);
      return { number: toHex(number), hash: hash(number), parentHash: number ? hash(number - 1n) : zeroHash,
        timestamp: '0x1', transactions: [] };
    }
    throw new Error(`unexpected RPC method ${method}`);
  } }, { retryCount: 0 }) });
  const options = { client, sources, databasePath: join(directory, 'query.sqlite') };
  let query = new AvaQuery(options);
  try {
    const completed = await query.sync();
    await delay(5);
    const warm = await query.sync();
    assert.equal(warm.status, 'synced');
    assert.equal(warm.indexedBlockHash, completed.indexedBlockHash);
    assert.notEqual(warm.lastSyncAt, completed.lastSyncAt);
    fail = true;
    await assert.rejects(query.sync(), /RPC outage/);
    assert.equal(query.health().status, 'unavailable');
    assert.equal(query.health().lastSyncAt, warm.lastSyncAt);
    query.close();
    query = new AvaQuery(options);
    assert.equal(query.health().status, 'not_synced');
    assert.equal(query.health().lastSyncAt, completed.lastSyncAt);
    fail = false;
    await delay(5);
    const recovered = await query.sync();
    assert.equal(recovered.status, 'synced');
    assert.notEqual(recovered.lastSyncAt, completed.lastSyncAt);
    assert.deepEqual(query.events().items, []);
  } finally { query.close(); await rm(directory, { recursive: true, force: true }); }
});

for (const withPriorSuccess of [false, true]) {
  test(`successful retry persists the completed checkpoint after ${withPriorSuccess ? 'advancing an existing index' : 'a failed first sync'} and restart`, async () => {
    const directory = await mkdtemp(resolve('.tmp/ava-query-partial-'));
    let head = withPriorSuccess ? 1n : 3n;
    let failPostCommit = false, headBlockReads = 0;
    const client = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
      if (method === 'eth_chainId') return '0x7a69';
      if (method === 'eth_blockNumber') return toHex(head);
      if (method === 'eth_getLogs') {
        const number = BigInt((params as [{ blockHash: string }])[0].blockHash) - 1n;
        return [{ address: sources.fixture.address, blockNumber: toHex(number), blockHash: hash(number),
          transactionHash: hash(number + 100n), transactionIndex: '0x0', logIndex: '0x0', removed: false,
          topics: encodeEventTopics({ abi: sources.fixture.abi, eventName: 'Empty' }),
          data: encodeAbiParameters([{ type: 'uint256' }], [number]) }];
      }
      if (method === 'eth_getBlockByNumber') {
        const number = BigInt((params as [string])[0]);
        if (number === 3n) headBlockReads++;
        return { number: toHex(number), hash: hash(number), parentHash: number ? hash(number - 1n) : zeroHash,
          timestamp: '0x1', transactions: [] };
      }
      throw new Error(`unexpected RPC method ${method}`);
    } }, { retryCount: 0 }) });
    const options = {
      client,
      sources,
      databasePath: join(directory, 'query.sqlite'),
      syncBatchSize: 2,
      onCommitted: (health: { indexedBlock?: string }) => {
        if (failPostCommit && health.indexedBlock === '3') throw new Error('post-commit checkpoint outage');
      },
    };
    let query = new AvaQuery(options);
    try {
      const prior = withPriorSuccess ? await query.sync() : query.health();
      await delay(5);
      head = 3n;
      headBlockReads = 0;
      failPostCommit = true;
      await assert.rejects(query.sync(), /post-commit checkpoint outage/);
      // Block 3 was read once during fetchWindow and once for window tail verification (no redundant post-commit read).
      assert.equal(headBlockReads, 2);
      assert.equal(query.health().status, 'unavailable');
      assert.equal(query.health().indexedBlock, '3');
      assert.equal(query.health().lastSyncAt, prior.lastSyncAt);
      assert.deepEqual(query.events().items.map(event => event.args.id), ['0', '1', '2', '3']);
      query.close();
      query = new AvaQuery(options);
      assert.equal(query.health().lastSyncAt, prior.lastSyncAt);
      assert.equal(query.health().indexedBlock, '3');
      failPostCommit = false;
      const recovered = await query.sync();
      assert.equal(recovered.status, 'synced');
      assert.ok(recovered.lastSyncAt);
      assert.notEqual(recovered.lastSyncAt, prior.lastSyncAt);
      await delay(5);
      const warm = await query.sync();
      assert.notEqual(warm.lastSyncAt, recovered.lastSyncAt);
      query.close();
      query = new AvaQuery(options);
      assert.equal(query.health().lastSyncAt, recovered.lastSyncAt);
      assert.deepEqual(query.events().items.map(event => event.args.id), ['0', '1', '2', '3']);
    } finally { query.close(); await rm(directory, { recursive: true, force: true }); }
  });
}
