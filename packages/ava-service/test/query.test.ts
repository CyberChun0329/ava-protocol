import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { statSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { gunzipSync } from 'node:zlib';
import { createPublicClient, custom, getAddress, keccak256, stringToHex, decodeFunctionData, encodeFunctionResult, encodeAbiParameters, encodeEventTopics, parseAbi, zeroHash, type Abi, type Address, type Hex, type PublicClient } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { correctionsAbi, kernelAbi, requestsAbi } from '@ava-protocol/sdk';
import { AvaQuery, QueryCursorError, QueryFilterError } from '../src/query.js';
import { indexSourceEvents, normalizeEventAbi } from '../src/query-decoder.ts';
import { MAX_UINT256 } from '../src/chain-policy.ts';
import { isRangeLimitError, isTransientRateLimitError } from '../src/query-rpc.ts';
import { decodeCursorPayload, encodeCursorPayload, openWalDatabase } from '../src/sqlite.ts';
import { finishTestArtifacts } from '../src/test-artifacts.ts';
import { artifact, localChain, type LocalChain } from '../src/local-chain.ts';

// Ephemeral test account for synthetic fixture addresses and logs.
const account = privateKeyToAccount(generatePrivateKey());
let chain: LocalChain;
let client: PublicClient;
let wallet: LocalChain['wallets'][number];
let address: Address;
let abi: Abi;
let directory: string;
const key = (s: string) => keccak256(stringToHex(s));
const sources = () => ({ applications: { address, abi } });
const options = (file: string) => ({ client, databasePath: resolve(directory, file), sources: sources() });

before(async () => {
  const parent = resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp');
  await mkdir(parent, { recursive: true });
  directory = await mkdtemp(resolve(parent, 'query-test-'));
  chain = await localChain();
  client = chain.client;
  assert.equal(client.pollingInterval, 50);
  wallet = chain.wallets[0];
  const appRegistry = await artifact('AVAApplicationRegistry');
  abi = appRegistry.abi;
  const hash = await wallet.deployContract({ abi, bytecode: appRegistry.bytecode.object, args: [wallet.account.address], account: wallet.account, chain: foundry });
  address = (await client.waitForTransactionReceipt({ hash })).contractAddress!;
});
after(async () => {
  try { await chain?.close(); }
  finally { if (directory) await rm(directory, { recursive: true, force: true }); }
});

async function register(name: string) {
  const hash = await wallet.writeContract({ address, abi, functionName: 'registerApplication',
    args: [key(name), key('identity'), key('authority'), wallet.account.address, `local:${name}`], account: wallet.account, chain: foundry });
  return client.waitForTransactionReceipt({ hash });
}

test('sync decodes deployed events, persists its cursor, and reopens idempotently', async () => {
  const query = new AvaQuery(options('persistent.sqlite'));
  assert.equal(query.health().status, 'not_synced');
  const receipt = await register('persistent-app');
  const health = await query.sync();
  assert.equal(health.status, 'synced');
  assert.equal(health.chainId, 31337);
  assert.equal(health.indexedBlock, receipt.blockNumber.toString());
  const page = query.events({ event: 'ApplicationRegistered' });
  assert.equal(page.items.length, 1);
  assert.equal(page.items[0].args.appId, key('persistent-app'));
  assert.equal(page.items[0].args.uri, 'local:persistent-app');
  assert.equal(page.items[0].transactionHash, receipt.transactionHash);
  assert.equal(page.items[0].blockHash, receipt.blockHash);
  query.close();
  const reopened = new AvaQuery(options('persistent.sqlite'));
  await reopened.sync();
  assert.deepEqual(reopened.events({ event: 'ApplicationRegistered' }), page);
  reopened.close();
});

test('event configuration preserves history and cursors when a read-only ABI getter is added', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  await register('getter-compatible-a');
  await register('getter-compatible-b');
  const settings = { ...options('getter-compatible.sqlite'), startBlock };
  const query = new AvaQuery(settings);
  await query.sync();
  const health = query.health();
  const history = query.events();
  const first = query.events({ limit: 1 });
  assert(first.nextCursor);
  const continuation = query.events({ after: first.nextCursor, limit: 1 });
  query.close();
  const extended = [...abi, ...parseAbi(['function configurationVersion() view returns (uint256)'])];
  const reopened = new AvaQuery({ ...settings, sources: { applications: { address, abi: extended } } });
  try {
    assert.equal(reopened.health().indexedBlockHash, health.indexedBlockHash);
    assert.equal(reopened.health().lastSyncAt, health.lastSyncAt);
    assert.deepEqual(reopened.events(), history);
    assert.deepEqual(reopened.events({ limit: 1 }), first);
    assert.deepEqual(reopened.events({ after: first.nextCursor, limit: 1 }), continuation);
    await register('getter-compatible-c');
    await reopened.sync();
    assert.equal(reopened.events({ event: 'ApplicationRegistered' }).items.length, 3);
    assert.deepEqual(reopened.events({ after: first.nextCursor, limit: 1 }), continuation);
  } finally { reopened.close(); }
});

test('event configuration upgrades legacy full ABI metadata only for the same source and event decoder', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  await register('legacy-config-a');
  await register('legacy-config-b');
  const settings = { ...options('legacy-config.sqlite'), startBlock };
  const query = new AvaQuery(settings);
  await query.sync();
  const health = query.health();
  const history = query.events();
  const first = query.events({ limit: 1 });
  assert(first.nextCursor);
  const continuation = query.events({ after: first.nextCursor, limit: 1 });
  query.close();
  // Migration input: the previous format stored the entire supplied contract ABI.
  const legacy = new DatabaseSync(settings.databasePath);
  legacy.prepare("UPDATE q_meta SET value = ? WHERE key = 'config'").run(JSON.stringify({
    startBlock: startBlock.toString(), confirmations: 1,
    // Event decoding uses only the event portion of the ABI.
    sources: { applications: { address: address.toLowerCase(), abi: [...abi, { type: 'function' }] } },
  }));
  legacy.close();
  const changedIndexing = abi.map(item => item.type === 'event' && item.name === 'ApplicationRegistered'
    ? { ...item, inputs: item.inputs.map((input, index) => index === 0 ? { ...input, indexed: !input.indexed } : input) }
    : item);
  const changedParameter = abi.map(item => item.type === 'event' && item.name === 'ApplicationRegistered'
    ? { ...item, inputs: item.inputs.map((input, index) => index === 0 ? { ...input, name: 'differentAppId' } : input) }
    : item);
  const incompatibleSources: Record<string, { address: Address; abi: Abi }>[] = [
    { applications: { address: account.address, abi } },
    { applications: { address, abi: changedIndexing } },
    { applications: { address, abi: changedParameter } },
    { renamed: { address, abi } },
  ];
  for (const sources of incompatibleSources) {
    assert.throws(() => new AvaQuery({ ...settings, sources }), /configuration mismatch/);
  }
  assert.throws(() => new AvaQuery({ ...settings, startBlock: startBlock + 1n }), /configuration mismatch/);
  assert.throws(() => new AvaQuery({ ...settings, confirmations: 2 }), /configuration mismatch/);
  const extended = [...abi, ...parseAbi(['function configurationVersion() view returns (uint256)'])];
  const reopened = new AvaQuery({ ...settings, sources: { applications: { address, abi: extended } } });
  try {
    assert.equal(reopened.health().indexedBlockHash, health.indexedBlockHash);
    assert.equal(reopened.health().lastSyncAt, health.lastSyncAt);
    assert.deepEqual(reopened.events(), history);
    assert.deepEqual(reopened.events({ limit: 1 }), first);
    assert.deepEqual(reopened.events({ after: first.nextCursor, limit: 1 }), continuation);
    await reopened.sync();
    assert.deepEqual(reopened.events(), history);
  } finally { reopened.close(); }
  const again = new AvaQuery(settings);
  try {
    await again.sync();
    assert.deepEqual(again.events({ limit: 1 }), first);
    assert.deepEqual(again.events({ after: first.nextCursor, limit: 1 }), continuation);
  } finally { again.close(); }
});

test('event configuration rejects malformed or unmatched legacy metadata without replacing indexed history', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  await register('invalid-config');
  const settings = { ...options('invalid-config.sqlite'), startBlock };
  const query = new AvaQuery(settings);
  await query.sync();
  const first = query.events({ limit: 1 });
  assert(first.nextCursor);
  const continuation = query.events({ after: first.nextCursor, limit: 1 });
  query.close();
  const valid = { startBlock: startBlock.toString(), confirmations: 1,
    sources: { applications: { address: address.toLowerCase(), abi } } };
  for (const value of [
    '{', 'null',
    JSON.stringify({ ...valid, sources: { applications: { address: address.toLowerCase(), abi: [{}] } } }),
    JSON.stringify({ ...valid, sources: { applications: { address: address.toLowerCase(), abi: [...abi, { type: 'event' }] } } }),
    JSON.stringify({ ...valid, sources: { applications: { address: address.toLowerCase(), abi: [{ type: 'unknown' }, ...abi] } } }),
    JSON.stringify({ ...valid, unexpected: true }),
  ]) {
    const fixture = new DatabaseSync(settings.databasePath);
    fixture.prepare("UPDATE q_meta SET value = ? WHERE key = 'config'").run(value);
    fixture.close();
    assert.throws(() => new AvaQuery(settings), /configuration mismatch/);
  }
  const restored = new DatabaseSync(settings.databasePath);
  restored.prepare("UPDATE q_meta SET value = ? WHERE key = 'config'").run(JSON.stringify(valid));
  restored.close();
  const reopened = new AvaQuery(settings);
  try {
    await reopened.sync();
    assert.deepEqual(reopened.events({ limit: 1 }), first);
    assert.deepEqual(reopened.events({ after: first.nextCursor, limit: 1 }), continuation);
  } finally { reopened.close(); }
});

test('event filters and pagination preserve deterministic block/log ordering', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  await register('page-a');
  await register('page-b');
  const query = new AvaQuery({ ...options('pages.sqlite'), startBlock });
  await query.sync();
  const first = query.events({ limit: 1 });
  assert.equal(first.items.length, 1);
  assert.equal(first.items[0].event, 'ApplicationRegistered');
  assert(first.nextCursor);
  const second = query.events({ limit: 1, after: first.nextCursor });
  assert.equal(second.items[0].event, 'ApplicationAdminChanged');
  assert.equal(second.items[0].blockNumber, first.items[0].blockNumber);
  assert(second.items[0].logIndex > first.items[0].logIndex);
  assert.equal(query.events({ source: 'unknown' }).items.length, 0);
  assert.equal(query.events({ event: 'ApplicationRegistered' }).items.length, 2);
  const latest = query.events({ fromBlock: BigInt(second.items[0].blockNumber) + 1n });
  assert.equal(latest.items.length, 2);
  assert.throws(() => query.events({ after: first.nextCursor, event: 'ApplicationRegistered' }), /cursor/);
  assert.throws(() => query.events({ limit: 0 }), /limit/);
  const otherIndex = new AvaQuery({ ...options('other-pages.sqlite'), startBlock });
  await otherIndex.sync();
  assert.throws(() => otherIndex.events({ after: first.nextCursor }), /cursor/);
  otherIndex.close();
  const altered = JSON.parse(Buffer.from(first.nextCursor!, 'base64url').toString());
  altered.l = 9999;
  assert.throws(() => query.events({ after: Buffer.from(JSON.stringify(altered)).toString('base64url') }), /cursor/);
  query.close();
});

test('app-scoped event pages retain their filter and cursor across restart', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  await register('scoped-page-a');
  await register('scoped-page-b');
  const settings = { ...options('app-pages.sqlite'), startBlock };
  const query = new AvaQuery(settings);
  await query.sync();
  const first = query.events({ appId: key('scoped-page-a'), limit: 1 });
  assert.equal(first.items[0].args.appId, key('scoped-page-a'));
  assert(first.nextCursor);
  assert.throws(() => query.events({ appId: key('scoped-page-b'), after: first.nextCursor }), /cursor/);
  query.close();
  const reopened = new AvaQuery(settings);
  try {
    await reopened.sync();
    const second = reopened.events({ appId: key('scoped-page-a'), after: first.nextCursor, limit: 1 });
    assert.equal(second.items.length, 1);
    assert.equal(second.items[0].args.appId, key('scoped-page-a'));
    assert.equal(second.items[0].event, 'ApplicationAdminChanged');
    assert.equal(second.nextCursor, undefined);
    assert.equal(reopened.events({ appId: key('scoped-page-b') }).items.length, 2);
  } finally { reopened.close(); }
});

test('fixed correction events get canonical app attribution and exclude lookalikes from case pages', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  const snapshot = await client.request({ method: 'evm_snapshot', params: [] } as never) as string;
  const accepted = [await register('correction-a1'), await register('correction-b1'), await register('correction-a2')];
  const appIds = [key('correction-app-a'), key('correction-app-b'), key('correction-app-a')];
  const lookalike = '0x0000000000000000000000000000000000000abc' as Address;
  const fixture = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method === 'eth_call') {
      const [call, point] = params as [{ to: Address; data: Hex }, { blockHash: Hex; requireCanonical: boolean }];
      assert.equal(call.to.toLowerCase(), address.toLowerCase());
      const decoded = decodeFunctionData({ abi: correctionsAbi, data: call.data });
      assert.equal(decoded.functionName, 'getCase');
      const id = (decoded.args as readonly bigint[])[0];
      const index = Number(id - 1n);
      assert.deepEqual(point, { blockHash: accepted[index].blockHash, requireCanonical: true });
      return encodeFunctionResult({ abi: correctionsAbi, functionName: 'getCase', result: {
        id, origin: account.address, input: { kind: 1, appId: appIds[index], workflowKey: key('workflow'),
          packageId: 1n, targetPackageId: 1n, sourceStateId: 1n, originCaseId: id, targetId: id,
          originalTargetVersion: 1n, filingEvidenceId: 1n, challengerSubjectId: zeroHash,
          originalActor: account.address, challenger: account.address, affectedActor: account.address },
        acceptedAt: 1n, reviewId: 0n,
      } });
    }
    const result = await client.request({ method, params } as never);
    if (method !== 'eth_getLogs' || !Array.isArray(result)) return result;
    return (result as Record<string, unknown>[]).filter(log => log.logIndex === '0x0').flatMap(log => {
      const index = accepted.findIndex(receipt => receipt.blockHash === log.blockHash);
      if (index < 0) return [];
      const event = { ...log, topics: encodeEventTopics({ abi: correctionsAbi, eventName: 'CaseAccepted',
        args: { caseId: BigInt(index + 1), origin: account.address, originCaseId: BigInt(index + 1) } }),
        data: encodeAbiParameters([{ type: 'uint8' }], [1]),
      };
      return index === 0 ? [event, { ...event, address: lookalike, logIndex: '0x7',
        topics: encodeEventTopics({ abi: correctionsAbi, eventName: 'CaseAccepted',
          args: { caseId: 999n, origin: account.address, originCaseId: 999n } }) }] : [event];
    });
  } }, { retryCount: 0 }) });
  const settings = { client: fixture, startBlock, databasePath: resolve(directory, 'correction-pages.sqlite'),
    sources: { corrections: { address, abi: correctionsAbi }, lookalike: { address: lookalike, abi: correctionsAbi } } };
  const filter = { source: 'corrections', event: 'CaseAccepted', appId: appIds[0], limit: 1 };
  let query = new AvaQuery(settings);
  try {
    await query.sync();
    const first = query.events(filter);
    assert.deepEqual(first.items.map(event => event.args.caseId), ['1']);
    assert(first.nextCursor);
    assert.equal(query.events({ source: 'lookalike', event: 'CaseAccepted' }).items[0].args.appId, undefined);
    assert.throws(() => query.events({ ...filter, appId: appIds[1], after: first.nextCursor }), /cursor/);
    query.close();
    query = new AvaQuery(settings);
    await query.sync();
    const second = query.events({ ...filter, after: first.nextCursor });
    assert.deepEqual(second.items.map(event => event.args.caseId), ['3']);
    assert.equal(second.nextCursor, undefined);
    assert.deepEqual(query.events({ ...filter, appId: appIds[1] }).items.map(event => event.args.caseId), ['2']);
    await client.request({ method: 'evm_revert', params: [snapshot] } as never);
    await query.sync();
    assert.throws(() => query.events({ ...filter, after: first.nextCursor }), /cursor/);
  } finally { query.close(); }
});

test('a shorter reverted chain removes orphan events and rejects their cursors', async () => {
  const query = new AvaQuery(options('reorg.sqlite'));
  await query.sync();
  const snapshot = await client.request({ method: 'evm_snapshot', params: [] } as never) as string;
  const receipt = await register('orphan-a');
  await register('orphan-b');
  await query.sync();
  const orphanPage = query.events({ fromBlock: receipt.blockNumber, limit: 1 });
  assert(orphanPage.nextCursor);
  assert.equal(orphanPage.items[0].args.appId, key('orphan-a'));
  await client.request({ method: 'evm_revert', params: [snapshot] } as never);
  const shortened = await query.sync();
  assert(BigInt(shortened.indexedBlock!) < receipt.blockNumber);
  assert.equal(query.events({ fromBlock: receipt.blockNumber }).items.length, 0);
  assert.throws(() => query.events({ fromBlock: receipt.blockNumber, after: orphanPage.nextCursor }), /cursor/);
  const replacement = await register('replacement');
  await query.sync();
  const events = query.events({ fromBlock: replacement.blockNumber, event: 'ApplicationRegistered' }).items;
  assert.equal(events.length, 1);
  assert.equal(events[0].args.appId, key('replacement'));
  assert.notEqual(events[0].blockHash, receipt.blockHash);
  assert.throws(() => query.events({ fromBlock: receipt.blockNumber, after: orphanPage.nextCursor }), /cursor/);
  query.close();
});

test('confirmation horizon indexes only eligible contiguous blocks', async () => {
  const query = new AvaQuery({ ...options('confirmations.sqlite'), confirmations: 2 });
  const receipt = await register('confirmation-app');
  const first = await query.sync();
  assert.equal(first.indexedBlock, (receipt.blockNumber - 1n).toString());
  assert.equal(query.events({ fromBlock: receipt.blockNumber }).items.length, 0);
  await client.request({ method: 'evm_mine', params: [] } as never);
  const second = await query.sync();
  assert.equal(second.indexedBlock, receipt.blockNumber.toString());
  assert.equal(query.events({ fromBlock: receipt.blockNumber, event: 'ApplicationRegistered' }).items[0].args.appId, key('confirmation-app'));
  query.close();
});

test('persistent chain and configuration identity cannot be silently repointed', async () => {
  const query = new AvaQuery(options('identity.sqlite'));
  await query.sync();
  query.close();
  assert.throws(() => new AvaQuery({ ...options('identity.sqlite'), confirmations: 2 }), /configuration mismatch/);
  assert.throws(() => new AvaQuery({ ...options('identity.sqlite'), startBlock: 1n }), /configuration mismatch/);
  assert.throws(() => new AvaQuery({ ...options('identity.sqlite'), sources: { changed: { address, abi } } }), /configuration mismatch/);
  const reopened = new AvaQuery(options('identity.sqlite'));
  await client.request({ method: 'anvil_setChainId', params: [31338] } as never);
  try {
    await assert.rejects(reopened.sync(), /chain identity mismatch/);
    assert.equal(reopened.health().status, 'unavailable');
  } finally {
    await client.request({ method: 'anvil_setChainId', params: [31337] } as never);
    reopened.close();
  }
});

test('history catch-up prefetches a bounded window and preserves application ordering', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  for (const name of ['window-a', 'window-b', 'window-c', 'window-d']) await register(name);
  let active = 0, peak = 0;
  const bounded = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method !== 'eth_getLogs') return client.request({ method, params } as never);
    active++; peak = Math.max(peak, active);
    try { await delay(10); return await client.request({ method, params } as never); }
    finally { active--; }
  } }, { retryCount: 0 }) });
  const query = new AvaQuery({ ...options('window.sqlite'), client: bounded, startBlock, syncBatchSize: 2 });
  try {
    await query.sync();
    assert.equal(peak, 2, 'overlap RPCs without fetching more than the configured window');
    assert.equal(active, 0);
    assert.deepEqual(query.events({ event: 'ApplicationRegistered' }).items.map(event => event.args.appId),
      ['window-a', 'window-b', 'window-c', 'window-d'].map(key));
  } finally { query.close(); }
});

test('a failed catch-up window retains its complete predecessor and recovers without duplicate history', async () => {
  const first = await register('checkpoint-a');
  const committed = await register('checkpoint-b');
  const failed = await register('checkpoint-c');
  const last = await register('checkpoint-d');
  const names = ['checkpoint-a', 'checkpoint-b', 'checkpoint-c', 'checkpoint-d'];
  let blockedHash: Hex | undefined = failed.blockHash;
  let active = 0;
  const unstable = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method !== 'eth_getLogs') return client.request({ method, params } as never);
    active++;
    try {
      await delay(5);
      if (blockedHash && (params as [{ blockHash: Hex }])[0].blockHash === blockedHash) throw new Error('window outage');
      return await client.request({ method, params } as never);
    } finally { active--; }
  } }, { retryCount: 0 }) });
  const query = new AvaQuery({ ...options('checkpoint.sqlite'), client: unstable, startBlock: first.blockNumber,
    syncBatchSize: 2 });
  try {
    await assert.rejects(query.sync(), /window outage/);
    assert.equal(active, 0, 'failed window drains its bounded readers');
    const interrupted = query.health();
    assert.equal(interrupted.status, 'unavailable');
    assert.equal(interrupted.indexedBlock, committed.blockNumber.toString());
    assert.equal(interrupted.lastSyncAt, undefined);
    assert.equal(query.events({ fromBlock: failed.blockNumber }).items.length, 0);
    assert.deepEqual(query.events({ event: 'ApplicationRegistered' }).items.map(event => event.args.appId), names.slice(0, 2).map(key));
    blockedHash = undefined;
    const recovered = await query.sync();
    assert.equal(recovered.status, 'synced');
    assert.equal(recovered.indexedBlock, last.blockNumber.toString());
    assert.deepEqual(query.events({ event: 'ApplicationRegistered' }).items.map(event => event.args.appId), names.map(key));

    const next = await register('checkpoint-after');
    blockedHash = next.blockHash;
    await assert.rejects(query.sync(), /window outage/);
    assert.equal(active, 0);
    const stalled = query.health();
    assert.equal(stalled.status, 'unavailable');
    assert.equal(stalled.indexedBlock, recovered.indexedBlock);
    assert.equal(stalled.lastSyncAt, recovered.lastSyncAt);
    assert.equal(query.events({ fromBlock: next.blockNumber }).items.length, 0);
    blockedHash = undefined;
    const synced = await query.sync();
    assert.equal(synced.status, 'synced');
    assert.equal(synced.indexedBlock, next.blockNumber.toString());
    assert.deepEqual(query.events({ event: 'ApplicationRegistered' }).items.map(event => event.args.appId),
      [...names, 'checkpoint-after'].map(key));
  } finally { query.close(); }
});

test('replacement at the same height rolls back to the common ancestor', async () => {
  const query = new AvaQuery(options('same-height.sqlite'));
  await query.sync();
  const snapshot = await client.request({ method: 'evm_snapshot', params: [] } as never) as string;
  const orphan = await register('same-height-orphan');
  await query.sync();
  await client.request({ method: 'evm_revert', params: [snapshot] } as never);
  const replacement = await register('same-height-replacement');
  assert.equal(replacement.blockNumber, orphan.blockNumber);
  assert.notEqual(replacement.blockHash, orphan.blockHash);
  await query.sync();
  const page = query.events({ fromBlock: orphan.blockNumber, event: 'ApplicationRegistered' });
  assert.deepEqual(page.items.map(item => item.args.appId), [key('same-height-replacement')]);
  query.close();
});

test('a branch change during log fetching never commits mixed-branch events', async () => {
  let replaceDuringFetch = false;
  let snapshot: string;
  const racing = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    const result = await client.request({ method, params } as never);
    if (replaceDuringFetch && method === 'eth_getLogs') {
      replaceDuringFetch = false;
      await client.request({ method: 'evm_revert', params: [snapshot] } as never);
      await register('racing-replacement');
    }
    return result;
  } }, { retryCount: 0 }) });
  const query = new AvaQuery({ ...options('racing.sqlite'), client: racing });
  const before = await query.sync();
  snapshot = await client.request({ method: 'evm_snapshot', params: [] } as never) as string;
  const orphan = await register('racing-orphan');
  replaceDuringFetch = true;
  await assert.rejects(query.sync(), /chain changed while fetching logs/);
  assert.equal(query.health().status, 'unavailable');
  assert.equal(query.health().indexedBlock, before.indexedBlock);
  assert.equal(query.events({ fromBlock: orphan.blockNumber }).items.length, 0);
  await query.sync();
  assert.deepEqual(query.events({ fromBlock: orphan.blockNumber, event: 'ApplicationRegistered' }).items.map(item => item.args.appId), [key('racing-replacement')]);
  query.close();
});

test('event pages enforce the maximum size without losing continuation', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  const baseNonce = await client.getTransactionCount({ address: wallet.account.address, blockTag: 'pending' });
  await client.request({ method: 'evm_setAutomine', params: [false] } as never);
  try {
    const hashes = await Promise.all(Array.from({ length: 51 }, (_, i) =>
      wallet.writeContract({
        address, abi, functionName: 'registerApplication',
        args: [key(`bounded-${i}`), key('identity'), key('authority'), wallet.account.address, `local:bounded-${i}`],
        account: wallet.account, chain: foundry, nonce: baseNonce + i,
      })));
    await client.request({ method: 'evm_mine', params: [] } as never);
    const lastReceipt = await client.waitForTransactionReceipt({ hash: hashes[hashes.length - 1]! });
    assert.equal(lastReceipt.status, 'success');
  } finally {
    await client.request({ method: 'evm_setAutomine', params: [true] } as never);
  }
  const query = new AvaQuery({ ...options('bounded.sqlite'), startBlock });
  await query.sync();
  const first = query.events({ limit: 500 });
  assert.equal(first.items.length, 100);
  assert(first.nextCursor);
  const second = query.events({ limit: 500, after: first.nextCursor });
  assert.equal(second.items.length, 2);
  assert.equal(second.nextCursor, undefined);
  assert.equal(query.events().items.length, 50);
  query.close();
});

test('application events with Core event names cannot invent protocol recognition IDs', async () => {
  const auxiliaryAbi = parseAbi(['event RecognisedStateFormed(uint256 indexed id,uint256 indexed governedObjectId,bytes32 indexed appId,uint256 packageId,uint8 stage,uint8 status,uint256 transitionId,address createdBy)']);
  const auxiliary = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    const result = await client.request({ method, params } as never);
    if (method !== 'eth_getLogs' || !Array.isArray(result)) return result;
    // An app may emit the same signature as Core. The external RPC fixture supplies its event;
    // only the configured Core emitter is allowed to identify actual protocol records.
    return (result as Record<string, unknown>[]).map(log => ({ ...log,
      topics: encodeEventTopics({ abi: auxiliaryAbi, eventName: 'RecognisedStateFormed',
        args: { id: 999n, governedObjectId: 999n, appId: key('auxiliary-app') } }),
      data: encodeAbiParameters([{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' },
        { type: 'uint256' }, { type: 'address' }], [1n, 2, 5, 1n, account.address]),
    }));
  } }, { retryCount: 0 }) });
  await register('auxiliary-event-collision');
  const query = new AvaQuery({ client: auxiliary, databasePath: resolve(directory, 'emitter.sqlite'),
    sources: { auxiliaryApp: { address, abi: auxiliaryAbi } } });
  try {
    await query.sync();
    assert.ok(query.events({ event: 'RecognisedStateFormed' }).items.length > 0);
    assert.deepEqual(query.ids('recognitions', key('auxiliary-app')), []);
  } finally { query.close(); }
});

test('record ID pages enumerate over 100 records of each kind with canonical app-scoped event cursors', async () => {
  const snapshot = await client.request({ method: 'evm_snapshot', params: [] } as never) as string;
  const receipt = await register('record-pages-anchor');
  const appId = key('record-pages-app'), otherApp = key('record-pages-other-app');
  const requestAddress = '0x0000000000000000000000000000000000000123' as Address;
  const kinds = ['objects', 'recognitions', 'requests'] as const;
  const fixture = createPublicClient({ cacheTime: 0, transport: custom({ request: async ({ method, params }) => {
    if (method !== 'eth_getLogs') return client.request({ method, params } as never);
    if ((params as [{ blockHash: Hex }])[0].blockHash !== receipt.blockHash) return [];
    return Array.from({ length: 104 }, (_, index) => {
      const id = BigInt(index + 1), scopedApp = index === 103 ? otherApp : appId;
      const common = { blockHash: receipt.blockHash, blockNumber: `0x${receipt.blockNumber.toString(16)}`,
        transactionHash: receipt.transactionHash, transactionIndex: '0x0', removed: false };
      return [{ ...common, address, logIndex: `0x${(index * 3).toString(16)}`,
        topics: encodeEventTopics({ abi: kernelAbi, eventName: 'GovernedObjectRegistered',
          args: { id, appId: scopedApp, objectTypeKey: key('object') } }),
        data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' },
          { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }],
        [key('commitment'), 0n, key('subject'), 1n, key('authority'), account.address]),
      }, { ...common, address, logIndex: `0x${(index * 3 + 1).toString(16)}`,
        topics: encodeEventTopics({ abi: kernelAbi, eventName: 'RecognisedStateFormed',
          args: { id, governedObjectId: id, appId: scopedApp } }),
        data: encodeAbiParameters([{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' },
          { type: 'uint256' }, { type: 'address' }], [1n, 2, 5, 1n, account.address]),
      }, { ...common, address: requestAddress, logIndex: `0x${(index * 3 + 2).toString(16)}`,
        topics: encodeEventTopics({ abi: requestsAbi, eventName: 'RequestCreated',
          args: { requestId: id, recognisedStateId: id, appId: scopedApp } }),
        data: encodeAbiParameters([{ type: 'address' }], [account.address]),
      }];
    }).flat();
  } }, { retryCount: 0 }) });
  const settings = { client: fixture, databasePath: resolve(directory, 'record-pages.sqlite'),
    startBlock: receipt.blockNumber,
    sources: { kernel: { address, abi: kernelAbi }, requests: { address: requestAddress, abi: requestsAbi } } };
  let query = new AvaQuery(settings);
  try {
    await query.sync();
    const expected = Array.from({ length: 103 }, (_, index) => String(index + 1));
    for (const kind of kinds) {
      for (let limit = 1; limit <= 100; limit++) {
        const ids: string[] = [];
        let after: string | undefined;
        do {
          const page = query.idsPage(kind, { appId, limit, after });
          assert(page.items.length <= limit);
          ids.push(...page.items); after = page.nextCursor;
        } while (after);
        assert.deepEqual(ids, expected, `${kind}, page size ${limit}`);
      }
      assert.deepEqual(query.ids(kind, appId, 500), expected.slice(0, 100));
      assert.deepEqual(query.ids(kind, appId), expected.slice(0, 50));
      assert.deepEqual(query.idsPage(kind, { appId: otherApp }).items, ['104']);
      const first = query.idsPage(kind, { appId, limit: 1 });
      assert(first.nextCursor);
      assert.throws(() => query.idsPage(kind, { appId: otherApp, after: first.nextCursor }), /cursor/);
      const otherKind = kinds.find(value => value !== kind)!;
      assert.throws(() => query.idsPage(otherKind, { appId, after: first.nextCursor }), /cursor/);
    }
    const first = query.idsPage('objects', { appId, limit: 1 });
    const eventPage = query.events({ source: 'kernel', event: 'GovernedObjectRegistered', appId, limit: 1 });
    assert.equal(first.nextCursor, eventPage.nextCursor, 'the existing event cursor format is reused');
    const cursors = kinds.map(kind => query.idsPage(kind, { appId, limit: 1 }).nextCursor!);
    query.close(); query = new AvaQuery(settings); await query.sync();
    for (const [index, kind] of kinds.entries()) {
      assert.deepEqual(query.idsPage(kind, { appId, after: cursors[index], limit: 1 }).items, ['2']);
    }
    await client.request({ method: 'evm_revert', params: [snapshot] } as never);
    await query.sync();
    for (const [index, kind] of kinds.entries()) {
      assert.throws(() => query.idsPage(kind, { appId, after: cursors[index] }), /cursor/);
    }
  } finally { query.close(); }
});

test('transient RPC detection anchors HTTP status codes so block numbers 429 and 503 preserve range bisection', () => {
  const blockRangeErr = new Error('block range 429 to 503 exceeds max results');
  assert.equal(isTransientRateLimitError(blockRangeErr), false);
  assert.equal(isRangeLimitError(blockRangeErr), true);

  for (const transientText of [
    'HTTP 429: too many calls',
    'HTTP status 503',
    'status code: 429',
    'error code=503',
    'Service Unavailable',
    'too many requests',
    'rate limit exceeded',
  ]) {
    const err = new Error(transientText);
    assert.equal(isTransientRateLimitError(err), true, transientText);
    assert.equal(isRangeLimitError(err), false, transientText);
  }
});

test('openWalDatabase applies 0600 permissions to database and WAL sidecars and rejects invalid appId filters', () => {
  const dbPath = resolve(directory, 'perms-direct.sqlite');
  const db = openWalDatabase(dbPath, { synchronous: 'FULL' });
  try {
    db.exec('CREATE TABLE IF NOT EXISTS sample (id INTEGER PRIMARY KEY)');
    db.prepare('INSERT INTO sample (id) VALUES (1)').run();
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        const mode = statSync(`${dbPath}${suffix}`).mode & 0o777;
        assert.equal(mode, 0o600, `${dbPath}${suffix} mode should be 0600`);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT' || suffix === '') throw error;
      }
    }
  } finally {
    db.close();
  }

  const query = new AvaQuery(options('app-id-filter.sqlite'));
  try {
    assert.throws(() => query.events({ appId: '0x1234' as Hex }), QueryFilterError);
    assert.throws(() => query.events({ appId: 'not-hex' as Hex }), QueryFilterError);
  } finally {
    query.close();
  }
});

test('iterateSourceEvents reuses prepared statements safely across early return, sequential, and interleaved scans', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  await register('iter-a');
  await register('iter-b');
  const query = new AvaQuery({ ...options('iter-reuse.sqlite'), startBlock });
  try {
    await query.sync();
    // Early return before first next() must not leak the reusable slot.
    const unused = query.iterateSourceEvents('applications');
    unused.return?.();
    const seq1 = [...query.iterateSourceEvents('applications')];
    const seq2 = [...query.iterateSourceEvents('applications')];
    assert.equal(seq1.length, 4);
    assert.deepEqual(seq2, seq1);

    // Interleaved all/from iterators and sourceEvents() must not corrupt each other's cursors.
    const iterA = query.iterateSourceEvents('applications');
    const iterB = query.iterateSourceEvents('applications');
    const fromA = query.iterateSourceEvents('applications', startBlock);
    const fromB = query.iterateSourceEvents('applications', startBlock);
    const firstA = iterA.next();
    const firstB = iterB.next();
    const firstFromA = fromA.next();
    const firstFromB = fromB.next();
    const allSync = query.sourceEvents('applications');
    const fromSync = query.sourceEvents('applications', startBlock);
    assert.equal(firstA.done, false);
    assert.equal(firstB.done, false);
    assert.equal(firstFromA.done, false);
    assert.equal(firstFromB.done, false);
    assert.equal(allSync.length, 4);
    assert.equal(fromSync.length, 4);
    assert.deepEqual([firstA.value, ...iterA], seq1);
    assert.deepEqual([firstB.value, ...iterB], seq1);
    assert.deepEqual([firstFromA.value, ...fromA], seq1);
    assert.deepEqual([firstFromB.value, ...fromB], seq1);
  } finally {
    query.close();
  }
});

test('range mode drops effectiveRangeSpan to 1 on 2-block limit errors and probes recovery periodically', async () => {
  const zeroBloom = `0x${'00'.repeat(256)}` as Hex;
  const blockHash = (n: bigint) => `0x${n.toString(16).padStart(64, '0')}` as Hex;
  const rangeCalls: [bigint, bigint][] = [];
  let head = 4n;
  const rangeClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return `0x${head.toString(16)}`;
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [Hex])[0]);
          return {
            number: `0x${n.toString(16)}`,
            hash: blockHash(n),
            parentHash: n === 0n ? zeroHash : blockHash(n - 1n),
            logsBloom: zeroBloom,
            timestamp: `0x${(1_700_000_000n + n).toString(16)}`,
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ fromBlock?: Hex; toBlock?: Hex; blockHash?: Hex }];
          if (filter.fromBlock !== undefined && filter.toBlock !== undefined) {
            rangeCalls.push([BigInt(filter.fromBlock), BigInt(filter.toBlock)]);
            throw new Error('range getLogs not supported');
          }
          return [];
        }
        throw new Error(`Unexpected RPC method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const query = new AvaQuery({
    client: rangeClient,
    databasePath: resolve(directory, 'range-span-1.sqlite'),
    sources: sources(),
    logFetchMode: 'range',
    syncBatchSize: 4,
    startBlock: 1n,
  });
  try {
    await query.sync();
    assert.deepEqual(rangeCalls, [[1n, 4n], [1n, 2n]]);
    assert.equal(query.health().syncMetrics?.effectiveRangeSpan, 1);

    // 15 more 4-block windows stay in span=1 without issuing range RPCs.
    for (let w = 2; w <= 16; w += 1) {
      head = BigInt(w * 4);
      await query.sync();
    }
    assert.equal(rangeCalls.length, 2);

    // Window 17 probes a 2-block range and drops back to 1 on rejection.
    head = 68n;
    await query.sync();
    assert.deepEqual(rangeCalls, [[1n, 4n], [1n, 2n], [65n, 66n]]);
    assert.equal(query.health().syncMetrics?.effectiveRangeSpan, 1);
  } finally {
    query.close();
  }
});

test('finishTestArtifacts hashes archived checkpoint bytes inside pipeline', async () => {
  const statePath = resolve(directory, 'checkpoint.json');
  const payload = Buffer.from(JSON.stringify({ best_block_number: '1', blocks: {} }).repeat(64), 'utf8');
  const sha256 = createHash('sha256').update(payload).digest('hex');
  await writeFile(statePath, payload, { mode: 0o600 });
  await writeFile(`${statePath}.checkpoint.json`, JSON.stringify({ status: 'saved', sha256 }), { mode: 0o600 });
  await finishTestArtifacts({ passed: true, close: async () => {}, statePath });
  const archived = await readFile(`${statePath}.gz`);
  assert.deepEqual(gunzipSync(archived), payload);
  await assert.rejects(readFile(statePath), { code: 'ENOENT' });
});

test('decodeCursor matches block hashes case-insensitively across provider hex-case changes and rejects malformed hashes', async () => {
  const startBlock = await client.getBlockNumber({ cacheTime: 0 }) + 1n;
  await register('cursor-case-a');
  await register('cursor-case-b');
  const dbPath = resolve(directory, 'cursor-case.sqlite');
  let query = new AvaQuery({ ...options('cursor-case.sqlite'), startBlock });
  await query.sync();
  const first = query.events({ limit: 1 });
  assert.ok(first.nextCursor);
  const expectedNext = query.events({ after: first.nextCursor, limit: 1 });
  assert.equal(expectedNext.items.length, 1);
  query.close();

  // Simulate re-indexing the same canonical block from a provider returning uppercase hex hashes.
  const db = new DatabaseSync(dbPath);
  try {
    db.exec("UPDATE q_blocks SET hash = '0x' || upper(substr(hash, 3))");
  } finally {
    db.close();
  }
  query = new AvaQuery({ ...options('cursor-case.sqlite'), startBlock });
  try {
    const resumed = query.events({ after: first.nextCursor, limit: 1 });
    assert.equal(resumed.items.length, 1);
    assert.equal(resumed.items[0]!.transactionHash, expectedNext.items[0]!.transactionHash);

    const payload = decodeCursorPayload(first.nextCursor, 4096) as Record<string, unknown>;
    const upperCursor = encodeCursorPayload({ ...payload, h: `0x${String(payload.h).slice(2).toUpperCase()}` });
    assert.equal(query.events({ after: upperCursor, limit: 1 }).items[0]!.transactionHash, expectedNext.items[0]!.transactionHash);

    const badHashCursor = encodeCursorPayload({ ...payload, h: '0x1234' });
    assert.throws(() => query.events({ after: badHashCursor, limit: 1 }), QueryCursorError);
  } finally {
    query.close();
  }
});

describe('AvaQuery isolated SQLite and range-classification checks', { concurrency: 4 }, () => {
test('isRangeLimitError requires range/log-limit wording for -32005 and classifies rate-limit -32005 as transient', () => {
  for (const transientMsg of [
    'rate exceeded',
    'request count exceeded',
    'Your app has exceeded its compute units per second capacity',
  ]) {
    const err = Object.assign(new Error(transientMsg), { code: -32005 });
    assert.equal(isTransientRateLimitError(err), true, transientMsg);
    assert.equal(isRangeLimitError(err), false, transientMsg);
  }

  const genericLimitCodeErr = Object.assign(new Error('server overloaded'), { code: -32005 });
  assert.equal(isRangeLimitError(genericLimitCodeErr), false);

  for (const rangeMsg of [
    'eth_getLogs block range exceeds max',
    'query returned more than 10000 results',
    'limit exceeded',
  ]) {
    const err = Object.assign(new Error(rangeMsg), { code: -32005 });
    assert.equal(isTransientRateLimitError(err), false, rangeMsg);
    assert.equal(isRangeLimitError(err), true, rangeMsg);
  }
});

test('AvaQuery refreshes SQLite stats during bulk ingestion so queries keep using q_events_arg_delegate', async () => {
  const delegationAddress = '0x00000000000000000000000000000000000000d9' as Address;
  const delegationTestAbi = parseAbi([
    'event DelegatedActionExecuted(uint256 indexed mandateId, address indexed delegate, bytes32 indexed appId)',
  ]);
  const appId = key('bulk-delegate-app');
  const zeroBloom = `0x${'00'.repeat(256)}` as Hex;
  const blockHash = (n: bigint) => `0x${(n + 1n).toString(16).padStart(64, '0')}` as Hex;
  const totalBlocks = 100n;
  const eventsPerBlock = 20;
  let head = 0n;

  const mockClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return `0x${head.toString(16)}`;
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [Hex])[0]);
          return {
            number: `0x${n.toString(16)}`,
            hash: blockHash(n),
            parentHash: n === 0n ? zeroHash : blockHash(n - 1n),
            logsBloom: zeroBloom,
            timestamp: `0x${(1_700_000_000n + n).toString(16)}`,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [{ blockHash: bh }] = params as [{ blockHash: Hex }];
          const n = BigInt(bh) - 1n;
          if (n === 0n) return [];
          const logs = [];
          for (let i = 0; i < eventsPerBlock; i += 1) {
            const idx = Number(n - 1n) * eventsPerBlock + i + 1;
            const delegate = `0x${idx.toString(16).padStart(40, '0')}` as Address;
            logs.push({
              address: delegationAddress,
              blockHash: bh,
              blockNumber: `0x${n.toString(16)}`,
              transactionHash: `0x${idx.toString(16).padStart(64, '0')}` as Hex,
              transactionIndex: `0x${i.toString(16)}`,
              logIndex: `0x${i.toString(16)}`,
              removed: false,
              topics: encodeEventTopics({
                abi: delegationTestAbi,
                eventName: 'DelegatedActionExecuted',
                args: { mandateId: BigInt(idx), delegate, appId },
              }),
              data: '0x',
            });
          }
          return logs;
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const dbPath = resolve(directory, 'bulk-delegate-stats.sqlite');
  const query = new AvaQuery({
    client: mockClient,
    databasePath: dbPath,
    syncBatchSize: 50,
    sources: {
      delegation: {
        address: delegationAddress,
        abi: delegationTestAbi,
        indexedArgs: ['mandateId', 'delegate', 'appId'],
      },
    },
  });
  try {
    // First sync runs on an empty database (block 0 only), creating indexes with empty stats.
    await query.sync();
    // Bulk-ingest 2,000 events across blocks 1..100 without reopening or closing.
    head = totalBlocks;
    await query.sync();

    const expectedDelegate = getAddress(`0x${(1500).toString(16).padStart(40, '0')}`);
    const expectedIndex = `q_events_arg_${keccak256(stringToHex(JSON.stringify(['delegation', 'delegate']))).slice(2)}`;
    // Warm the query plan shape once via the public API.
    const found = query.events({
      source: 'delegation',
      event: 'DelegatedActionExecuted',
      arg: { name: 'delegate', value: expectedDelegate },
      order: 'desc',
      limit: 50,
    });
    assert.equal(found.items.length, 1);

    const db = (query as unknown as { db: DatabaseSync }).db;
    const planRows = db.prepare(
      `EXPLAIN QUERY PLAN SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'delegation' AND e.event = ? AND CASE json_type(args, '$.delegate') WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' ELSE CAST(json_extract(args, '$.delegate') AS TEXT) END = ? ORDER BY e.height DESC, e.log_index DESC LIMIT 51`,
    ).all('DelegatedActionExecuted', expectedDelegate) as { detail?: string }[];
    const plan = planRows.map(r => r.detail ?? '').join(' | ');
    assert.ok(plan.includes(expectedIndex), `expected query plan to use ${expectedIndex}, got: ${plan}`);
    assert.doesNotMatch(plan, /TEMP B-TREE/i, `unexpected TEMP B-TREE: ${plan}`);
  } finally {
    query.close();
  }
});

test('checkpointWalTruncate runs PRAGMA optimize before truncating so close leaves an empty or absent WAL', async () => {
  const delegationAddress = '0x00000000000000000000000000000000000000d7' as Address;
  const delegationTestAbi = parseAbi([
    'event DelegatedActionExecuted(uint256 indexed mandateId, address indexed delegate, bytes32 indexed appId)',
  ]);
  const appId = key('wal-optimize-app');
  const zeroBloom = `0x${'00'.repeat(256)}` as Hex;
  const blockHash = (n: bigint) => `0x${(n + 100n).toString(16).padStart(64, '0')}` as Hex;
  let head = 0n;

  const mockClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return `0x${head.toString(16)}`;
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [Hex])[0]);
          return {
            number: `0x${n.toString(16)}`,
            hash: blockHash(n),
            parentHash: n === 0n ? zeroHash : blockHash(n - 1n),
            logsBloom: zeroBloom,
            timestamp: `0x${(1_700_000_000n + n).toString(16)}`,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [{ blockHash: bh }] = params as [{ blockHash: Hex }];
          const n = BigInt(bh) - 100n;
          if (n === 0n) return [];
          const logs = [];
          for (let i = 0; i < 20; i += 1) {
            const idx = Number(n - 1n) * 20 + i + 1;
            logs.push({
              address: delegationAddress,
              blockHash: bh,
              blockNumber: `0x${n.toString(16)}`,
              transactionHash: `0x${(idx + 5000).toString(16).padStart(64, '0')}` as Hex,
              transactionIndex: `0x${i.toString(16)}`,
              logIndex: `0x${i.toString(16)}`,
              removed: false,
              topics: encodeEventTopics({
                abi: delegationTestAbi,
                eventName: 'DelegatedActionExecuted',
                args: { mandateId: BigInt(idx), delegate: `0x${idx.toString(16).padStart(40, '0')}` as Address, appId },
              }),
              data: '0x',
            });
          }
          return logs;
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const dbPath = resolve(directory, 'wal-optimize-shutdown.sqlite');
  const query = new AvaQuery({
    client: mockClient,
    databasePath: dbPath,
    syncBatchSize: 20,
    sources: {
      delegation: {
        address: delegationAddress,
        abi: delegationTestAbi,
        indexedArgs: ['mandateId', 'delegate', 'appId'],
      },
    },
  });
  let closed = false;
  try {
    // Sync empty genesis first so sqlite_stat1 starts empty, then ingest 200 events (below mid-sync threshold).
    await query.sync();
    head = 10n;
    await query.sync();

    const targetDelegate = getAddress(`0x${(120).toString(16).padStart(40, '0')}`);
    assert.equal(query.events({
      source: 'delegation',
      event: 'DelegatedActionExecuted',
      arg: { name: 'delegate', value: targetDelegate },
      order: 'desc',
      limit: 50,
    }).items.length, 1);

    // checkpointWalTruncate must execute PRAGMA optimize (populating sqlite_stat1) before truncating the WAL.
    query.checkpointWalTruncate();
    const db = (query as unknown as { db: DatabaseSync }).db;
    const hasStatTable = Boolean(
      db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_stat1'").get(),
    );
    assert.equal(hasStatTable, true, 'PRAGMA optimize must run inside checkpointWalTruncate before WAL truncation');
    const statRow = db.prepare("SELECT 1 FROM sqlite_stat1 WHERE tbl = 'q_events' LIMIT 1").get();
    assert.ok(statRow, 'sqlite_stat1 must contain q_events entries before close');

    const assertWalEmptyOrAbsent = (stage: string) => {
      let walSize = 0;
      try {
        walSize = statSync(`${dbPath}-wal`).size;
      } catch (error) {
        assert.equal((error as NodeJS.ErrnoException).code, 'ENOENT');
      }
      assert.equal(walSize, 0, `WAL must be absent or 0 bytes ${stage}`);
    };
    assertWalEmptyOrAbsent('immediately after checkpointWalTruncate');

    query.close();
    closed = true;

    assertWalEmptyOrAbsent('after checkpointWalTruncate + close');
  } finally {
    if (!closed) query.close();
  }
});

test('latestAnchoredBatchEvent uses q_events_offchain_batch_root without scan or temp B-tree and matches newest exact batch', async () => {
  const anchorAddress = '0x00000000000000000000000000000000000000a7' as Address;
  const anchorEventAbi = parseAbi([
    'event OffchainBatchAnchored(uint256 indexed batchId, bytes32 indexed appId, bytes32 indexed workflowKey, uint256 packageId, bytes32 batchRoot, uint32 leafCount, address anchoredBy)',
  ]);
  const appId = key('batch-root-app');
  const otherAppId = key('batch-root-other-app');
  const workflowKey = key('batch-root-wf');
  const otherWorkflowKey = key('batch-root-other-wf');
  const targetRoot = key('batch-root-target');
  const zeroBloom = `0x${'00'.repeat(256)}` as Hex;
  const blockHash = (n: bigint) => `0x${(n + 200n).toString(16).padStart(64, '0')}` as Hex;

  const blockEvents = new Map<bigint, Array<{
    batchId: bigint; appId: Hex; workflowKey: Hex; packageId: bigint; batchRoot: Hex; leafCount: number;
  }>>();
  for (let i = 1; i <= 20; i += 1) {
    blockEvents.set(BigInt(i), [{
      batchId: BigInt(i), appId, workflowKey, packageId: 1n, batchRoot: key(`other-root-${i}`), leafCount: 3,
    }]);
  }
  blockEvents.set(21n, [
    { batchId: 21n, appId, workflowKey, packageId: 1n, batchRoot: targetRoot, leafCount: 3 },
    { batchId: 22n, appId, workflowKey, packageId: 1n, batchRoot: targetRoot, leafCount: 3 },
  ]);
  blockEvents.set(22n, [
    { batchId: 23n, appId, workflowKey, packageId: 2n, batchRoot: targetRoot, leafCount: 3 },
    { batchId: 24n, appId, workflowKey, packageId: 1n, batchRoot: targetRoot, leafCount: 4 },
    { batchId: 25n, appId: otherAppId, workflowKey, packageId: 1n, batchRoot: targetRoot, leafCount: 3 },
    { batchId: 26n, appId, workflowKey: otherWorkflowKey, packageId: 1n, batchRoot: targetRoot, leafCount: 3 },
  ]);

  const mockClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x16';
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [Hex])[0]);
          return {
            number: `0x${n.toString(16)}`,
            hash: blockHash(n),
            parentHash: n === 0n ? zeroHash : blockHash(n - 1n),
            logsBloom: zeroBloom,
            timestamp: `0x${(1_700_000_000n + n).toString(16)}`,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [{ blockHash: bh }] = params as [{ blockHash: Hex }];
          const n = BigInt(bh) - 200n;
          const entries = blockEvents.get(n) ?? [];
          return entries.map((entry, idx) => ({
            address: anchorAddress,
            blockHash: bh,
            blockNumber: `0x${n.toString(16)}`,
            transactionHash: `0x${(Number(n) * 100 + idx + 1).toString(16).padStart(64, '0')}` as Hex,
            transactionIndex: `0x${idx.toString(16)}`,
            logIndex: `0x${idx.toString(16)}`,
            removed: false,
            topics: encodeEventTopics({
              abi: anchorEventAbi,
              eventName: 'OffchainBatchAnchored',
              args: { batchId: entry.batchId, appId: entry.appId, workflowKey: entry.workflowKey },
            }),
            data: encodeAbiParameters(
              [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
              [entry.packageId, entry.batchRoot, entry.leafCount, account.address],
            ),
          }));
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const dbPath = resolve(directory, 'offchain-batch-root-index.sqlite');
  const query = new AvaQuery({
    client: mockClient,
    databasePath: dbPath,
    syncBatchSize: 50,
    sources: {
      offchainAnchor: { address: anchorAddress, abi: anchorEventAbi },
    },
  });
  try {
    await query.sync();
    // Inject newer rows at canonical block 22 with null and non-scalar JSON fields and confirm they are excluded.
    const db = (query as unknown as { db: DatabaseSync }).db;
    const insertEvent = db.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');
    const invalidRows: Array<{ logIndex: number; args: Record<string, unknown> }> = [
      { logIndex: 86, args: { batchId: '1\u0000abc', appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 87, args: { batchId: '00', appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 88, args: { batchId: 1.5, appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 89, args: { batchId: '', appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 90, args: { batchId: 'abc', appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 91, args: { batchId: '-1', appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 92, args: { batchId: -1, appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 93, args: { batchId: '01', appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 94, args: { batchId: (1n << 256n).toString(), appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 95, args: { batchId: null, appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 96, args: { batchId: true, appId, workflowKey, packageId: true, batchRoot: targetRoot, leafCount: true } },
      { logIndex: 97, args: { batchId: false, appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 98, args: { batchId: [], appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
      { logIndex: 99, args: { batchId: {}, appId, workflowKey, packageId: '1', batchRoot: targetRoot, leafCount: 3 } },
    ];
    for (const row of invalidRows) {
      insertEvent.run(
        '22'.padStart(78, '0'),
        row.logIndex,
        'offchainAnchor',
        anchorAddress.toLowerCase(),
        'OffchainBatchAnchored',
        JSON.stringify(row.args),
        `0x${row.logIndex.toString(16).padStart(2, '0').repeat(32)}`,
      );
    }
    // Boolean packageId/leafCount must not coerce to 1 or 0 even when batchId is a valid string.
    const booleanScalarRoot = key('boolean-scalar-root');
    insertEvent.run(
      '22'.padStart(78, '0'),
      100,
      'offchainAnchor',
      anchorAddress.toLowerCase(),
      'OffchainBatchAnchored',
      JSON.stringify({ batchId: '99', appId, workflowKey, packageId: true, batchRoot: booleanScalarRoot, leafCount: true }),
      `0x${'a1'.repeat(32)}`,
    );
    insertEvent.run(
      '22'.padStart(78, '0'),
      101,
      'offchainAnchor',
      anchorAddress.toLowerCase(),
      'OffchainBatchAnchored',
      JSON.stringify({ batchId: '100', appId, workflowKey, packageId: false, batchRoot: booleanScalarRoot, leafCount: false }),
      `0x${'a2'.repeat(32)}`,
    );

    const matched = query.latestAnchoredBatchEvent('offchainAnchor', {
      batchRoot: `0x${targetRoot.slice(2).toUpperCase()}` as Hex,
      appId: `0x${appId.slice(2).toUpperCase()}` as Hex,
      workflowKey,
      packageId: '1',
      leafCount: 3,
    });
    assert.ok(matched);
    assert.equal(matched.args.batchId, '22');
    assert.equal(matched.blockNumber, '21');

    // Booleans true/false must not match numeric 1/0.
    assert.equal(query.latestAnchoredBatchEvent('offchainAnchor', {
      batchRoot: booleanScalarRoot,
      appId,
      workflowKey,
      packageId: 1n,
      leafCount: 1,
    }), undefined);
    assert.equal(query.latestAnchoredBatchEvent('offchainAnchor', {
      batchRoot: booleanScalarRoot,
      appId,
      workflowKey,
      packageId: 0n,
      leafCount: 0,
    }), undefined);

    // Valid JSON integer fields still match.
    const integerRoot = key('integer-scalar-root');
    insertEvent.run(
      '22'.padStart(78, '0'),
      102,
      'offchainAnchor',
      anchorAddress.toLowerCase(),
      'OffchainBatchAnchored',
      JSON.stringify({ batchId: 30, appId, workflowKey, packageId: 1, batchRoot: integerRoot, leafCount: 3 }),
      `0x${'a3'.repeat(32)}`,
    );
    const matchedInt = query.latestAnchoredBatchEvent('offchainAnchor', {
      batchRoot: integerRoot,
      appId,
      workflowKey,
      packageId: '1',
      leafCount: 3,
    });
    assert.ok(matchedInt);
    assert.equal(matchedInt.args.batchId, 30);
    assert.equal(matchedInt.blockNumber, '22');

    // Valid canonical boundary values (0, "0", MAX_UINT256) match.
    for (const [idx, validBatchId] of [[103, 0], [104, '0'], [105, MAX_UINT256.toString()]] as const) {
      const boundaryRoot = key(`boundary-batch-root-${idx}`);
      insertEvent.run(
        '22'.padStart(78, '0'),
        idx,
        'offchainAnchor',
        anchorAddress.toLowerCase(),
        'OffchainBatchAnchored',
        JSON.stringify({ batchId: validBatchId, appId, workflowKey, packageId: '1', batchRoot: boundaryRoot, leafCount: 3 }),
        `0x${idx.toString(16).padStart(2, '0').repeat(32)}`,
      );
      const matchedBoundary = query.latestAnchoredBatchEvent('offchainAnchor', {
        batchRoot: boundaryRoot,
        appId,
        workflowKey,
        packageId: '1',
        leafCount: 3,
      });
      assert.ok(matchedBoundary, `expected boundary batchId ${String(validBatchId)} to match`);
      assert.equal(matchedBoundary.args.batchId, validBatchId);
    }

    assert.equal(query.latestAnchoredBatchEvent('offchainAnchor', {
      batchRoot: key('unmatched-root'),
      appId,
      workflowKey,
      packageId: 1n,
      leafCount: 3,
    }), undefined);
    assert.throws(() => query.latestAnchoredBatchEvent('offchainAnchor', {
      batchRoot: '0x1234' as Hex,
      appId,
      workflowKey,
      packageId: 1n,
      leafCount: 3,
    }), QueryFilterError);
    for (const badPackageId of [-1n, 1n << 256n]) {
      assert.throws(() => query.latestAnchoredBatchEvent('offchainAnchor', {
        batchRoot: targetRoot,
        appId,
        workflowKey,
        packageId: badPackageId,
        leafCount: 3,
      }), QueryFilterError);
    }

    const latestBatchSql = (query as unknown as { stmtLatestAnchoredBatch: { sourceSQL: string } }).stmtLatestAnchoredBatch.sourceSQL;
    const planRows = db.prepare(`EXPLAIN QUERY PLAN ${latestBatchSql}`)
      .all('offchainAnchor', targetRoot.toLowerCase(), appId.toLowerCase(), workflowKey.toLowerCase(), '1', '3') as { detail?: string }[];
    const plan = planRows.map(r => r.detail ?? '').join(' | ');
    assert.ok(plan.includes('q_events_offchain_batch_root'), `expected q_events_offchain_batch_root, got: ${plan}`);
    assert.doesNotMatch(plan, /\bSCAN\b/i, `unexpected table scan: ${plan}`);
    assert.doesNotMatch(plan, /TEMP B-TREE/i, `unexpected TEMP B-TREE: ${plan}`);
  } finally {
    query.close();
  }
});
});

test('AvaQuery rejects coercible non-string hex, address, and filter inputs with QueryFilterError', async () => {
  const validHash = `0x${'aa'.repeat(32)}` as Hex;
  const validAddress = `0x${'bb'.repeat(20)}` as Address;
  const coercibleHashValues: unknown[] = [
    [validHash],
    { toString: () => validHash },
    123,
    null,
  ];
  const coercibleAddressValues: unknown[] = [
    [validAddress],
    { toString: () => validAddress },
    123,
    null,
  ];

  const query = new AvaQuery(options('non-string-guards.sqlite'));
  try {
    await query.sync();
    const health = query.health();
    const indexedBlock = health.indexedBlock;
    assert.ok(indexedBlock !== undefined && health.indexedBlockHash !== undefined);

    for (const badFilter of [null, undefined, 42, 'bad']) {
      assert.throws(
        () => query.latestAnchoredBatchEvent('applications', badFilter as never),
        QueryFilterError,
      );
    }
    for (const bad of coercibleHashValues) {
      assert.throws(
        () => query.latestAnchoredBatchEvent('applications', {
          batchRoot: bad as Hex,
          appId: validHash,
          workflowKey: validHash,
          packageId: 1n,
          leafCount: 1,
        }),
        QueryFilterError,
      );
      assert.throws(
        () => query.latestAnchoredBatchEvent('applications', {
          batchRoot: validHash,
          appId: bad as Hex,
          workflowKey: validHash,
          packageId: 1n,
          leafCount: 1,
        }),
        QueryFilterError,
      );
      assert.throws(
        () => query.latestAnchoredBatchEvent('applications', {
          batchRoot: validHash,
          appId: validHash,
          workflowKey: bad as Hex,
          packageId: 1n,
          leafCount: 1,
        }),
        QueryFilterError,
      );
      assert.throws(() => query.eventsByReceiptDigest('applications', bad as Hex), QueryFilterError);
      assert.throws(() => query.sourceEventsAtBlock('applications', 'ApplicationRegistered', 0n, 10, bad as Hex), QueryFilterError);
      assert.throws(() => query.appEventsInWindow('applications', 'ApplicationRegistered', bad as Hex), QueryFilterError);
      assert.throws(() => query.governedObjectIdsInWindow(bad as Hex), QueryFilterError);
      assert.throws(() => query.requestCreatedSummariesInWindow(bad as Hex), QueryFilterError);
      assert.throws(() => query.events({ appId: bad as Hex }), QueryFilterError);
      assert.throws(() => query.events({ workflowKey: bad as Hex }), QueryFilterError);
      assert.throws(() => query.idsPage('objects', { appId: bad as Hex }), QueryFilterError);
      assert.throws(() => query.correctionCaseIdsPage({ appId: bad as Hex }), QueryFilterError);
      assert.throws(
        () => query.events({ at: { blockNumber: BigInt(indexedBlock), blockHash: bad as Hex } }),
        QueryFilterError,
      );
    }
    for (const badAddress of coercibleAddressValues) {
      assert.throws(
        () => query.events({ source: 'applications', expectedSourceAddress: badAddress as Address }),
        QueryFilterError,
      );
    }
    for (const badFilter of [null, [], 'bad', 42]) {
      assert.throws(() => query.events(badFilter as never), QueryFilterError);
      assert.throws(() => query.idsPage('objects', badFilter as never), QueryFilterError);
      assert.throws(() => query.correctionCaseIdsPage(badFilter as never), QueryFilterError);
      assert.throws(
        () => query.appEventsInWindow('applications', 'ApplicationRegistered', validHash, badFilter as never),
        QueryFilterError,
      );
      assert.throws(
        () => query.requestCreatedSummariesInWindow(validHash, badFilter as never),
        QueryFilterError,
      );
    }
    for (const badBlock of [null, 'abc', -1n, MAX_UINT256 + 1n]) {
      assert.throws(
        () => query.events({ fromBlock: badBlock as bigint }),
        err => err instanceof QueryFilterError && /fromBlock must be nonnegative/.test(err.message),
      );
      assert.throws(() => query.events({ before: { blockNumber: badBlock as bigint, logIndex: 0 } }), QueryFilterError);
      assert.throws(() => query.events({ at: { blockNumber: badBlock as bigint, blockHash: health.indexedBlockHash! } }), QueryFilterError);
      assert.throws(() => query.sourceEvents('applications', badBlock as bigint), QueryFilterError);
      assert.throws(() => query.iterateSourceEvents('applications', badBlock as bigint), QueryFilterError);
      assert.throws(() => query.sourceEventsAtBlock('applications', 'ApplicationRegistered', badBlock as bigint), QueryFilterError);
      assert.throws(() => query.appEventsInWindow('applications', 'ApplicationRegistered', validHash, { fromBlock: badBlock as bigint }), QueryFilterError);
      assert.throws(() => query.appEventsInWindow('applications', 'ApplicationRegistered', validHash, { toBlock: badBlock as bigint }), QueryFilterError);
      assert.throws(() => query.recognisedStateFormedEvent(1n, badBlock as bigint), QueryFilterError);
      assert.throws(() => query.recognisedStateFormedMeta(1n, badBlock as bigint), QueryFilterError);
      assert.throws(() => query.recognisedStateFormedMetaForStates([1n], badBlock as bigint), QueryFilterError);
      assert.throws(() => query.recognisedStatesFormedForObject(1n, badBlock as bigint), QueryFilterError);
      assert.throws(() => query.recognisedStateIdsFormedForObjects([1n], badBlock as bigint), QueryFilterError);
    }
    assert.throws(
      () => query.events({ limit: null as unknown as number }),
      err => err instanceof QueryFilterError && /limit must be a positive integer/.test(err.message),
    );
    assert.throws(() => query.events({ order: null as unknown as 'asc' }), QueryFilterError);
    assert.throws(() => query.events({ source: null as unknown as string }), QueryFilterError);
    assert.throws(() => query.events({ event: null as unknown as string }), QueryFilterError);
    assert.throws(() => query.events({ arg: null as unknown as { name: string; value: string } }), QueryFilterError);
    assert.throws(() => query.events({ before: null as unknown as { blockNumber: bigint; logIndex: number } }), QueryFilterError);
    assert.throws(() => query.events({ at: null as unknown as { blockNumber: bigint; blockHash: Hex } }), QueryFilterError);
    assert.throws(() => query.sourceEvents(null as unknown as string), QueryFilterError);
    assert.throws(() => query.iterateSourceEvents(null as unknown as string), QueryFilterError);
    assert.throws(() => query.eventsByReceiptDigest(null as unknown as string, validHash), QueryFilterError);
    assert.throws(() => query.sourceEventsAtBlock(null as unknown as string, 'ApplicationRegistered', 0n), QueryFilterError);
    assert.throws(() => query.sourceEventsAtBlock('applications', null as unknown as string, 0n), QueryFilterError);
    assert.throws(
      () => query.appEventsInWindow('applications', 'ApplicationRegistered', validHash, { limit: null as unknown as number }),
      QueryFilterError,
    );
    assert.throws(() => query.recognisedStateIdsFormedForObjects(['abc' as unknown as bigint]), QueryFilterError);
    assert.throws(() => query.recognisedStateIdsFormedForObjects(null as unknown as bigint[]), QueryFilterError);
    assert.throws(() => query.recognisedStateFormedMetaForStates(null as unknown as bigint[]), QueryFilterError);
    assert.throws(() => query.recognisedStateFormedEvent(MAX_UINT256 + 1n), QueryFilterError);
    assert.throws(() => query.requestEventsByRequestId(null as unknown as 'RequestCreated', 1n), QueryFilterError);
  } finally {
    query.close();
  }

  for (const badStartBlock of [null, MAX_UINT256 + 1n]) {
    assert.throws(
      () => new AvaQuery({ ...options('bad-start-block.sqlite'), startBlock: badStartBlock as unknown as bigint }),
      /invalid startBlock or confirmations/,
    );
  }

  for (const [label, blockOverride, headOverride, expectedErr] of [
    ['parent-arr', { parentHash: [zeroHash] }, '0x0', /^Error: inconsistent RPC block identity$/],
    ['parent-short', { parentHash: '0x1234' }, '0x0', /^Error: inconsistent RPC block identity$/],
    ['head-overflow', { parentHash: zeroHash }, `0x${(MAX_UINT256 + 1n).toString(16)}`, /^Error: inconsistent RPC block height$/],
  ] as const) {
    const badBlockClient = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method }) => {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_blockNumber') return headOverride;
          if (method === 'eth_getBlockByNumber') {
            return {
              number: '0x0',
              hash: validHash,
              ...blockOverride,
              timestamp: '0x1',
              transactions: [],
            };
          }
          throw new Error(`Unexpected RPC ${method}`);
        },
      }, { retryCount: 0 }),
    });
    const badQuery = new AvaQuery({
      client: badBlockClient,
      databasePath: resolve(directory, `bad-rpc-${label}.sqlite`),
      sources: sources(),
    });
    try {
      await assert.rejects(() => badQuery.sync(), expectedErr);
    } finally {
      badQuery.close();
    }
  }

  const badFinalityClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const tag = (params as [string])[0];
          if (tag === 'finalized') {
            return {
              number: `0x${(MAX_UINT256 + 1n).toString(16)}`,
              hash: validHash,
              parentHash: zeroHash,
              timestamp: '0x1',
              transactions: [],
            };
          }
          return {
            number: '0x0',
            hash: validHash,
            parentHash: zeroHash,
            timestamp: '0x1',
            transactions: [],
          };
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const badFinalityQuery = new AvaQuery({
    client: badFinalityClient,
    databasePath: resolve(directory, 'bad-finality-overflow.sqlite'),
    sources: sources(),
    finalityTag: 'finalized',
  });
  try {
    await assert.rejects(() => badFinalityQuery.sync(), /^Error: finalized finality block unavailable$/);
  } finally {
    badFinalityQuery.close();
  }

  for (const badBlockHash of [[validHash], { toString: () => validHash }]) {
    const badBlockClient = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method }) => {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_blockNumber') return '0x0';
          if (method === 'eth_getBlockByNumber') {
            return {
              number: '0x0',
              hash: badBlockHash,
              parentHash: zeroHash,
              timestamp: '0x1',
              transactions: [],
            };
          }
          throw new Error(`Unexpected RPC ${method}`);
        },
      }, { retryCount: 0 }),
    });
    const badQuery = new AvaQuery({
      client: badBlockClient,
      databasePath: resolve(directory, `bad-block-hash-${Array.isArray(badBlockHash) ? 'arr' : 'obj'}.sqlite`),
      sources: sources(),
    });
    try {
      await assert.rejects(() => badQuery.sync(), /^Error: inconsistent RPC block identity$/);
    } finally {
      badQuery.close();
    }
  }
});

describe('AvaQuery isolated validation and index plans', { concurrency: 4 }, () => {
test('AvaQuery validates sources object, source names, ABI items, and indexedArgs, and normalizeEventAbi skips malformed items', () => {
  const validAddr = '0x1111111111111111111111111111111111111111' as Address;
  const validEvent = {
    type: 'event' as const,
    name: 'Ping',
    inputs: [{ name: 'id', type: 'uint256', indexed: true }],
    anonymous: false,
  };

  for (const badSources of [null, undefined, [], new Map(), new Date(), 'bad', 123]) {
    assert.throws(
      () => new AvaQuery({ client: {} as PublicClient, databasePath: ':memory:', sources: badSources as never }),
      /^Error: sources must be a plain object$/,
    );
  }

  for (const badName of ['', 'a'.repeat(81), 'bad\0name', 'bad\nname', 'bad\tname', 'bad\x7fname']) {
    assert.throws(
      () => new AvaQuery({
        client: {} as PublicClient,
        databasePath: ':memory:',
        sources: { [badName]: { address: validAddr, abi: [validEvent] } },
      }),
      /^Error: sources require valid names$/,
      JSON.stringify(badName),
    );
  }

  for (const badEntry of [null, [], new Date(), 'bad', 42]) {
    assert.throws(
      () => new AvaQuery({
        client: {} as PublicClient,
        databasePath: ':memory:',
        sources: { ok: badEntry as never },
      }),
      /^Error: sources require valid source objects$/,
    );
  }

  for (const badAbi of [
    null,
    'not-an-array',
    [null],
    ['bad'],
    [{}],
    [{ type: 'unknown' }],
    [{ type: 'event', inputs: [] }],
    [{ type: 'event', name: 123, inputs: [] }],
    [{ type: 'event', name: 'Broken', inputs: 'not-an-array' }],
  ]) {
    assert.throws(
      () => new AvaQuery({
        client: {} as PublicClient,
        databasePath: ':memory:',
        sources: { ok: { address: validAddr, abi: badAbi as never } },
      }),
      /^Error: sources require valid abi arrays$/,
      JSON.stringify(badAbi),
    );
  }

  const sparseArgs: string[] = [];
  sparseArgs[1] = 'id';
  for (const badIndexedArgs of ['id', {}, [123], [null], sparseArgs]) {
    assert.throws(
      () => new AvaQuery({
        client: {} as PublicClient,
        databasePath: ':memory:',
        sources: { ok: { address: validAddr, abi: [validEvent], indexedArgs: badIndexedArgs as never } },
      }),
      /^Error: sources require valid indexedArgs arrays$/,
    );
  }

  const boundaryQuery = new AvaQuery({
    client: {} as PublicClient,
    databasePath: ':memory:',
    sources: { ['s'.repeat(80)]: { address: validAddr, abi: [validEvent], indexedArgs: ['id'] } },
  });
  boundaryQuery.close();

  const normalized = normalizeEventAbi([
    null,
    'bad',
    { type: 'event' },
    { type: 'event', name: 'MissingInputs' },
    { type: 'event', name: 42, inputs: [] },
    validEvent,
  ]);
  assert.equal(normalized.length, 1);
  assert.equal((normalized[0] as { name: string }).name, 'Ping');
});

test('AvaQuery and normalizeEventAbi validate event.inputs recursively, strip __proto__ params, and reject prototype source names', () => {
  const validAddr = '0x1111111111111111111111111111111111111111' as Address;
  const sparseInputs: unknown[] = [];
  sparseInputs[1] = { name: 'a', type: 'uint256' };
  const deepTuple = Array.from({ length: 10 }).reduce<Record<string, unknown>>(
    inner => ({ name: 'n', type: 'tuple', components: [inner] }),
    { name: 'leaf', type: 'uint256' },
  );
  const sparseComponents: unknown[] = [];
  sparseComponents[1] = { name: 'leaf', type: 'uint256' };

  for (const badInputs of [
    [null],
    [{}],
    [{ name: 'a', type: '' }],
    [{ name: 'a', type: 123 }],
    [{ name: 42, type: 'uint256' }],
    [{ name: 'a', type: 'uint256', indexed: 'yes' }],
    [{ name: 'x', type: 'tuple', components: [null] }],
    [{ name: 'x', type: 'tuple', components: 'bad' }],
    [{ name: 'x', type: 'tuple', components: sparseComponents }],
    sparseInputs,
    [deepTuple],
  ]) {
    assert.throws(
      () => new AvaQuery({
        client: {} as PublicClient,
        databasePath: ':memory:',
        sources: { ok: { address: validAddr, abi: [{ type: 'event', name: 'E', inputs: badInputs }] as never } },
      }),
      /^Error: sources require valid abi arrays$/,
    );
  }

  const protoParam = JSON.parse('{"name":"a","type":"uint256","__proto__":{"polluted":true}}');
  const protoEvent = JSON.parse('{"type":"event","name":"SafeEventProto","inputs":[],"__proto__":{"polluted":true}}');
  class CustomAbiItem {
    type = 'event';
    name = 'ClassEvent';
    inputs: unknown[] = [];
  }
  const protoNormalized = normalizeEventAbi([
    { type: 'event', name: 'MalformedNull', inputs: [null] },
    { type: 'event', name: 'MalformedTuple', inputs: [{ name: 'x', type: 'tuple', components: [null] }] },
    { type: 'event', name: 'MalformedSparse', inputs: sparseInputs },
    new CustomAbiItem(),
    protoEvent,
    { type: 'event', name: 'SafeProto', inputs: [protoParam], anonymous: false },
  ]);
  assert.equal(protoNormalized.length, 2);
  const safeEventProto = protoNormalized[0] as unknown as Record<string, unknown>;
  assert.equal(safeEventProto.name, 'SafeEventProto');
  assert.equal(Object.hasOwn(safeEventProto, '__proto__'), false);
  assert.equal(Object.getPrototypeOf(safeEventProto), Object.prototype);
  const safeEvent = protoNormalized[1] as unknown as { name: string; inputs: Record<string, unknown>[] };
  assert.equal(safeEvent.name, 'SafeProto');
  assert.equal(Object.hasOwn(safeEvent.inputs[0]!, '__proto__'), false);
  assert.equal(Object.getPrototypeOf(safeEvent.inputs[0]!), Object.prototype);
  assert.equal(({} as { polluted?: unknown }).polluted, undefined);
  assert.doesNotThrow(() => indexSourceEvents({ address: validAddr, abi: protoNormalized }));

  assert.throws(
    () => new AvaQuery({
      client: {} as PublicClient,
      databasePath: ':memory:',
      sources: { ok: { address: validAddr, abi: [new CustomAbiItem()] as never } },
    }),
    /^Error: sources require valid abi arrays$/,
  );

  const protoSources = JSON.parse(`{"__proto__":{"address":"${validAddr}","abi":[]}}`);
  for (const badSources of [
    protoSources,
    { constructor: { address: validAddr, abi: [] } },
    { prototype: { address: validAddr, abi: [] } },
    { toString: { address: validAddr, abi: [] } },
  ]) {
    assert.throws(
      () => new AvaQuery({ client: {} as PublicClient, databasePath: ':memory:', sources: badSources }),
      /^Error: sources require valid names$/,
    );
  }

  // Reopening a database whose q_meta.config contains "__proto__" must reject even under allowSourceExpansion: true.
  const dbPath = resolve(directory, 'proto-config-expand.sqlite');
  const validEvent = { type: 'event' as const, name: 'Ping', inputs: [{ name: 'id', type: 'uint256', indexed: true }], anonymous: false };
  const initial = new AvaQuery({
    client,
    databasePath: dbPath,
    sources: { ok: { address: validAddr, abi: [validEvent] } },
  });
  initial.close();
  const db = new DatabaseSync(dbPath);
  try {
    const poisoned = `{"startBlock":"0","confirmations":1,"sources":{"__proto__":{"address":"${validAddr.toLowerCase()}","abi":[]},"ok":{"address":"${validAddr.toLowerCase()}","abi":[]}}}`;
    db.prepare("UPDATE q_meta SET value = ? WHERE key = 'config'").run(poisoned);
  } finally {
    db.close();
  }
  const extraAddr = '0x2222222222222222222222222222222222222222' as Address;
  assert.throws(
    () => new AvaQuery({
      client,
      databasePath: dbPath,
      allowSourceExpansion: true,
      sources: {
        ok: { address: validAddr, abi: [validEvent] },
        extra: { address: extraAddr, abi: [] },
      },
    }),
    /configuration mismatch/,
  );
  assert.equal((Object.prototype as { address?: unknown }).address, undefined);
});

test('ensureEventIndexes creates partial index q_events_requests_by_state matching requestsCreatedForState', async () => {
  const dbPath = resolve(directory, 'requests-by-state-index.sqlite');
  const requestsAddr = '0x2222222222222222222222222222222222222222' as Address;
  const query = new AvaQuery({
    client,
    databasePath: dbPath,
    sources: { requests: { address: requestsAddr, abi: requestsAbi } },
  });
  try {
    query.requestsCreatedForState(1n);
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const idx = db.prepare(
        "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'q_events' AND name = 'q_events_requests_by_state'",
      ).get() as { name?: string; sql?: string } | undefined;
      assert.equal(idx?.name, 'q_events_requests_by_state');
      assert.match(idx?.sql ?? '', /WHERE source = 'requests' AND event = 'RequestCreated'/);
    } finally {
      db.close();
    }
    const seeded = new DatabaseSync(dbPath);
    try {
      const blockHash = `0x${'ab'.repeat(32)}`;
      const txHash = `0x${'cd'.repeat(32)}`;
      const insBlock = seeded.prepare('INSERT INTO q_blocks VALUES (?, ?, ?)');
      const insEvent = seeded.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');
      for (let i = 1; i <= 20; i++) {
        const h = String(i).padStart(78, '0');
        insBlock.run(h, blockHash, zeroHash);
        insEvent.run(
          h,
          0,
          'requests',
          requestsAddr.toLowerCase(),
          'RequestCreated',
          JSON.stringify({ requestId: String(i), recognisedStateId: String(i) }),
          txHash,
        );
      }
      seeded.exec('ANALYZE');
      const plan = seeded.prepare(
        "EXPLAIN QUERY PLAN SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.source = 'requests' AND e.event = 'RequestCreated' AND CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT) = ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
      ).all('1', 200) as { detail: string }[];
      assert.ok(
        plan.some(row => row.detail.includes('q_events_requests_by_state')),
        `Expected query plan to use q_events_requests_by_state, got: ${JSON.stringify(plan)}`,
      );
    } finally {
      seeded.close();
    }
  } finally {
    query.close();
  }
});

test('ensureEventIndexes creates partial workflow indexes used by runEventQuery and stays compatible with legacy non-partial DBs', async () => {
  const workflowAddr = '0x0000000000000000000000000000000000000056' as Address;
  const workflowAbi = parseAbi(['event Work(bytes32 indexed appId, bytes32 indexed workflowKey)']);
  const noopClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x0';
        if (method === 'eth_getBlockByNumber') {
          return { number: '0x0', hash: zeroHash, parentHash: zeroHash, logsBloom: `0x${'00'.repeat(256)}`, transactions: [] };
        }
        return [];
      },
    }),
  });
  const appA = `0x${'0'.repeat(62)}11` as Hex;
  const wfA = `0x${'0'.repeat(62)}22` as Hex;
  const seedDb = (dbPath: string) => {
    const db = new DatabaseSync(dbPath);
    try {
      const txHash = `0x${'cd'.repeat(32)}`;
      const insBlock = db.prepare('INSERT INTO q_blocks VALUES (?, ?, ?)');
      const insEvent = db.prepare('INSERT INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');
      for (let i = 1; i <= 40; i++) {
        const h = String(i).padStart(78, '0');
        const bh = `0x${i.toString(16).padStart(64, '0')}`;
        insBlock.run(h, bh, zeroHash);
        const appId = `0x${(i <= 10 ? 0x11 : (0x30 + i)).toString(16).padStart(64, '0')}`;
        const wf = `0x${(i % 2 === 0 ? 0x22 : (0x70 + i)).toString(16).padStart(64, '0')}`;
        // Leave half the rows without workflowKey/appId to exercise partial index selectivity.
        const args = i <= 20 ? { appId, workflowKey: wf } : { note: `other-${i}` };
        insEvent.run(h, 0, 'work', workflowAddr.toLowerCase(), 'Work', JSON.stringify(args), txHash);
      }
      db.exec('ANALYZE');
    } finally {
      db.close();
    }
  };

  // 1. Fresh DB gets partial indexes and EXPLAIN QUERY PLAN selects both.
  const freshPath = resolve(directory, 'partial-workflow-fresh.sqlite');
  const fresh = new AvaQuery({ client: noopClient, databasePath: freshPath, sources: { work: { address: workflowAddr, abi: workflowAbi } } });
  try {
    await fresh.sync();
    const db = new DatabaseSync(freshPath);
    try {
      const wfIdx = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'q_events_workflow_order'").get() as { sql?: string } | undefined;
      const appWfIdx = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'q_events_app_workflow_order'").get() as { sql?: string } | undefined;
      assert.match(wfIdx?.sql ?? '', /WHERE json_extract\(args, '\$\.workflowKey'\) IS NOT NULL/i);
      assert.match(appWfIdx?.sql ?? '', /WHERE json_extract\(args, '\$\.appId'\) IS NOT NULL AND json_extract\(args, '\$\.workflowKey'\) IS NOT NULL/i);
    } finally {
      db.close();
    }
    seedDb(freshPath);
    assert.ok(fresh.events({ workflowKey: wfA }).items.length > 0);
    assert.ok(fresh.events({ appId: appA, workflowKey: wfA }).items.length > 0);
    const dbPlan = new DatabaseSync(freshPath);
    try {
      const wfPlan = dbPlan.prepare(
        "EXPLAIN QUERY PLAN SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE json_extract(e.args, '$.workflowKey') IS NOT NULL AND lower(json_extract(e.args, '$.workflowKey')) = ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
      ).all(wfA, 51) as { detail: string }[];
      const appWfPlan = dbPlan.prepare(
        "EXPLAIN QUERY PLAN SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE json_extract(e.args, '$.appId') IS NOT NULL AND lower(json_extract(e.args, '$.appId')) = ? AND json_extract(e.args, '$.workflowKey') IS NOT NULL AND lower(json_extract(e.args, '$.workflowKey')) = ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
      ).all(appA, wfA, 51) as { detail: string }[];
      assert.ok(wfPlan.some(row => row.detail.includes('q_events_workflow_order')), JSON.stringify(wfPlan));
      assert.ok(appWfPlan.some(row => row.detail.includes('q_events_app_workflow_order')), JSON.stringify(appWfPlan));
    } finally {
      dbPlan.close();
    }
  } finally {
    fresh.close();
  }

  // 2. Legacy DB with non-partial workflow indexes still executes queries and uses those indexes.
  const legacyPath = resolve(directory, 'partial-workflow-legacy.sqlite');
  const legacy = new AvaQuery({ client: noopClient, databasePath: legacyPath, sources: { work: { address: workflowAddr, abi: workflowAbi } } });
  await legacy.sync();
  legacy.close();
  const legacyDb = new DatabaseSync(legacyPath);
  try {
    legacyDb.exec(`
      DROP INDEX q_events_workflow_order;
      DROP INDEX q_events_app_workflow_order;
      CREATE INDEX q_events_workflow_order ON q_events(lower(json_extract(args, '$.workflowKey')), height, log_index);
      CREATE INDEX q_events_app_workflow_order ON q_events(lower(json_extract(args, '$.appId')), lower(json_extract(args, '$.workflowKey')), height, log_index);
    `);
  } finally {
    legacyDb.close();
  }
  seedDb(legacyPath);
  const reopened = new AvaQuery({ client: noopClient, databasePath: legacyPath, sources: { work: { address: workflowAddr, abi: workflowAbi } } });
  try {
    assert.ok(reopened.events({ workflowKey: wfA }).items.length > 0);
    assert.ok(reopened.events({ appId: appA, workflowKey: wfA }).items.length > 0);
    const dbPlan = new DatabaseSync(legacyPath);
    try {
      const wfPlan = dbPlan.prepare(
        "EXPLAIN QUERY PLAN SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE json_extract(e.args, '$.workflowKey') IS NOT NULL AND lower(json_extract(e.args, '$.workflowKey')) = ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
      ).all(wfA, 51) as { detail: string }[];
      const appWfPlan = dbPlan.prepare(
        "EXPLAIN QUERY PLAN SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE json_extract(e.args, '$.appId') IS NOT NULL AND lower(json_extract(e.args, '$.appId')) = ? AND json_extract(e.args, '$.workflowKey') IS NOT NULL AND lower(json_extract(e.args, '$.workflowKey')) = ? ORDER BY e.height ASC, e.log_index ASC LIMIT ?",
      ).all(appA, wfA, 51) as { detail: string }[];
      assert.ok(wfPlan.some(row => row.detail.includes('q_events_workflow_order')), JSON.stringify(wfPlan));
      assert.ok(appWfPlan.some(row => row.detail.includes('q_events_app_workflow_order')), JSON.stringify(appWfPlan));
    } finally {
      dbPlan.close();
    }
  } finally {
    reopened.close();
  }
});
});

