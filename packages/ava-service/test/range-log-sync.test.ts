import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { test } from 'node:test';
import {
  createPublicClient, custom, decodeFunctionData, encodeAbiParameters, encodeEventTopics, encodeFunctionResult,
  keccak256, parseAbi, stringToHex, toHex, zeroHash, type Address, type Hex,
} from 'viem';
import { correctionsAbi } from '@ava-protocol/sdk';
import { AvaQuery } from '../src/query.ts';

const appAbi = parseAbi(['event Recorded(uint256 indexed id, bytes32 indexed appId)']);
const appAddress = toHex(42n, { size: 20 });
const corrAddress = toHex(43n, { size: 20 });
const appId = keccak256(stringToHex('range.sync.app.v1'));
const blockHash = (height: bigint, fork = 0n) => toHex(height + 1n + fork * 10_000n, { size: 32 });
const ZERO_BLOOM = `0x${'00'.repeat(256)}` as Hex;
function bloomForAddress(addr: Address): Hex {
  const bytes = new Uint8Array(256);
  const h = keccak256(addr.toLowerCase() as Hex).slice(2);
  for (let i = 0; i < 6; i += 2) {
    const bit = ((parseInt(h.slice(i * 2, i * 2 + 2), 16) << 8) | parseInt(h.slice(i * 2 + 2, i * 2 + 4), 16)) & 2047;
    bytes[255 - (bit >> 3)] |= 1 << (bit & 7);
  }
  return `0x${Buffer.from(bytes).toString('hex')}` as Hex;
}

function makeSyntheticChain(headBlock: bigint) {
  let fork = 0n;
  let head = headBlock;
  let rangeLogsSupported = true;
  let corruptLogBlockHash = false;
  let reorgAfterRangeLogs = false;
  let omitBlockFromRange: bigint | undefined;
  const counts: Record<string, number> = {};
  const inflightGetCase = new Set<bigint>();
  let maxCaseOverlap = 0;

  // Populate sparse events on even blocks 2..30 (leaving odd blocks + 0,1 empty) + 2 CaseAccepted logs on block 4
  const logsForBlock = (n: bigint, currentFork: bigint) => {
    const bh = blockHash(n, currentFork);
    const out: Record<string, unknown>[] = [];
    if (n >= 2n && n <= 30n && n % 2n === 0n) {
      out.push({
        address: appAddress,
        blockNumber: toHex(n),
        blockHash: bh,
        transactionHash: toHex(1000n + n, { size: 32 }),
        transactionIndex: '0x0',
        logIndex: '0x0',
        removed: false,
        topics: encodeEventTopics({ abi: appAbi, eventName: 'Recorded', args: { id: n, appId } }),
        data: '0x',
      });
    }
    if (n === 4n) {
      for (const [idx, caseId] of [[1, 10n], [2, 11n]] as const) {
        out.push({
          address: corrAddress,
          blockNumber: toHex(n),
          blockHash: bh,
          transactionHash: toHex(2000n + caseId, { size: 32 }),
          transactionIndex: '0x1',
          logIndex: toHex(idx),
          removed: false,
          topics: encodeEventTopics({
            abi: correctionsAbi,
            eventName: 'CaseAccepted',
            args: { caseId, origin: appAddress, originCaseId: caseId },
          }),
          data: encodeAbiParameters([{ type: 'uint8' }], [1]),
        });
      }
    }
    return out;
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        counts[method] = (counts[method] ?? 0) + 1;
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return toHex(head);
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [string])[0]);
          const f = n === 0n ? 0n : fork;
          const blockLogs = logsForBlock(n, f);
          return {
            number: toHex(n),
            hash: blockHash(n, f),
            parentHash: n === 0n ? zeroHash : blockHash(n - 1n, n === 1n ? 0n : f),
            logsBloom: blockLogs.length > 0 ? bloomForAddress(appAddress) : ZERO_BLOOM,
            timestamp: toHex(1000n + n),
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ address?: Address | Address[]; blockHash?: Hex; fromBlock?: Hex; toBlock?: Hex }];
          const allowed = filter.address
            ? new Set((Array.isArray(filter.address) ? filter.address : [filter.address]).map(a => a.toLowerCase()))
            : undefined;
          const byAddress = (items: Record<string, unknown>[]) =>
            allowed ? items.filter(item => allowed.has(String(item.address).toLowerCase())) : items;
          if (filter.blockHash) {
            const raw = BigInt(filter.blockHash);
            const f = raw >= 10_000n ? raw / 10_000n : 0n;
            const n = raw - 1n - f * 10_000n;
            return byAddress(logsForBlock(n, f));
          }
          if (!rangeLogsSupported) {
            throw { code: -32602, message: 'range getLogs not supported' };
          }
          const from = BigInt(filter.fromBlock!);
          const to = BigInt(filter.toBlock!);
          const result: Record<string, unknown>[] = [];
          for (let n = from; n <= to; n++) {
            if (omitBlockFromRange === n) continue;
            result.push(...byAddress(logsForBlock(n, fork)));
          }
          if (corruptLogBlockHash && result.length > 0) {
            corruptLogBlockHash = false;
            result[0] = { ...result[0], blockHash: blockHash(999n, 1n) };
          }
          if (reorgAfterRangeLogs) {
            reorgAfterRangeLogs = false;
            fork = 1n;
          }
          return result;
        }
        if (method === 'eth_call') {
          const [{ data }] = params as [{ to: Address; data: Hex }];
          const decoded = decodeFunctionData({ abi: correctionsAbi, data });
          assert.equal(decoded.functionName, 'getCase');
          const caseId = (decoded.args as readonly bigint[])[0];
          inflightGetCase.add(caseId);
          maxCaseOverlap = Math.max(maxCaseOverlap, inflightGetCase.size);
          await setImmediate();
          inflightGetCase.delete(caseId);
          return encodeFunctionResult({
            abi: correctionsAbi,
            functionName: 'getCase',
            result: {
              id: caseId, origin: appAddress,
              input: {
                kind: 1, appId, workflowKey: zeroHash, packageId: 1n, targetPackageId: 1n,
                sourceStateId: 1n, originCaseId: caseId, targetId: caseId, originalTargetVersion: 1n,
                filingEvidenceId: 1n, challengerSubjectId: zeroHash,
                originalActor: appAddress, challenger: appAddress, affectedActor: appAddress,
              },
              acceptedAt: 1n, reviewId: 0n,
            },
          });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  return {
    client,
    counts,
    resetCounts() { for (const k of Object.keys(counts)) delete counts[k]; },
    setRangeLogsSupported(v: boolean) { rangeLogsSupported = v; },
    triggerCorruptLog() { corruptLogBlockHash = true; },
    triggerReorgAfterLogs() { reorgAfterRangeLogs = true; },
    setOmitBlockFromRange(n: bigint | undefined) { omitBlockFromRange = n; },
    get maxCaseOverlap() { return maxCaseOverlap; },
    setHead(h: bigint) { head = h; },
  };
}

test('range reads reduce getLogs calls while preserving empty blocks and the source of concurrent CaseAccepted events', async () => {
  const dir = await mkdtemp(resolve('.tmp/range-sync-'));
  const sources = {
    app: { address: appAddress, abi: appAbi },
    corrections: { address: corrAddress, abi: correctionsAbi },
  };
  const rangeChain = makeSyntheticChain(31n);
  const blockChain = makeSyntheticChain(31n);
  const rangeQuery = new AvaQuery({
    client: rangeChain.client, databasePath: join(dir, 'range.sqlite'), sources,
    syncBatchSize: 16, logFetchMode: 'range',
  });
  const blockQuery = new AvaQuery({
    client: blockChain.client, databasePath: join(dir, 'block.sqlite'), sources,
    syncBatchSize: 16, logFetchMode: 'per-block',
  });
  try {
    const [rHealth, bHealth] = [await rangeQuery.sync(), await blockQuery.sync()];
    assert.equal(rHealth.indexedBlock, '31');
    assert.equal(rHealth.indexedBlockHash, bHealth.indexedBlockHash);
    assert.deepEqual(rangeQuery.events({ limit: 100 }).items, blockQuery.events({ limit: 100 }).items);
    // Range mode uses 2 eth_getLogs calls (blocks 0..15 and 16..31) vs 32 in per-block mode.
    assert.equal(rangeChain.counts.eth_getLogs, 2);
    assert.equal(blockChain.counts.eth_getLogs, 32);
    assert.ok(rangeChain.maxCaseOverlap >= 2, 'CaseAccepted attributions within a window overlap concurrently');
    // Empty block snapshot query works identically (empty block 3 is recorded in q_blocks).
    const emptySnapshot = rangeQuery.events({ at: { blockNumber: 3n, blockHash: blockHash(3n) } });
    assert.equal(emptySnapshot.items.length, 1);

    // Warm-tip sync avoids duplicate tip getBlock read.
    rangeChain.resetCounts();
    await rangeQuery.sync();
    // Expect two block reads, one for genesis and one for the canonical tip.
    assert.equal(rangeChain.counts.eth_getBlockByNumber, 2);
    assert.equal(rangeChain.counts.eth_getLogs ?? 0, 0);
  } finally {
    rangeQuery.close();
    blockQuery.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('range reads reject incorrect block hashes and reorgs and fall back when the node lacks range support', async () => {
  const dir = await mkdtemp(resolve('.tmp/range-sync-safety-'));
  const sources = { app: { address: appAddress, abi: appAbi } };
  const chain = makeSyntheticChain(7n);
  const query = new AvaQuery({
    client: chain.client, databasePath: join(dir, 'safety.sqlite'), sources,
    syncBatchSize: 8, logFetchMode: 'range',
  });
  try {
    // Corrupt log blockHash is refused without committing anything.
    chain.triggerCorruptLog();
    await assert.rejects(query.sync(), /inconsistent RPC log identity|chain changed while fetching logs/);
    assert.equal(query.health().indexedBlock, undefined);

    // Reorg between range getLogs and tail verification is refused without committing mixed-branch events.
    chain.triggerReorgAfterLogs();
    await assert.rejects(query.sync(), /chain changed while fetching logs/);
    assert.equal(query.health().indexedBlock, undefined);

    // A matching bloom triggers a block-hash log read when the range response omits the block.
    chain.setOmitBlockFromRange(4n);
    const bloomVerified = await query.sync();
    assert.equal(bloomVerified.status, 'synced');
    assert.equal(bloomVerified.indexedBlock, '7');
    assert.deepEqual(query.events({ limit: 100 }).items.map(e => e.args.id), ['2', '4', '6']);
    chain.setOmitBlockFromRange(undefined);
  } finally {
    query.close();
  }
  // Provider rejecting range getLogs falls back automatically to per-block blockHash getLogs.
  const query2 = new AvaQuery({
    client: chain.client, databasePath: join(dir, 'fallback.sqlite'), sources,
    syncBatchSize: 8, logFetchMode: 'range',
  });
  try {
    chain.setRangeLogsSupported(false);
    const recovered = await query2.sync();
    assert.equal(recovered.status, 'synced');
    assert.equal(recovered.indexedBlock, '7');
    assert.equal(query2.events({ limit: 100 }).items.length, 3);
  } finally {
    query2.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaQuery rejects malformed head heights and malformed finality blocks', async () => {
  const dir = await mkdtemp(resolve('.tmp/range-sync-malformed-'));
  const sources = { app: { address: appAddress, abi: appAbi } };
  const genesis = { number: 0n, hash: blockHash(0n), parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: 1000n };
  let mode: 'neg-head' | 'undef-finality' | 'bad-finality-hash' | 'array-finality-hash' = 'neg-head';
  const malformedClient = {
    getChainId: async () => 31337,
    getBlockNumber: async () => (mode === 'neg-head' ? -1n : 5n),
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
      if (args.blockTag === 'finalized') {
        if (mode === 'undef-finality') return { number: undefined, hash: blockHash(3n), parentHash: blockHash(2n) };
        if (mode === 'array-finality-hash') return { number: 3n, hash: [blockHash(3n)], parentHash: blockHash(2n) };
        return { number: 3n, hash: '0x1234', parentHash: blockHash(2n) };
      }
      return genesis;
    },
    getLogs: async () => [],
  } as unknown as ConstructorParameters<typeof AvaQuery>[0]['client'];
  const query = new AvaQuery({
    client: malformedClient, databasePath: join(dir, 'malformed.sqlite'), sources, finalityTag: 'finalized',
  });
  try {
    await assert.rejects(query.sync(), /inconsistent RPC block height/);
    mode = 'undef-finality';
    await assert.rejects(query.sync(), /finalized finality block unavailable/);
    mode = 'bad-finality-hash';
    await assert.rejects(query.sync(), /finalized finality block unavailable/);
    mode = 'array-finality-hash';
    await assert.rejects(query.sync(), /finalized finality block unavailable/);
    assert.equal(query.health().indexedBlock, undefined);
  } finally {
    query.close();
    await rm(dir, { recursive: true, force: true });
  }
});
