import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { toHex, type Hex, type PublicClient } from 'viem';
import { compareEventPoints, compareRecordedCut, compareCanonicalEventOrder, EventTimeRelation,
  type CanonicalEventReceipt } from '../src/index.ts';

const vectors = JSON.parse(readFileSync('test/fixtures/ava-event-time.json', 'utf8')) as Record<'points' | 'cuts', number[][]>;
const domain = (id: bigint) => toHex(id, { size: 32 });

test('event time matches the shared Solidity vectors, including zero and cross-domain ordinals', () => {
  for (const row of vectors.points) {
    const [a, x, firstTimeline, b, y, secondTimeline, expected] = row.map(BigInt);
    assert.equal(compareEventPoints(
      { secondsSinceEpoch: a, orderInSecond: x, timeline: domain(firstTimeline) },
      { secondsSinceEpoch: b, orderInSecond: y, timeline: domain(secondTimeline) },
    ), Number(expected), JSON.stringify(row));
  }
  assert.equal(compareEventPoints(
    { secondsSinceEpoch: 5n, timeline: domain(1n) },
    { secondsSinceEpoch: 5n, orderInSecond: 0n, timeline: domain(1n) },
  ), EventTimeRelation.Unknown);
});

test('native cuts match the shared Solidity vectors and never compare registry IDs across streams', () => {
  for (const row of vectors.cuts) {
    const [a, id, recordStream, b, next, cutStream, expected] = row.map(BigInt);
    assert.equal(compareRecordedCut(
      { secondsSinceEpoch: a, ordinal: id, stream: domain(recordStream) },
      { secondsSinceEpoch: b, nextOrdinal: next, stream: domain(cutStream) },
    ), Number(expected), JSON.stringify(row));
  }
});

const chainId = 31337;
const preHash = domain(11n), postHash = domain(12n), headHash = domain(13n), replacement = domain(14n);
const emitter = '0x0000000000000000000000000000000000000042';
function event(blockNumber: bigint, blockHash: Hex, logIndex: number, tx = domain(20n)): CanonicalEventReceipt {
  return { chainId, blockNumber, blockHash, logIndex, transactionHash: tx, emitter,
    eventName: 'Recorded', confirmations: 1, args: {} };
}
function chain() {
  const blocks = new Map([[10n, preHash], [11n, postHash], [12n, headHash]]);
  const state = { headChanged: false, readFails: false, chainId };
  const client = {
    getChainId: async () => state.chainId,
    getBlock: async ({ blockNumber }: { blockNumber?: bigint }) => {
      if (blockNumber === 10n && state.readFails) throw new Error('private RPC error');
      const number = blockNumber ?? 12n;
      const hash = blockNumber === 12n && state.headChanged ? replacement : blocks.get(number);
      return { number, hash, timestamp: 100n };
    },
  } as unknown as PublicClient;
  return { blocks, client, state };
}

test('canonical event order uses canonical recording coordinates and refuses contradictory or stale observations', async () => {
  const { blocks, client, state } = chain();
  const first = event(10n, preHash, 4);
  const second = event(11n, postHash, 0);
  assert.equal(await compareCanonicalEventOrder(client, first, second), EventTimeRelation.Before);
  assert.equal(await compareCanonicalEventOrder(client, second, first), EventTimeRelation.After);
  assert.equal(await compareCanonicalEventOrder(client, first, { ...first, logIndex: 5 }), EventTimeRelation.Before);
  assert.equal(await compareCanonicalEventOrder(client, first, { ...first }), EventTimeRelation.SamePoint);
  assert.equal(await compareCanonicalEventOrder(client, first, { ...first, transactionHash: domain(21n) }),
    EventTimeRelation.Unknown);
  assert.equal(await compareCanonicalEventOrder(client, first, { ...second, chainId: 1 }), EventTimeRelation.Unknown);
  state.chainId = 1;
  assert.equal(await compareCanonicalEventOrder(client, first, second), EventTimeRelation.Unknown);
  state.chainId = chainId;
  blocks.set(10n, replacement);
  assert.equal(await compareCanonicalEventOrder(client, first, second), EventTimeRelation.Unknown);
  blocks.set(10n, preHash);
  state.headChanged = true;
  assert.equal(await compareCanonicalEventOrder(client, first, second), EventTimeRelation.Unknown);
  state.headChanged = false;
  state.readFails = true;
  await assert.rejects(compareCanonicalEventOrder(client, first, second), { code: 'read_unavailable' });
});
