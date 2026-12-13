import type { Hex, PublicClient } from 'viem';
import type { ReadPoint } from './index.js';
import { AvaReadError } from './read-errors.js';
import { createPinnedHelperPoint, inheritPinnedHelperScope } from './helper-scope.js';
import { isBytes32Hex, readBlockParams } from './validation.js';

export const toReadBlockParams = (point?: ReadPoint) => readBlockParams(point);

/** Reject invalid block numbers and hash-based read points before making an RPC request. */
export function assertValidReadPoint(point: ReadPoint): void {
  if (typeof point === 'bigint') {
    if (point < 0n) throw new TypeError('Invalid read block number');
    return;
  }
  if (!point || typeof point !== 'object' || !isBytes32Hex(point.blockHash) || point.requireCanonical !== true) {
    throw new TypeError('Invalid read point');
  }
}

/** Use the supplied read point, or pin an omitted point to the latest block hash. */
export async function resolveReadPoint(client: PublicClient, point?: ReadPoint): Promise<ReadPoint> {
  if (point !== undefined) {
    assertValidReadPoint(point);
    return typeof point === 'bigint' ? point : inheritPinnedHelperScope(point, {
      blockHash: point.blockHash, requireCanonical: true as const,
    });
  }
  const head = await readBlock(client, { blockTag: 'latest' });
  return { blockHash: head.hash, requireCanonical: true };
}

async function readBlock(client: PublicClient, at: { blockTag: 'latest' } | { blockNumber: bigint }) {
  try {
    const block = await client.getBlock(at);
    if (isBytes32Hex(block?.hash) && typeof block.number === 'bigint' && block.number >= 0n) return block;
  } catch { /* Report an unavailable read without provider details. */ }
  throw new AvaReadError();
}

export interface CanonicalSnapshot {
  readonly blockNumber: bigint;
  readonly blockHash: Hex;
  readonly timestamp: bigint;
  readonly point: Readonly<{ blockHash: Hex; requireCanonical: true }>;
}

export class CanonicalSnapshotChanged extends AvaReadError {}

/** Confirm that the canonical block at the requested height still identifies the snapshot. */
export async function confirmCanonicalSnapshot(
  client: PublicClient,
  { blockNumber, blockHash }: Pick<CanonicalSnapshot, 'blockNumber' | 'blockHash'>,
): Promise<void> {
  const current = await readBlock(client, { blockNumber });
  if (current.number !== blockNumber) throw new AvaReadError();
  if (current.hash.toLowerCase() !== blockHash.toLowerCase()) throw new CanonicalSnapshotChanged();
}

/** Read by block hash and return a successful result only if the block still matches its canonical height. */
export async function withCanonicalSnapshot<T>(
  client: PublicClient,
  read: (snapshot: CanonicalSnapshot) => Promise<T>,
  point?: ReadPoint,
): Promise<T> {
  if (point !== undefined) assertValidReadPoint(point);
  let snapshot: CanonicalSnapshot;
  try {
    const block = await client.getBlock(
      point === undefined
        ? { blockTag: 'latest' }
        : typeof point === 'bigint'
          ? { blockNumber: point }
          : { blockHash: point.blockHash },
    );
    if (!isBytes32Hex(block?.hash) || typeof block.number !== 'bigint' || block.number < 0n
        || typeof block.timestamp !== 'bigint') throw new AvaReadError();
    if (typeof point === 'bigint' && block.number !== point) throw new AvaReadError();
    if (point !== undefined && typeof point !== 'bigint') {
      if (block.hash.toLowerCase() !== point.blockHash.toLowerCase()) throw new AvaReadError();
      await confirmCanonicalSnapshot(client, { blockNumber: block.number, blockHash: block.hash });
    }
    snapshot = Object.freeze({
      blockNumber: block.number,
      blockHash: block.hash,
      timestamp: block.timestamp,
      point: createPinnedHelperPoint({ blockHash: block.hash, requireCanonical: true as const }),
    });
  } catch (error) {
    if (error instanceof CanonicalSnapshotChanged) throw error;
    throw new AvaReadError();
  }
  const result = await read(snapshot);
  await confirmCanonicalSnapshot(client, snapshot);
  return result;
}
