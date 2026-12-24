import type { Hex, PublicClient } from 'viem';
import type { ReadPoint } from './index.js';
import { AvaReadError } from './read-errors.js';
import { createPinnedHelperPoint, inheritPinnedHelperScope, type CanonicalBlockPoint } from './helper-scope.js';
import { assertValidReadPoint, isBytes32Hex, readBlockParams } from './validation.js';

export { assertValidReadPoint } from './validation.js';
export const toReadBlockParams = (point?: ReadPoint) => readBlockParams(point);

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

export class CanonicalSnapshotChanged extends AvaReadError {
  override readonly name = 'CanonicalSnapshotChanged';
}

const ACTIVE_CANONICAL_SNAPSHOTS = /*#__PURE__*/ new WeakMap<object, PublicClient>();

/** Package-internal check: true while `checkpoint` is the active snapshot inside `withCanonicalSnapshot(client, ...)`. */
export function isActiveCanonicalSnapshot(client: PublicClient, checkpoint: unknown): boolean {
  return !!checkpoint && typeof checkpoint === 'object' && ACTIVE_CANONICAL_SNAPSHOTS.get(checkpoint) === client;
}

/** Confirm that the canonical block at the requested height still identifies the snapshot. */
export async function confirmCanonicalSnapshot(
  client: PublicClient,
  { blockNumber, blockHash, timestamp }: Pick<CanonicalSnapshot, 'blockNumber' | 'blockHash'> & Partial<Pick<CanonicalSnapshot, 'timestamp'>>,
): Promise<void> {
  const current = await readBlock(client, { blockNumber });
  if (current.number !== blockNumber) throw new AvaReadError();
  if (current.hash.toLowerCase() !== blockHash.toLowerCase()) throw new CanonicalSnapshotChanged();
  if (timestamp !== undefined && (
    typeof timestamp !== 'bigint' || timestamp < 0n
    || typeof current.timestamp !== 'bigint' || current.timestamp < 0n
    || current.timestamp !== timestamp
  )) {
    throw new AvaReadError();
  }
}

async function runSnapshotRead<T>(
  client: PublicClient,
  snapshot: Pick<CanonicalSnapshot, 'blockNumber' | 'blockHash'> & Partial<Pick<CanonicalSnapshot, 'timestamp'>>,
  read: () => Promise<T>,
  confirm: boolean,
): Promise<T> {
  let result: T;
  try {
    result = await read();
  } catch (error) {
    if (!(error instanceof CanonicalSnapshotChanged)) {
      try { await confirmCanonicalSnapshot(client, snapshot); }
      catch (e) { if (e instanceof CanonicalSnapshotChanged) throw e; }
    }
    throw error;
  }
  if (confirm) await confirmCanonicalSnapshot(client, snapshot);
  return result;
}

/** Execute a read at a known snapshot and classify mid-read reorgs as `CanonicalSnapshotChanged`. */
export function runCanonicalSnapshotRead<
  TSnapshot extends Pick<CanonicalSnapshot, 'blockNumber' | 'blockHash'> & Partial<Pick<CanonicalSnapshot, 'timestamp'>>,
  T,
>(
  client: PublicClient,
  snapshot: TSnapshot,
  read: (snapshot: TSnapshot) => Promise<T>,
): Promise<T> {
  return runSnapshotRead(client, snapshot, () => read(snapshot), true);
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
        || typeof block.timestamp !== 'bigint' || block.timestamp < 0n) throw new AvaReadError();
    if (typeof point === 'bigint' && block.number !== point) throw new AvaReadError();
    if (point !== undefined && typeof point !== 'bigint') {
      if (block.hash.toLowerCase() !== point.blockHash.toLowerCase()) throw new AvaReadError();
      await confirmCanonicalSnapshot(client, {
        blockNumber: block.number, blockHash: block.hash, timestamp: block.timestamp,
      });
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
  return runCanonicalSnapshotRead(client, snapshot, async s => {
    ACTIVE_CANONICAL_SNAPSHOTS.set(s, client);
    try {
      return await read(s);
    } finally {
      ACTIVE_CANONICAL_SNAPSHOTS.delete(s);
    }
  });
}

/** Verify chain ID alongside a canonical snapshot read, reporting chain mismatches first. */
export async function withVerifiedCanonicalSnapshot<T>(
  client: PublicClient,
  chainId: number,
  read: (snapshot: CanonicalSnapshot) => Promise<T>,
  point?: ReadPoint,
): Promise<T> {
  if (point !== undefined) assertValidReadPoint(point);
  const [chainIdRes, snapRes] = await Promise.allSettled([
    Promise.resolve().then(() => client.getChainId()),
    withCanonicalSnapshot(client, read, point),
  ]);
  if (chainIdRes.status === 'rejected' || chainIdRes.value !== chainId) {
    throw new AvaReadError();
  }
  if (snapRes.status === 'rejected') throw snapRes.reason;
  return snapRes.value;
}

/**
 * Resolve a read point to a canonical block hash and execute a multi-wave read.
 * - `{ blockHash, requireCanonical: true }`: uses the supplied block hash directly (0 `getBlock` RPCs).
 * - `undefined`: pins `'latest'` to its block hash (1 `getBlock` RPC) and rechecks canonicality on error.
 * - `bigint`: pins the exact height (`getBlock({ blockNumber })`), runs all reads against
 *   `{ blockHash, requireCanonical: true }`, and confirms the height still resolves to that hash.
 */
export async function withResolvedReadPoint<T>(
  client: PublicClient,
  point: ReadPoint | undefined,
  read: (resolvedPoint: CanonicalBlockPoint) => Promise<T>,
): Promise<T> {
  if (point !== undefined) {
    assertValidReadPoint(point);
    if (typeof point !== 'bigint') {
      return read(inheritPinnedHelperScope(point, { blockHash: point.blockHash, requireCanonical: true as const }));
    }
    const block = await readBlock(client, { blockNumber: point });
    if (block.number !== point) throw new AvaReadError();
    const pinned = createPinnedHelperPoint({ blockHash: block.hash, requireCanonical: true as const });
    return runCanonicalSnapshotRead(client, { blockNumber: point, blockHash: block.hash }, () => read(pinned));
  }
  const head = await readBlock(client, { blockTag: 'latest' });
  const pinned = createPinnedHelperPoint({ blockHash: head.hash, requireCanonical: true as const });
  return runSnapshotRead(client, { blockNumber: head.number, blockHash: head.hash }, () => read(pinned), false);
}

/**
 * Verify chain ID and execute a multi-call read at one pinned canonical block hash.
 * - `undefined`: pins `'latest'` to its block hash (1 `getBlock` RPC) and rechecks canonicality on error.
 * - `{ blockHash, requireCanonical: true }`: uses the supplied block hash directly (0 `getBlock` RPCs).
 * - `bigint`: pins the exact block height (`getBlock({ blockNumber })`), runs all reads against
 *   `{ blockHash, requireCanonical: true }`, and confirms the height still resolves to that hash.
 */
export async function runPinnedRead<T>(
  client: PublicClient,
  chainId: number | undefined,
  point: ReadPoint | undefined,
  read: (resolvedPoint: { blockHash: Hex; requireCanonical: true }) => Promise<T>,
  onChainMismatch: () => never = () => { throw new AvaReadError(); },
  preserveChainError = false,
): Promise<T> {
  if (point !== undefined) assertValidReadPoint(point);
  const isNum = typeof point === 'bigint';
  const explicitHash = !isNum && point !== undefined ? point.blockHash : undefined;
  const pinTask = isNum || point === undefined
    ? readBlock(client, isNum ? { blockNumber: point } : { blockTag: 'latest' }).then(b => {
      if (isNum && b.number !== point) throw new AvaReadError();
      return b;
    })
    : undefined;
  const [chainRes, pinnedRes] = await Promise.allSettled([
    chainId !== undefined ? Promise.resolve().then(() => client.getChainId()) : undefined,
    pinTask,
  ]);
  if (chainId !== undefined) {
    if (chainRes.status === 'rejected') {
      if (preserveChainError) throw chainRes.reason;
      throw new AvaReadError();
    }
    if (chainRes.value !== chainId) onChainMismatch();
  }
  if (pinnedRes.status === 'rejected') throw pinnedRes.reason;
  const block = pinnedRes.value;
  const blockHash = block ? block.hash : explicitHash!;
  const resolved = { blockHash, requireCanonical: true as const };
  if (!block) return read(resolved);
  return runSnapshotRead(client, { blockNumber: block.number, blockHash }, () => read(resolved), isNum);
}

export async function withPinnedReadPoint<T>(
  client: PublicClient,
  chainId: number | undefined,
  point: ReadPoint | undefined,
  read: (resolvedPoint: { blockHash: Hex; requireCanonical: true }) => Promise<T>,
  onChainMismatch?: () => never,
  preserveChainError?: boolean,
): Promise<T> {
  const preserve = point !== undefined && typeof point !== 'bigint' ? point : undefined;
  return runPinnedRead(
    client,
    chainId,
    point,
    resolved => read(preserve ? inheritPinnedHelperScope(preserve, resolved) : resolved),
    onChainMismatch,
    preserveChainError,
  );
}
