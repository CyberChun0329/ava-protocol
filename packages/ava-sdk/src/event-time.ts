import { zeroHash, type Hex, type PublicClient } from 'viem';
import { AvaReadError } from './read-errors.js';
import { CanonicalSnapshotChanged, withCanonicalSnapshot } from './read-point.js';
import type { CanonicalEventReceipt } from './receipts.js';
import { isBytes32Hex as hash } from './validation.js';

const UNKNOWN = 0 as const;
const BEFORE = 1 as const;
const SAME_POINT = 2 as const;
const AFTER = 3 as const;

export const EventTimeRelation = { Unknown: UNKNOWN, Before: BEFORE, SamePoint: SAME_POINT, After: AFTER } as const;
export type EventTimeRelation = typeof EventTimeRelation[keyof typeof EventTimeRelation];

export interface EventTimePoint {
  readonly secondsSinceEpoch: bigint;
  readonly orderInSecond?: bigint;
  /** Nonzero timeline ID. The application verifies that the evidence belongs to this timeline. */
  readonly timeline?: Hex;
}

export interface RecordedPosition {
  readonly secondsSinceEpoch: bigint;
  readonly ordinal: bigint;
  readonly stream: Hex;
}

export interface RecordedCut {
  readonly secondsSinceEpoch: bigint;
  /** First ID that had not been assigned in this stream when the cut was recorded. */
  readonly nextOrdinal: bigint;
  readonly stream: Hex;
}

const MAX_UINT256 = (1n << 256n) - 1n;
const uint = (value: unknown): value is bigint => typeof value === 'bigint' && value >= 0n && value <= MAX_UINT256;

function sameDomain(first: Hex | undefined, second: Hex | undefined): boolean {
  return hash(first) && hash(second) && first !== zeroHash && first.toLowerCase() === second.toLowerCase();
}

function order(first: bigint | number, second: bigint | number): EventTimeRelation {
  return first < second ? BEFORE : first > second ? AFTER : SAME_POINT;
}

/** Compare by timestamp first. Within one second, two ordered positions on the same verified timeline are required. */
export function compareEventPoints(first: EventTimePoint, second: EventTimePoint): EventTimeRelation {
  if (!uint(first.secondsSinceEpoch) || !uint(second.secondsSinceEpoch)) return UNKNOWN;
  const seconds = order(first.secondsSinceEpoch, second.secondsSinceEpoch);
  if (seconds !== SAME_POINT) return seconds;
  if (!sameDomain(first.timeline, second.timeline) || !uint(first.orderInSecond) || !uint(second.orderInSecond)) {
    return UNKNOWN;
  }
  return order(first.orderInSecond, second.orderInSecond);
}

/** Compare a record with a verified checkpoint in the same stream. Within one second, IDs below `nextOrdinal` precede it. */
export function compareRecordedCut(record: RecordedPosition, cut: RecordedCut): EventTimeRelation {
  if (!sameDomain(record.stream, cut.stream) || !uint(record.secondsSinceEpoch) || !uint(cut.secondsSinceEpoch)) {
    return UNKNOWN;
  }
  const seconds = order(record.secondsSinceEpoch, cut.secondsSinceEpoch);
  if (seconds !== SAME_POINT) return seconds;
  if (!uint(record.ordinal) || !uint(cut.nextOrdinal) || record.ordinal === 0n || cut.nextOrdinal === 0n) return UNKNOWN;
  return record.ordinal < cut.nextOrdinal ? BEFORE : AFTER;
}

type LogPosition = Pick<CanonicalEventReceipt, 'chainId' | 'blockNumber' | 'blockHash' | 'logIndex' | 'transactionHash'>;

const isValidPosition = (p: LogPosition): boolean =>
  uint(p.blockNumber) && hash(p.blockHash) && hash(p.transactionHash) && Number.isSafeInteger(p.logIndex) && p.logIndex >= 0;

/**
 * Compare log order after rechecking the blocks of two previously verified receipts.
 * This orders the log writes. Stale or inconsistent positions return `Unknown`. Failed RPC reads
 * raise `read_unavailable`.
 */
export async function compareCanonicalEventOrder(client: PublicClient, first: LogPosition,
  second: LogPosition): Promise<EventTimeRelation> {
  const a = { ...first }, b = { ...second };
  if (a.chainId !== b.chainId || !Number.isSafeInteger(a.chainId) || a.chainId < 1
      || !isValidPosition(a) || !isValidPosition(b)) {
    return UNKNOWN;
  }
  if (a.blockNumber === b.blockNumber && a.blockHash.toLowerCase() !== b.blockHash.toLowerCase()) return UNKNOWN;
  try {
    const [chainIdRes, relationRes] = await Promise.allSettled([
      client.getChainId(),
      withCanonicalSnapshot(client, async snapshot => {
        if (a.blockNumber > snapshot.blockNumber || b.blockNumber > snapshot.blockNumber) return UNKNOWN;
        const positions = a.blockNumber === b.blockNumber ? [a] : [a, b];
        const blocks = await Promise.all(positions.map(p => p.blockNumber === snapshot.blockNumber
          ? { hash: snapshot.blockHash, number: snapshot.blockNumber }
          : client.getBlock({ blockNumber: p.blockNumber })));
        let hashMismatch = false;
        for (let i = 0; i < blocks.length; i++) {
          const block = blocks[i]!;
          const pos = positions[i]!;
          if (!hash(block.hash) || block.number !== pos.blockNumber) throw new AvaReadError();
          if (block.hash.toLowerCase() !== pos.blockHash.toLowerCase()) hashMismatch = true;
        }
        if (hashMismatch) return UNKNOWN;
        const blockOrder = order(a.blockNumber, b.blockNumber);
        if (blockOrder !== SAME_POINT) return blockOrder;
        const logOrder = order(a.logIndex, b.logIndex);
        if (logOrder !== SAME_POINT) return logOrder;
        return a.transactionHash.toLowerCase() === b.transactionHash.toLowerCase() ? SAME_POINT : UNKNOWN;
      }),
    ]);
    if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
    if (chainIdRes.value !== a.chainId) return UNKNOWN;
    if (relationRes.status === 'rejected') throw relationRes.reason;
    return relationRes.value;
  } catch (error) {
    if (error instanceof CanonicalSnapshotChanged) return UNKNOWN;
    throw new AvaReadError();
  }
}
