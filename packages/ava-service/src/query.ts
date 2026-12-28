import type { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { keccak256, stringToHex, zeroAddress, type Abi, type Address, type Hex, type PublicClient } from 'viem';
import { correctionsAbi } from '@ava-protocol/sdk';
import {
  CONTROL_CHAR_RE,
  MAX_UINT256,
  isAddressHex,
  isBytes32Hex,
  isObjectRecord,
  isPlainObject,
  isPositiveUint256BigInt,
  isReservedObjectKey,
  isUint256BigInt,
  normalizeChainPin,
  parseUint256Decimal,
  parseUint256Input,
  sameBlockHash,
  type FinalityTag,
} from './chain-policy.ts';
import { mapBounded as mapBoundedConcurrent } from './concurrency.ts';
import {
  decodeBlockLogsSync,
  indexSourceEvents,
  isValidAbiInputs,
  isValidScalarArgument,
  normalizeEventAbi,
  type DecodedBlockLog,
  type IndexedSource,
  type PendingCaseAttribution,
} from './query-decoder.ts';
import {
  BLOOM_HEX,
  ZERO_BLOOM,
  anyProbeMatchesBloom,
  compileBloomProbes,
  isRangeLimitError,
  isTransientRateLimitError,
  type BloomProbe,
} from './query-rpc.ts';
import { decodeCursorPayload, encodeCursorPayload, inImmediateTxn, openWalDatabase, prepareCachedStatement, tryCheckpointWalTruncate } from './sqlite.ts';

import type { QueryEvent, QueryHealth, QuerySyncMetrics } from '@ava-protocol/sdk';
export type { QueryEvent, QueryHealth, QuerySyncMetrics } from '@ava-protocol/sdk';

export interface QueryOptions {
  client: PublicClient;
  databasePath: string;
  /** Add indexes without changing decoder identity. Omitting indexedArgs on reopen retains existing indexes. */
  sources: Record<string, { address: Address; abi: Abi; indexedArgs?: readonly string[] }>;
  startBlock?: bigint;
  confirmations?: number;
  syncBatchSize?: number;
  /** Use eth_getLogs by block hash by default. Range mode batches logs per sync window with chain checks and per-block fallback. */
  logFetchMode?: 'per-block' | 'range';
  /** Explicitly opt in to adding new additionalSources to an existing database with crash-safe historical backfill. */
  allowSourceExpansion?: boolean;
  /** Verify the configured chain identity before persisting chain metadata or indexed blocks. */
  expectedChainId?: number;
  expectedGenesisHash?: Hex;
  /** Optional finalized anchor block height for EIP-4444 history-pruned RPCs (default 0n). Non-zero values require expectedGenesisHash. */
  chainAnchorBlock?: bigint;
  /** Optional finality block tag ('latest' | 'safe' | 'finalized', default 'latest') bounding the sync target alongside confirmations. */
  finalityTag?: FinalityTag;
  /** Bounded retries for transient HTTP 429 / 503 RPC rate limits (integer 0..5, default 3). */
  rpcMaxRetries?: number;
  /** Base exponential backoff delay in milliseconds for transient RPC retries (integer 0..5000, default 100). */
  rpcRetryBaseDelayMs?: number;
  /** Optional synchronous hook invoked right after each committed rollback, backfill, or block window. */
  onCommitted?: (health: QueryHealth, meta?: { readonly backfilled?: boolean }) => void;
}
export interface EventFilter {
  source?: string;
  expectedSourceAddress?: Address;
  event?: string;
  appId?: Hex;
  workflowKey?: Hex;
  fromBlock?: bigint;
  after?: string;
  limit?: number;
  arg?: { name: string; value: string };
  before?: { blockNumber: bigint; logIndex: number };
  order?: 'asc' | 'desc';
  at?: { blockNumber: bigint; blockHash: Hex };
}
export class QueryCursorError extends Error {}
export class QueryFilterError extends Error {}
export interface BoundedItems<T> {
  readonly items: T[];
  readonly truncated: boolean;
}
export interface BoundedQueryEvents {
  readonly items: QueryEvent[];
  readonly truncated: boolean;
}
interface CreatedRequestSummary {
  readonly requestId: bigint;
  readonly recognisedStateId: bigint;
  readonly exactCommitment?: boolean;
}
type Row = Record<string, string | number>;
interface PendingBackfill {
  targetConfig: string;
  sources: string[];
  nextBlock: string;
}
interface NormalizedConfig {
  startBlock: string;
  confirmations: number;
  sources: Record<string, { address: Address; abi: Abi }>;
}
const bigintReplacer = (_key: string, v: unknown) => (typeof v === 'bigint' ? v.toString() : v);
const json = (value: unknown): string => JSON.stringify(value, bigintReplacer);
const ABI_ITEM_TYPES = new Set(['constructor', 'error', 'event', 'fallback', 'function', 'receive']);
const MAX_SOURCE_NAME_LENGTH = 80;

function isValidSourceName(name: string): boolean {
  return name.length > 0
    && name.length <= MAX_SOURCE_NAME_LENGTH
    && !CONTROL_CHAR_RE.test(name)
    && !isReservedObjectKey(name);
}

function isValidAbiArray(abi: unknown): abi is readonly unknown[] {
  if (!Array.isArray(abi)) return false;
  for (let i = 0; i < abi.length; i += 1) {
    if (!Object.hasOwn(abi, i)) return false;
    const item = abi[i];
    if (!isPlainObject(item) || typeof item.type !== 'string' || !ABI_ITEM_TYPES.has(item.type)) {
      return false;
    }
    if (item.type === 'event' && (typeof item.name !== 'string' || !isValidAbiInputs(item.inputs))) {
      return false;
    }
  }
  return true;
}

function isValidIndexedArgs(indexedArgs: unknown): indexedArgs is readonly string[] {
  if (!Array.isArray(indexedArgs)) return false;
  for (let i = 0; i < indexedArgs.length; i += 1) {
    if (!Object.hasOwn(indexedArgs, i) || typeof indexedArgs[i] !== 'string') return false;
  }
  return true;
}
const ID_KIND_SPECS = {
  objects: { source: 'kernel', event: 'GovernedObjectRegistered', select: "e.height, e.log_index, b.hash, json_extract(e.args, '$.id') AS item_id" },
  recognitions: { source: 'kernel', event: 'RecognisedStateFormed', select: "e.height, e.log_index, b.hash, json_extract(e.args, '$.id') AS item_id" },
  requests: { source: 'requests', event: 'RequestCreated', select: "e.height, e.log_index, b.hash, json_extract(e.args, '$.requestId') AS item_id" },
} as const;
const SELECT_EVENTS_JOIN = 'SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height';
const ORDER_EVENTS_ASC = 'ORDER BY e.height ASC, e.log_index ASC';
type BoundedSqlPair = readonly [all: string, bounded: string];
const boundedSqlPair = (where: string, limit = '?', select = SELECT_EVENTS_JOIN): BoundedSqlPair => [
  `${select} WHERE ${where} ${ORDER_EVENTS_ASC} LIMIT ${limit}`,
  `${select} WHERE ${where} AND e.height <= ? ${ORDER_EVENTS_ASC} LIMIT ${limit}`,
];
const groupedBoundedSqlPair = (
  valExpr: string,
  wherePrefix: string,
  keyExpr: string,
): BoundedSqlPair => [
  `SELECT ids.value AS group_id,
    (SELECT json_group_array(val) FROM (
      SELECT ${valExpr} AS val
      FROM q_events e
      WHERE ${wherePrefix}
        AND ${keyExpr} = ids.value
      ${ORDER_EVENTS_ASC}
      LIMIT ?
    )) AS vals
  FROM json_each(?) AS ids`,
  `SELECT ids.value AS group_id,
    (SELECT json_group_array(val) FROM (
      SELECT ${valExpr} AS val
      FROM q_events e
      WHERE ${wherePrefix}
        AND ${keyExpr} = ids.value
        AND e.height <= ?
      ${ORDER_EVENTS_ASC}
      LIMIT ?
    )) AS vals
  FROM json_each(?) AS ids`,
];
const WHERE_FORMED_BY_ID = "e.source = 'kernel' AND e.event = 'RecognisedStateFormed' AND CAST(json_extract(e.args, '$.id') AS TEXT) = ?";
const WHERE_FORMED_BY_OBJECT = "e.source = 'kernel' AND e.event = 'RecognisedStateFormed' AND CAST(json_extract(e.args, '$.governedObjectId') AS TEXT) = ?";
const WHERE_STATE_TRANSITIONS = "e.source = 'kernel' AND e.event = 'RecognisedStateTransitioned' AND CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT) = ?";
const WHERE_CORE_CHALLENGES = "e.source = 'challenges' AND e.event = 'ChallengeFiled' AND CAST(json_extract(e.args, '$.challengedRecognisedStateId') AS TEXT) = ?";
const WHERE_REQUEST_EVENTS = "e.source = 'requests' AND e.event = ? AND CAST(json_extract(e.args, '$.requestId') AS TEXT) = ?";
const WHERE_REQUESTS_FOR_STATE = "e.source = 'requests' AND e.event = 'RequestCreated' AND CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT) = ?";
const SQL_FORMED_BY_ID = boundedSqlPair(WHERE_FORMED_BY_ID, '1');
const SQL_FORMED_META_BY_ID = boundedSqlPair(
  WHERE_FORMED_BY_ID,
  '1',
  "SELECT e.height, json_extract(e.args, '$.transitionId') AS transition_id FROM q_events e",
);
const SQL_FORMED_META_BY_STATES: BoundedSqlPair = [
  `SELECT ids.value AS state_id,
    (SELECT json_array(e.height, json_extract(e.args, '$.transitionId'))
      FROM q_events e
      WHERE e.source = 'kernel'
        AND e.event = 'RecognisedStateFormed'
        AND CAST(json_extract(e.args, '$.id') AS TEXT) = ids.value
      ${ORDER_EVENTS_ASC}
      LIMIT 1) AS meta
  FROM json_each(?) AS ids`,
  `SELECT ids.value AS state_id,
    (SELECT json_array(e.height, json_extract(e.args, '$.transitionId'))
      FROM q_events e
      WHERE e.source = 'kernel'
        AND e.event = 'RecognisedStateFormed'
        AND CAST(json_extract(e.args, '$.id') AS TEXT) = ids.value
        AND e.height <= ?
      ${ORDER_EVENTS_ASC}
      LIMIT 1) AS meta
  FROM json_each(?) AS ids`,
];
const SQL_FORMED_BY_OBJECT = boundedSqlPair(WHERE_FORMED_BY_OBJECT);
const SQL_FORMED_IDS_BY_OBJECT = boundedSqlPair(
  WHERE_FORMED_BY_OBJECT,
  '?',
  "SELECT json_extract(e.args, '$.id') AS val FROM q_events e",
);
const SQL_FORMED_IDS_BY_OBJECTS = groupedBoundedSqlPair(
  "json_extract(e.args, '$.id')",
  "e.source = 'kernel' AND e.event = 'RecognisedStateFormed'",
  "CAST(json_extract(e.args, '$.governedObjectId') AS TEXT)",
);
const SQL_STATE_TRANSITIONS = boundedSqlPair(WHERE_STATE_TRANSITIONS);
const SQL_STATE_TRANSITION_IDS = boundedSqlPair(
  WHERE_STATE_TRANSITIONS,
  '?',
  "SELECT json_extract(e.args, '$.transitionId') AS val FROM q_events e",
);
const SQL_STATE_TRANSITION_IDS_BY_STATES = groupedBoundedSqlPair(
  "json_extract(e.args, '$.transitionId')",
  "e.source = 'kernel' AND e.event = 'RecognisedStateTransitioned'",
  "CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT)",
);
const SQL_CORE_CHALLENGES = boundedSqlPair(WHERE_CORE_CHALLENGES);
const SQL_CORE_CHALLENGE_IDS = boundedSqlPair(
  WHERE_CORE_CHALLENGES,
  '?',
  "SELECT json_extract(e.args, '$.challengeId') AS val FROM q_events e",
);
const SQL_CORE_CHALLENGE_IDS_BY_STATES = groupedBoundedSqlPair(
  "json_extract(e.args, '$.challengeId')",
  "e.source = 'challenges' AND e.event = 'ChallengeFiled'",
  "CAST(json_extract(e.args, '$.challengedRecognisedStateId') AS TEXT)",
);
const SQL_REQUEST_EVENTS = boundedSqlPair(WHERE_REQUEST_EVENTS);
const SQL_REQUEST_CHALLENGE_IDS = boundedSqlPair(
  WHERE_REQUEST_EVENTS,
  '?',
  "SELECT json_extract(e.args, '$.challengeId') AS val FROM q_events e",
);
const SQL_REQUESTS_FOR_STATE = boundedSqlPair(WHERE_REQUESTS_FOR_STATE);
const SQL_SOURCE_EVENTS_AT_BLOCK = `${SELECT_EVENTS_JOIN} WHERE e.source = ? AND e.event = ? AND e.height = ? ORDER BY e.log_index ASC LIMIT ?`;
const SQL_SOURCE_EVENTS_AT_BLOCK_TX = `${SELECT_EVENTS_JOIN} WHERE e.source = ? AND e.event = ? AND e.height = ? AND lower(e.transaction_hash) = ? ORDER BY e.log_index ASC LIMIT ?`;
const SQL_SOURCE_EVENTS_ALL = `${SELECT_EVENTS_JOIN} WHERE e.source = ? ${ORDER_EVENTS_ASC}`;
const SQL_SOURCE_EVENTS_FROM = `${SELECT_EVENTS_JOIN} WHERE e.source = ? AND e.height >= ? ${ORDER_EVENTS_ASC}`;
const extractItemId = (row: Row): string => String(row.item_id);
function unpadHeight(padded: string): string {
  let i = 0;
  const last = padded.length - 1;
  while (i < last && padded.charCodeAt(i) === 48) i++;
  return i === 0 ? padded : padded.slice(i);
}
function rowToEvent(row: Row): QueryEvent {
  return {
    source: String(row.source),
    address: row.address as Address,
    event: String(row.event),
    args: JSON.parse(String(row.args)),
    blockNumber: unpadHeight(String(row.height)),
    blockHash: row.hash as Hex,
    parentHash: row.parent_hash as Hex,
    transactionHash: row.transaction_hash as Hex,
    logIndex: Number(row.log_index),
  };
}
function sliceBoundedRows(rows: Row[], limit: number): { readonly rows: Row[]; readonly truncated: boolean } {
  const truncated = rows.length > limit;
  if (truncated) rows.length = limit;
  return { rows, truncated };
}
function parseNormalizedConfig(raw: string): NormalizedConfig | undefined {
  try {
    const parsed = JSON.parse(raw);
    if (!isPlainObject(parsed)) return undefined;
    const keys = Object.keys(parsed);
    if (keys.length !== 3 || !Object.hasOwn(parsed, 'confirmations') || !Object.hasOwn(parsed, 'sources') || !Object.hasOwn(parsed, 'startBlock')) return undefined;
    if (typeof parsed.startBlock !== 'string' || typeof parsed.confirmations !== 'number'
      || !Number.isSafeInteger(parsed.confirmations) || !isPlainObject(parsed.sources)) return undefined;
    const sources: Record<string, { address: Address; abi: Abi }> = Object.create(null);
    for (const [name, source] of Object.entries(parsed.sources)) {
      if (!isValidSourceName(name) || !isPlainObject(source)) return undefined;
      if (typeof source.address !== 'string' || !isValidAbiArray(source.abi)) {
        return undefined;
      }
      sources[name] = {
        address: source.address.toLowerCase() as Address,
        abi: normalizeEventAbi(source.abi),
      };
    }
    return { startBlock: parsed.startBlock, confirmations: parsed.confirmations, sources };
  } catch {
    return undefined;
  }
}
const RPC_CONCURRENCY_LIMIT = 16;

function mapBounded<T, U>(items: readonly T[], fn: (item: T) => Promise<U>): Promise<U[]> {
  return mapBoundedConcurrent(items, RPC_CONCURRENCY_LIMIT, item => fn(item));
}

const height = (value: bigint): string => value.toString().padStart(78, '0');
const appIndexSql = "CREATE INDEX IF NOT EXISTS q_events_app_order ON q_events(lower(json_extract(args, '$.appId')), height, log_index)";
// Validate the identifier against the ABI before interpolation and bind values separately.
const scalarSql = (name: string) => `CASE json_type(args, '$.${name}') WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' ELSE CAST(json_extract(args, '$.${name}') AS TEXT) END`;
function requireScalarArgument(source: IndexedSource | undefined, name: string, event?: string): void {
  if (!isValidScalarArgument(source, name, event)) throw new QueryFilterError('unknown or ambiguous scalar event argument');
}
function stable(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, stable(v)]));
  return value;
}
// Non-narrowing wrapper so typed interface inputs keep their declared property types.
function isFilterRecord(value: unknown): boolean {
  return isObjectRecord(value);
}
function pageLimit(value = 50): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new QueryFilterError('limit must be a positive integer');
  return Math.min(value, 100);
}

/** Local SQLite event index for canonical chain history. */
export class AvaQuery {
  private static readonly MAX_STMT_CACHE = 64;
  private static readonly RANGE_SPAN_RECOVERY_THRESHOLD = 16;
  private static readonly OPTIMIZE_EVENT_THRESHOLD = 1000;
  private readonly db: DatabaseSync;
  private readonly client: PublicClient;
  private readonly sources: QueryOptions['sources'];
  private readonly indexedSources: Map<string, IndexedSource>;
  private readonly sourcesByAddress: Map<string, [string, IndexedSource]>;
  private readonly watchedAddresses: Address[];
  private readonly watchedBloomProbes: readonly (readonly BloomProbe[])[];
  private readonly staticStmtCache = new Map<string, ReturnType<DatabaseSync['prepare']>>();
  private readonly stmtCache = new Map<string, ReturnType<DatabaseSync['prepare']>>();
  private readonly stmtTip: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtMetaGet: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtMetaSet: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtBlockHash: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtInsertBlock: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtInsertEvent: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtDeleteEventsAfter: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtDeleteBlocksAfter: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtEventsByReceiptDigest: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtLatestAnchoredBatch: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtSourceEventsAll: ReturnType<DatabaseSync['prepare']>;
  private readonly stmtSourceEventsFrom: ReturnType<DatabaseSync['prepare']>;
  private sourceEventsAllInUse = false;
  private sourceEventsFromInUse = false;
  private cachedChain?: Record<string, unknown>;
  private cachedChainJson?: string;
  private lastSyncCheckpoint?: string;
  private hasPendingBackfill = false;
  private readonly indexId: string;
  private readonly startBlock: bigint;
  private readonly confirmations: number;
  private readonly syncBatchSize: number;
  private readonly logFetchMode: 'per-block' | 'range';
  private readonly expectedChainId?: number;
  private readonly expectedGenesisHash?: Hex;
  private readonly chainAnchorBlock: bigint;
  private readonly finalityTag: FinalityTag;
  private readonly rpcMaxRetries: number;
  private readonly rpcRetryBaseDelayMs: number;
  private readonly onCommitted?: (health: QueryHealth, meta?: { readonly backfilled?: boolean }) => void;
  private readonly argumentIndexSql: string[];
  private indexesEnsured = false;
  private eventsSinceOptimize = 0;
  private optimizedClean = false;
  private effectiveRangeSpan: number;
  private healthyRangeChunks = 0;
  private readonly metrics = {
    rangeWindows: 0,
    rangeBisections: 0,
    rangeFallbacks: 0,
    bloomVerifiedBlocks: 0,
    bloomSkippedBlocks: 0,
    rpcRetries: 0,
  };
  private status: QueryHealth['status'] = 'not_synced';
  private error?: string;
  private headBlock?: string;
  private targetBlock?: string;
  private lastSyncAt?: string;
  private syncing?: Promise<QueryHealth>;

  constructor(options: QueryOptions) {
    this.client = options.client;
    this.startBlock = options.startBlock === undefined ? 0n : options.startBlock;
    this.confirmations = options.confirmations ?? 1;
    this.syncBatchSize = options.syncBatchSize ?? 16;
    this.logFetchMode = options.logFetchMode ?? 'per-block';
    this.expectedChainId = options.expectedChainId;
    if (this.expectedChainId !== undefined && (!Number.isSafeInteger(this.expectedChainId) || this.expectedChainId < 1)) {
      throw new Error('invalid expectedChainId');
    }
    const pin = normalizeChainPin({
      expectedGenesisHash: options.expectedGenesisHash,
      chainAnchorBlock: options.chainAnchorBlock,
    });
    this.expectedGenesisHash = pin.expectedGenesisHash;
    this.chainAnchorBlock = pin.chainAnchorBlock;
    this.finalityTag = options.finalityTag ?? 'latest';
    if (this.finalityTag !== 'latest' && this.finalityTag !== 'safe' && this.finalityTag !== 'finalized') {
      throw new Error('finalityTag must be latest, safe, or finalized');
    }
    this.rpcMaxRetries = options.rpcMaxRetries ?? 3;
    if (!Number.isSafeInteger(this.rpcMaxRetries) || this.rpcMaxRetries < 0 || this.rpcMaxRetries > 5) {
      throw new Error('rpcMaxRetries must be an integer between 0 and 5');
    }
    this.rpcRetryBaseDelayMs = options.rpcRetryBaseDelayMs ?? 100;
    if (!Number.isSafeInteger(this.rpcRetryBaseDelayMs) || this.rpcRetryBaseDelayMs < 0 || this.rpcRetryBaseDelayMs > 5000) {
      throw new Error('rpcRetryBaseDelayMs must be an integer between 0 and 5000');
    }
    this.onCommitted = options.onCommitted;
    if (this.logFetchMode !== 'per-block' && this.logFetchMode !== 'range') throw new Error('logFetchMode must be per-block or range');
    if (!Number.isSafeInteger(this.syncBatchSize) || this.syncBatchSize < 1 || this.syncBatchSize > 100) throw new Error('syncBatchSize must be an integer between 1 and 100');
    this.effectiveRangeSpan = this.syncBatchSize;
    if (!isUint256BigInt(this.startBlock) || !Number.isSafeInteger(this.confirmations) || this.confirmations < 1) throw new Error('invalid startBlock or confirmations');
    if (!isPlainObject(options.sources)) throw new Error('sources must be a plain object');
    const normalizedEntries: [string, { address: Address; abi: Abi }][] = [];
    const indexedArgsBySource: [string, readonly string[]][] = [];
    for (const [name, source] of Object.entries(options.sources)) {
      if (!isValidSourceName(name)) throw new Error('sources require valid names');
      if (!isPlainObject(source)) throw new Error('sources require valid source objects');
      if (!isAddressHex(source.address) || source.address.toLowerCase() === zeroAddress) {
        throw new Error('sources require nonzero contract addresses');
      }
      if (!isValidAbiArray(source.abi)) throw new Error('sources require valid abi arrays');
      if (source.indexedArgs !== undefined) {
        if (!isValidIndexedArgs(source.indexedArgs)) throw new Error('sources require valid indexedArgs arrays');
        indexedArgsBySource.push([name, source.indexedArgs]);
      }
      normalizedEntries.push([name, {
        address: source.address.toLowerCase() as Address,
        abi: normalizeEventAbi(source.abi),
      }]);
    }
    this.sources = Object.fromEntries(normalizedEntries);
    const addresses = Object.values(this.sources).map(s => s.address);
    if (!addresses.length || new Set(addresses).size !== addresses.length) throw new Error('sources require distinct contract addresses');
    this.watchedAddresses = addresses;
    this.watchedBloomProbes = addresses.map(compileBloomProbes);
    this.indexedSources = new Map();
    this.sourcesByAddress = new Map();
    for (const [name, source] of Object.entries(this.sources)) {
      const indexed = indexSourceEvents(source);
      this.indexedSources.set(name, indexed);
      this.sourcesByAddress.set(source.address, [name, indexed]);
    }
    this.argumentIndexSql = indexedArgsBySource.flatMap(([name, indexedArgs]) => [...new Set(indexedArgs)].map(arg => {
      requireScalarArgument(this.indexedSources.get(name), arg);
      const id = keccak256(stringToHex(json([name, arg]))).slice(2);
      return `CREATE INDEX IF NOT EXISTS q_events_arg_${id} ON q_events(${scalarSql(arg)}, height, log_index) WHERE source = '${name.replaceAll("'", "''")}'`;
    }));
    const config = json(stable({ startBlock: this.startBlock.toString(), confirmations: this.confirmations, sources: this.sources }));
    this.db = openWalDatabase(options.databasePath);
    try {
      const userVersion = Number((this.db.prepare('PRAGMA user_version').get() as { user_version?: number } | undefined)?.user_version ?? 0);
      if (userVersion < 1) this.db.exec('PRAGMA user_version = 1');
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS q_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS q_blocks (height TEXT PRIMARY KEY, hash TEXT NOT NULL, parent_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS q_events (
          height TEXT NOT NULL, log_index INTEGER NOT NULL, source TEXT NOT NULL, address TEXT NOT NULL,
          event TEXT NOT NULL, args TEXT NOT NULL, transaction_hash TEXT NOT NULL,
          PRIMARY KEY (height, log_index, source)
        );
      `);
      this.stmtTip = this.db.prepare('SELECT * FROM q_blocks ORDER BY height DESC LIMIT 1');
      this.stmtMetaGet = this.db.prepare('SELECT value FROM q_meta WHERE key = ?');
      this.stmtMetaSet = this.db.prepare('INSERT INTO q_meta VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
      this.stmtBlockHash = this.db.prepare('SELECT hash FROM q_blocks WHERE height = ?');
      this.stmtInsertBlock = this.db.prepare('INSERT INTO q_blocks VALUES (?, ?, ?)');
      this.stmtInsertEvent = this.db.prepare('INSERT OR IGNORE INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');
      this.stmtDeleteEventsAfter = this.db.prepare('DELETE FROM q_events WHERE height > ?');
      this.stmtDeleteBlocksAfter = this.db.prepare('DELETE FROM q_blocks WHERE height > ?');
      this.stmtEventsByReceiptDigest = this.db.prepare(
        `${SELECT_EVENTS_JOIN} WHERE e.source = ? AND json_extract(e.args, '$.receiptDigest') IS NOT NULL AND lower(json_extract(e.args, '$.receiptDigest')) = ? ${ORDER_EVENTS_ASC}`,
      );
      const batchIdText = "CAST(json_extract(e.args, '$.batchId') AS TEXT)";
      this.stmtLatestAnchoredBatch = this.db.prepare(
        `${SELECT_EVENTS_JOIN} WHERE e.source = ? AND e.event = 'OffchainBatchAnchored' AND lower(json_extract(e.args, '$.batchRoot')) = ? AND lower(json_extract(e.args, '$.appId')) = ? AND lower(json_extract(e.args, '$.workflowKey')) = ? AND json_type(e.args, '$.packageId') IN ('text', 'integer') AND CAST(json_extract(e.args, '$.packageId') AS TEXT) = ? AND json_type(e.args, '$.leafCount') IN ('text', 'integer') AND CAST(json_extract(e.args, '$.leafCount') AS TEXT) = ? AND json_type(e.args, '$.batchId') IN ('text', 'integer') AND length(CAST(json_extract(e.args, '$.batchId') AS BLOB)) = length(${batchIdText}) AND length(${batchIdText}) BETWEEN 1 AND 78 AND ${batchIdText} NOT GLOB '*[^0-9]*' AND (${batchIdText} = '0' OR substr(${batchIdText}, 1, 1) != '0') AND (length(${batchIdText}) < 78 OR ${batchIdText} <= '${MAX_UINT256.toString()}') ORDER BY e.height DESC, e.log_index DESC LIMIT 1`,
      );
      this.stmtSourceEventsAll = this.db.prepare(SQL_SOURCE_EVENTS_ALL);
      this.stmtSourceEventsFrom = this.db.prepare(SQL_SOURCE_EVENTS_FROM);
      this.reconcileConfig(config, options.allowSourceExpansion === true);
      this.cachedChainJson = this.meta('chain');
      this.lastSyncCheckpoint = this.meta('lastSyncCheckpoint');
      this.hasPendingBackfill = this.meta('pending_backfill') !== undefined;
      // Prepare indexes immediately for existing history and after the first sync for a new database.
      if (this.db.prepare('SELECT 1 FROM q_events LIMIT 1').get()) {
        this.ensureEventIndexes();
      }
      const existingIndexId = this.meta('indexId');
      if (existingIndexId === undefined) {
        this.indexId = randomUUID();
        this.setMeta('indexId', this.indexId);
      } else {
        this.indexId = existingIndexId;
      }
      this.lastSyncAt = this.meta('lastSyncAt');
    } catch (error) {
      try { this.db.close(); } catch { /* ignore */ }
      throw error;
    }
  }

  private ensureEventIndexes(): void {
    if (this.indexesEnsured) return;
    const listEventIndexes = (): string[] =>
      (this.db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'q_events'").all() as { name?: string }[])
        .map(row => row.name)
        .filter((name): name is string => typeof name === 'string');
    const existingIndexes = new Set(listEventIndexes());
    this.db.exec(`
      ${appIndexSql};
      CREATE INDEX IF NOT EXISTS q_events_source_height ON q_events(source, height, log_index);
      CREATE INDEX IF NOT EXISTS q_events_event_order ON q_events(event, height, log_index);
      CREATE INDEX IF NOT EXISTS q_events_source_event_order ON q_events(source, event, height, log_index);
      CREATE INDEX IF NOT EXISTS q_events_source_event_app_order ON q_events(source, event, lower(json_extract(args, '$.appId')), height, log_index);
      CREATE INDEX IF NOT EXISTS q_events_workflow_order ON q_events(lower(json_extract(args, '$.workflowKey')), height, log_index) WHERE json_extract(args, '$.workflowKey') IS NOT NULL;
      CREATE INDEX IF NOT EXISTS q_events_app_workflow_order ON q_events(lower(json_extract(args, '$.appId')), lower(json_extract(args, '$.workflowKey')), height, log_index) WHERE json_extract(args, '$.appId') IS NOT NULL AND json_extract(args, '$.workflowKey') IS NOT NULL;
      CREATE INDEX IF NOT EXISTS q_events_receipt_digest ON q_events(source, lower(json_extract(args, '$.receiptDigest')), height, log_index) WHERE json_extract(args, '$.receiptDigest') IS NOT NULL;
      CREATE INDEX IF NOT EXISTS q_events_offchain_batch_root ON q_events(source, lower(json_extract(args, '$.batchRoot')), height, log_index) WHERE event = 'OffchainBatchAnchored';
      CREATE INDEX IF NOT EXISTS q_events_kernel_formed_by_id ON q_events(CAST(json_extract(args, '$.id') AS TEXT), height, log_index) WHERE source = 'kernel' AND event = 'RecognisedStateFormed';
      CREATE INDEX IF NOT EXISTS q_events_kernel_formed_by_object ON q_events(CAST(json_extract(args, '$.governedObjectId') AS TEXT), height, log_index) WHERE source = 'kernel' AND event = 'RecognisedStateFormed';
      CREATE INDEX IF NOT EXISTS q_events_kernel_state_transitions ON q_events(CAST(json_extract(args, '$.recognisedStateId') AS TEXT), height, log_index) WHERE source = 'kernel' AND event = 'RecognisedStateTransitioned';
      CREATE INDEX IF NOT EXISTS q_events_challenges_by_target_state ON q_events(CAST(json_extract(args, '$.challengedRecognisedStateId') AS TEXT), height, log_index) WHERE source = 'challenges' AND event = 'ChallengeFiled';
      CREATE INDEX IF NOT EXISTS q_events_requests_by_request_id ON q_events(event, CAST(json_extract(args, '$.requestId') AS TEXT), height, log_index) WHERE source = 'requests';
      CREATE INDEX IF NOT EXISTS q_events_requests_by_state ON q_events(CAST(json_extract(args, '$.recognisedStateId') AS TEXT), height, log_index) WHERE source = 'requests' AND event = 'RequestCreated';
    `);
    for (const sql of this.argumentIndexSql) this.db.exec(sql);
    const createdIndex = listEventIndexes().some(name => !existingIndexes.has(name));
    const hasStats = Boolean(
      this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_stat1'").get()
      && this.db.prepare("SELECT 1 FROM sqlite_stat1 WHERE tbl = 'q_events' LIMIT 1").get(),
    );
    if (createdIndex || !hasStats) {
      try {
        this.db.exec('PRAGMA optimize=0x10002');
      } catch {
        /* Optimization is best-effort and must not fail open or sync. */
      }
    }
    this.indexesEnsured = true;
    this.eventsSinceOptimize = 0;
  }

  private optimizeIfNeeded(force = false): void {
    if (!this.indexesEnsured) return;
    if (force && this.optimizedClean) return;
    if (!force && this.eventsSinceOptimize < AvaQuery.OPTIMIZE_EVENT_THRESHOLD) return;
    try {
      this.db.exec('PRAGMA optimize');
    } catch {
      /* Optimization is best-effort and must not fail sync or shutdown. */
    }
    this.eventsSinceOptimize = 0;
    if (force) this.optimizedClean = true;
  }

  private reconcileConfig(config: string, allowSourceExpansion: boolean): void {
    const prior = this.meta('config');
    let deferConfigUpdate = false;
    let expandRelayTargetsOnCommit = false;
    if (prior !== undefined && prior === config && this.meta('pending_backfill') !== undefined) {
      throw new Error('query database has an incomplete source expansion backfill');
    }
    if (prior !== undefined && prior !== config) {
      const normalized = parseNormalizedConfig(prior);
      const compatible = normalized !== undefined && json(stable(normalized)) === config;
      if (compatible && this.meta('pending_backfill') !== undefined) {
        throw new Error('query database has an incomplete source expansion backfill');
      }
      if (!compatible) {
        let validExpansion = false;
        if (allowSourceExpansion && normalized !== undefined
          && normalized.startBlock === this.startBlock.toString()
          && normalized.confirmations === this.confirmations) {
          const allExistingPreserved = Object.entries(normalized.sources).every(([name, prev]) => {
            const current = Object.hasOwn(this.sources, name) ? this.sources[name] : undefined;
            return current !== undefined
              && current.address === prev.address
              && json(stable(current.abi)) === json(stable(prev.abi));
          });
          const addedNames = Object.keys(this.sources).filter(name => !Object.hasOwn(normalized.sources, name)).sort();
          if (allExistingPreserved && addedNames.length > 0) {
            const existingPendingRaw = this.meta('pending_backfill');
            if (existingPendingRaw !== undefined) {
              try {
                const pending = JSON.parse(existingPendingRaw) as PendingBackfill;
                const normalizedPendingTarget = typeof pending.targetConfig === 'string'
                  ? parseNormalizedConfig(pending.targetConfig)
                  : undefined;
                const targetMatches = pending.targetConfig === config
                  || (normalizedPendingTarget !== undefined && json(stable(normalizedPendingTarget)) === config);
                validExpansion = targetMatches
                  && JSON.stringify([...pending.sources].sort()) === JSON.stringify(addedNames)
                  && parseUint256Decimal(pending.nextBlock) !== undefined;
              } catch { validExpansion = false; }
              if (validExpansion) deferConfigUpdate = true;
            } else if (this.tip()) {
              this.setMeta('pending_backfill', json({
                targetConfig: config,
                sources: addedNames,
                nextBlock: this.startBlock.toString(),
              } satisfies PendingBackfill));
              validExpansion = true;
              deferConfigUpdate = true;
            } else {
              validExpansion = true;
              expandRelayTargetsOnCommit = true;
            }
          }
        }
        if (!validExpansion) {
          throw new Error('query database configuration mismatch');
        }
      }
    }
    if (prior !== config && !deferConfigUpdate) {
      this.transaction(() => {
        this.setMeta('config', config);
        if (expandRelayTargetsOnCommit) this.syncRelayTargetsIfPresent();
      });
    }
  }

  sync(): Promise<QueryHealth> {
    if (!this.syncing) this.syncing = this.synchronize().finally(() => { this.syncing = undefined; });
    return this.syncing;
  }

  private async synchronize(): Promise<QueryHealth> {
    try {
      let tip = this.tip();
      const initialTipHeight = tip ? BigInt(String(tip.height)) : undefined;
      const prefetchTipBlock = initialTipHeight !== undefined
        && initialTipHeight >= this.startBlock
        && initialTipHeight !== this.chainAnchorBlock;
      const [chainResult, genesisResult, headResult, finalityResult, prefetchedTipResult] = await Promise.allSettled([
        this.withRpcRetry(() => this.client.getChainId()),
        this.getBlockAt(this.chainAnchorBlock),
        this.withRpcRetry(() => this.client.getBlockNumber({ cacheTime: 0 })),
        this.finalityTag !== 'latest'
          ? this.withRpcRetry(() => this.client.getBlock({ blockTag: this.finalityTag }))
          : Promise.resolve(undefined),
        prefetchTipBlock
          ? this.getBlockAt(initialTipHeight)
          : Promise.resolve(undefined),
      ]);
      if (chainResult.status === 'rejected') throw chainResult.reason;
      if (genesisResult.status === 'rejected') throw genesisResult.reason;
      if (headResult.status === 'rejected') throw headResult.reason;
      if (finalityResult.status === 'rejected') throw finalityResult.reason;
      const chainId = chainResult.value, genesis = genesisResult.value, head = headResult.value;
      if (this.expectedChainId !== undefined && chainId !== this.expectedChainId) {
        throw new Error('configured chain ID mismatch');
      }
      if (this.expectedGenesisHash !== undefined && !sameBlockHash(genesis.hash, this.expectedGenesisHash)) {
        throw new Error('configured genesis hash mismatch');
      }
      const anchorBlock = this.chainAnchorBlock === 0n ? undefined : this.chainAnchorBlock.toString();
      const identity = json({ chainId, genesisHash: genesis.hash, anchorBlock });
      const priorIdentity = this.cachedChainJson;
      if (priorIdentity === undefined) {
        this.setMeta('chain', identity);
      } else if (priorIdentity !== identity) {
        const prior = this.cachedChain ?? (JSON.parse(priorIdentity) as Record<string, unknown>);
        if (!sameBlockHash(prior?.genesisHash, genesis.hash)
          || json({ ...prior, genesisHash: genesis.hash }) !== identity) {
          throw new Error('query database chain identity mismatch');
        }
      }
      if (!isUint256BigInt(head)) {
        throw new Error('inconsistent RPC block height');
      }
      this.headBlock = head.toString();
      let target = head - BigInt(this.confirmations - 1);
      if (this.finalityTag !== 'latest') {
        const finalityBlock = finalityResult.value;
        if (!finalityBlock || !isUint256BigInt(finalityBlock.number)
          || !isBytes32Hex(finalityBlock.hash)) {
          throw new Error(`${this.finalityTag} finality block unavailable`);
        }
        if (finalityBlock.number < target) target = finalityBlock.number;
      }
      this.targetBlock = target >= 0n ? target.toString() : undefined;
      let ancestor = initialTipHeight ?? this.startBlock - 1n;
      if (ancestor > target) ancestor = target;
      let verifiedCanonicalTip: { height: bigint; hash: string } | undefined;
      while (ancestor >= this.startBlock) {
        const saved = this.stmtBlockHash.get(height(ancestor)) as Row | undefined;
        let canonical: typeof genesis;
        if (ancestor === this.chainAnchorBlock) {
          canonical = genesis;
        } else if (prefetchTipBlock && ancestor === initialTipHeight) {
          if (prefetchedTipResult.status === 'rejected') throw prefetchedTipResult.reason;
          canonical = prefetchedTipResult.value!;
        } else {
          canonical = await this.getBlockAt(ancestor);
        }
        if (saved && sameBlockHash(saved.hash, canonical.hash)) {
          verifiedCanonicalTip = { height: ancestor, hash: String(saved.hash) };
          break;
        }
        ancestor--;
      }
      const rolledBack = initialTipHeight !== undefined && ancestor < initialTipHeight;
      if (rolledBack) {
        this.transaction(() => {
          const cutoff = height(ancestor < 0n ? 0n : ancestor);
          this.stmtDeleteEventsAfter.run(cutoff);
          this.stmtDeleteBlocksAfter.run(cutoff);
          // startBlock zero has no predecessor row to preserve.
          if (ancestor < 0n) { this.db.exec('DELETE FROM q_events; DELETE FROM q_blocks;'); }
        });
        tip = this.tip();
        this.onCommitted?.(this.buildHealth(tip));
      }
      let previousHash = tip?.hash;
      let advanced = false;
      if (this.hasPendingBackfill) {
        const pendingRaw = this.meta('pending_backfill');
        if (pendingRaw !== undefined) {
          const backfillTip = await this.completePendingBackfill(JSON.parse(pendingRaw) as PendingBackfill, tip, this.stmtInsertEvent);
          if (backfillTip) verifiedCanonicalTip = backfillTip;
          advanced = true;
          this.onCommitted?.(this.buildHealth(this.tip()), { backfilled: true });
        } else {
          this.hasPendingBackfill = false;
        }
      }
      for (let first = ancestor + 1n > this.startBlock ? ancestor + 1n : this.startBlock; first <= target;) {
        const numbers: bigint[] = [];
        for (let number = first; number <= target && numbers.length < this.syncBatchSize; number++) numbers.push(number);
        const batch = await this.fetchWindow(numbers, previousHash ? String(previousHash) : undefined);
        const last = batch.at(-1)!;
        // A canonical descendant plus contiguous parent hashes anchors the whole window.
        const checked = await this.getBlockAt(last.number);
        if (!sameBlockHash(last.block.hash, checked.hash)) throw new Error('chain changed while fetching logs; retry required');
        let committedEvents = 0;
        this.transaction(() => {
          for (const { blockHeight, block, decoded } of batch) {
            this.stmtInsertBlock.run(blockHeight, block.hash!, block.parentHash);
            for (const event of decoded) {
              this.stmtInsertEvent.run(blockHeight, event.logIndex, event.source, event.address, event.event, event.argsJson!, event.transactionHash);
              committedEvents += 1;
            }
          }
        });
        this.eventsSinceOptimize += committedEvents;
        this.optimizeIfNeeded();
        previousHash = last.block.hash!;
        verifiedCanonicalTip = { height: last.number, hash: last.block.hash! };
        advanced = true;
        this.onCommitted?.(this.buildHealth({ height: last.blockHeight, hash: last.block.hash! }));
        first = last.number + 1n;
      }
      const indexed = (rolledBack || advanced) ? this.tip() : tip;
      if (indexed && (!verifiedCanonicalTip
        || verifiedCanonicalTip.height !== BigInt(String(indexed.height))
        || !sameBlockHash(verifiedCanonicalTip.hash, String(indexed.hash)))) {
        const checked = await this.getBlockAt(BigInt(String(indexed.height)));
        if (!sameBlockHash(indexed.hash, checked.hash)) throw new Error('chain changed before sync completed; retry required');
      }
      this.ensureEventIndexes();
      const lastSyncAt = new Date().toISOString();
      const checkpoint = json(indexed ? { height: indexed.height, hash: indexed.hash } : null);
      // Partial windows may already be durable after a failed sync. Only a successful
      // completion advances this marker, including the first sync of an older database.
      if (this.lastSyncCheckpoint !== checkpoint) {
        this.transaction(() => {
          this.setMeta('lastSyncCheckpoint', checkpoint);
          this.setMeta('lastSyncAt', lastSyncAt);
        });
        this.lastSyncCheckpoint = checkpoint;
      }
      this.lastSyncAt = lastSyncAt;
      this.status = 'synced';
      this.error = undefined;
      return this.buildHealth(indexed);
    } catch (error) {
      this.status = 'unavailable';
      this.error = 'chain_or_query_unavailable';
      throw error;
    }
  }

  events(filter: EventFilter = {}): { items: QueryEvent[]; nextCursor?: string } {
    return this.runEventQuery(filter, 'e.*, b.hash, b.parent_hash', rowToEvent);
  }

  private runEventQuery<T>(
    filter: EventFilter,
    selectClause: string,
    mapRow: (row: Row) => T,
  ): { items: T[]; nextCursor?: string } {
    this.ensureEventIndexes();
    if (!isFilterRecord(filter)) throw new QueryFilterError('invalid event filter');
    const limit = pageLimit(filter.limit);
    if (filter.fromBlock !== undefined && !isUint256BigInt(filter.fromBlock)) throw new QueryFilterError('fromBlock must be nonnegative');
    const order = filter.order === undefined ? 'asc' : filter.order;
    if (order !== 'asc' && order !== 'desc') throw new QueryFilterError('invalid event order');
    if (filter.source !== undefined && typeof filter.source !== 'string') throw new QueryFilterError('invalid event source');
    if (filter.event !== undefined && typeof filter.event !== 'string') throw new QueryFilterError('invalid event name');
    const indexedSource = filter.source !== undefined ? this.indexedSources.get(filter.source) : undefined;
    if (filter.expectedSourceAddress !== undefined) {
      if (!isAddressHex(filter.expectedSourceAddress) || !indexedSource
        || indexedSource.address !== filter.expectedSourceAddress.toLowerCase()) throw new QueryFilterError('event source mismatch');
      if (filter.event !== undefined && !indexedSource.eventNames.has(filter.event)) {
        throw new QueryFilterError('unknown source event');
      }
    }
    if (filter.arg !== undefined) {
      if (!isFilterRecord(filter.arg) || typeof filter.arg.name !== 'string') {
        throw new QueryFilterError('unknown or ambiguous scalar event argument');
      }
      const arg = filter.arg;
      requireScalarArgument(indexedSource, arg.name, filter.event);
      if (typeof arg.value !== 'string' || arg.value.length > 1024) {
        throw new QueryFilterError('unknown scalar event argument');
      }
    }
    if (filter.before !== undefined && (!isFilterRecord(filter.before) || !isUint256BigInt(filter.before.blockNumber)
      || !Number.isSafeInteger(filter.before.logIndex) || filter.before.logIndex < 0)) throw new QueryFilterError('invalid event position');
    if (filter.at !== undefined) {
      if (!isFilterRecord(filter.at) || !isUint256BigInt(filter.at.blockNumber) || !isBytes32Hex(filter.at.blockHash)) {
        throw new QueryFilterError('invalid event snapshot');
      }
      const at = filter.at;
      const tip = this.tip();
      const block = this.stmtBlockHash.get(height(at.blockNumber)) as Row | undefined;
      if (this.status !== 'synced' || !tip || BigInt(String(tip.height)) < at.blockNumber
        || !sameBlockHash(block?.hash, at.blockHash)) throw new Error('event snapshot unavailable');
    }
    let appId: string | undefined;
    if (filter.appId !== undefined) {
      if (!isBytes32Hex(filter.appId)) throw new QueryFilterError('invalid appId');
      appId = filter.appId.toLowerCase();
    }
    let workflowKey: string | undefined;
    if (filter.workflowKey !== undefined) {
      if (!isBytes32Hex(filter.workflowKey)) throw new QueryFilterError('invalid workflowKey');
      workflowKey = filter.workflowKey.toLowerCase();
    }
    let cachedFingerprint: string | undefined;
    const getFingerprint = (): string => {
      if (cachedFingerprint !== undefined) return cachedFingerprint;
      const identity: unknown[] = [filter.source ?? null, filter.event ?? null, appId ?? null, filter.fromBlock?.toString() ?? null];
      // Preserve existing ascending cursor fingerprints. A snapshot is a per-request bound,
      // while the cursor's own canonical hash remains its continuation anchor.
      if (filter.expectedSourceAddress !== undefined || filter.arg !== undefined || filter.before !== undefined || order !== 'asc') {
        identity.push([filter.expectedSourceAddress?.toLowerCase() ?? null, filter.arg ? [filter.arg.name, filter.arg.value] : null,
          filter.before ? [filter.before.blockNumber.toString(), filter.before.logIndex] : null, order]);
      }
      if (workflowKey !== undefined) identity.push(['workflowKey', workflowKey]);
      cachedFingerprint = keccak256(stringToHex(json(identity)));
      return cachedFingerprint;
    };
    const where: string[] = [];
    const values: (string | number)[] = [];
    if (filter.source !== undefined) {
      if (filter.arg !== undefined && indexedSource !== undefined) {
        // Use the validated source name as a literal to match the partial index predicate.
        where.push(`e.source = '${filter.source.replaceAll("'", "''")}'`);
      } else {
        where.push('e.source = ?');
        values.push(filter.source);
      }
    }
    if (filter.event !== undefined) { where.push('e.event = ?'); values.push(filter.event); }
    if (appId !== undefined) {
      where.push("json_extract(e.args, '$.appId') IS NOT NULL AND lower(json_extract(e.args, '$.appId')) = ?");
      values.push(appId);
    }
    if (workflowKey !== undefined) {
      where.push("json_extract(e.args, '$.workflowKey') IS NOT NULL AND lower(json_extract(e.args, '$.workflowKey')) = ?");
      values.push(workflowKey);
    }
    if (filter.fromBlock !== undefined) { where.push('e.height >= ?'); values.push(height(filter.fromBlock)); }
    if (filter.arg !== undefined) {
      where.push(`${scalarSql(filter.arg.name)} = ?`);
      values.push(filter.arg.value);
    }
    if (filter.before !== undefined) {
      where.push('(e.height, e.log_index) < (?, ?)');
      values.push(height(filter.before.blockNumber), filter.before.logIndex);
    }
    if (filter.at !== undefined) { where.push('e.height <= ?'); values.push(height(filter.at.blockNumber)); }
    if (filter.after !== undefined) {
      const { cursorHeight, logIndex } = this.decodeCursor(filter.after, getFingerprint(), where, values);
      const compare = order === 'desc' ? '<' : '>';
      where.push(`(e.height, e.log_index) ${compare} (?, ?)`);
      values.push(cursorHeight, logIndex);
    }
    const direction = order === 'desc' ? 'DESC' : 'ASC';
    const sql = `SELECT ${selectClause} FROM q_events e JOIN q_blocks b ON b.height = e.height ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY e.height ${direction}, e.log_index ${direction} LIMIT ?`;
    const rows = this.prepareCached(sql).all(...values, limit + 1) as Row[];
    const more = rows.length > limit;
    if (more) rows.length = limit;
    const items: T[] = rows.map(mapRow);
    const lastRow = rows.at(-1);
    return {
      items,
      ...(more && lastRow ? {
        nextCursor: encodeCursorPayload({
          v: 1,
          b: unpadHeight(String(lastRow.height)),
          h: lastRow.hash as Hex,
          l: Number(lastRow.log_index),
          f: getFingerprint(),
          i: this.indexId,
        }),
      } : {}),
    };
  }

  ids(kind: 'objects' | 'recognitions' | 'requests', appId?: Hex, limit?: number): string[] {
    return this.idsPage(kind, { appId, limit }).items;
  }

  idsPage(kind: 'objects' | 'recognitions' | 'requests', filter: Pick<EventFilter, 'appId' | 'limit' | 'after'> = {}):
    { items: string[]; nextCursor?: string } {
    if (!Object.hasOwn(ID_KIND_SPECS, kind)) throw new Error('unknown id kind');
    if (!isFilterRecord(filter)) throw new QueryFilterError('invalid event filter');
    const spec = ID_KIND_SPECS[kind];
    return this.runEventQuery(
      { ...filter, source: spec.source, event: spec.event },
      spec.select,
      extractItemId,
    );
  }

  /** Indexed cursor-paginated CaseAccepted caseId projection reusing the exact event cursor format. */
  correctionCaseIdsPage(
    filter: Pick<EventFilter, 'appId' | 'limit' | 'after'> = {},
  ): { items: string[]; nextCursor?: string } {
    if (!isFilterRecord(filter)) throw new QueryFilterError('invalid event filter');
    return this.runEventQuery(
      { ...filter, source: 'corrections', event: 'CaseAccepted' },
      "e.height, e.log_index, b.hash, json_extract(e.args, '$.caseId') AS item_id",
      extractItemId,
    );
  }

  health(): QueryHealth {
    return this.buildHealth(this.tip());
  }

  private buildHealth(tip: Row | undefined): QueryHealth {
    let chain = this.cachedChain;
    if (!chain && this.cachedChainJson) {
      chain = JSON.parse(this.cachedChainJson) as Record<string, unknown>;
      this.cachedChain = chain;
    }
    let lagBlocks: string | undefined;
    if (this.targetBlock !== undefined) {
      const target = BigInt(this.targetBlock);
      if (tip) {
        const diff = target - BigInt(String(tip.height));
        lagBlocks = (diff > 0n ? diff : 0n).toString();
      } else {
        const diff = target - this.startBlock + 1n;
        lagBlocks = (diff > 0n ? diff : 0n).toString();
      }
    }
    const syncMetrics: QuerySyncMetrics = {
      logFetchMode: this.logFetchMode,
      rangeWindows: this.metrics.rangeWindows,
      rangeBisections: this.metrics.rangeBisections,
      rangeFallbacks: this.metrics.rangeFallbacks,
      bloomVerifiedBlocks: this.metrics.bloomVerifiedBlocks,
      bloomSkippedBlocks: this.metrics.bloomSkippedBlocks,
      rpcRetries: this.metrics.rpcRetries,
      ...(this.logFetchMode === 'range' ? { effectiveRangeSpan: this.effectiveRangeSpan } : {}),
      ...(lagBlocks !== undefined ? { lagBlocks } : {}),
    };
    return { status: this.status, ...(chain ?? {}), confirmations: this.confirmations, startBlock: this.startBlock.toString(),
      ...(tip ? { indexedBlock: unpadHeight(String(tip.height)), indexedBlockHash: tip.hash as Hex } : {}),
      ...(this.headBlock !== undefined ? { headBlock: this.headBlock } : {}),
      ...(this.targetBlock !== undefined ? { confirmationTarget: this.targetBlock } : {}),
      ...(this.lastSyncAt ? { lastSyncAt: this.lastSyncAt } : {}),
      ...(this.error ? { error: this.error } : {}),
      syncMetrics,
    };
  }

  private async withRpcRetry<T>(fn: () => Promise<T>): Promise<T> {
    let attempt = 0;
    while (true) {
      try {
        return await fn();
      } catch (error) {
        if (!isTransientRateLimitError(error) || attempt >= this.rpcMaxRetries) throw error;
        this.metrics.rpcRetries += 1;
        const delayMs = Math.min(2000, this.rpcRetryBaseDelayMs * (2 ** attempt));
        attempt += 1;
        if (delayMs > 0) await new Promise(resolve => setTimeout(resolve, delayMs));
      }
    }
  }

  // An RPC response must identify the requested height before it can anchor the index.
  private async getBlockAt(blockNumber: bigint) {
    const block = await this.withRpcRetry(() => this.client.getBlock({ blockNumber }));
    if (block?.number !== blockNumber || !isBytes32Hex(block.hash) || !isBytes32Hex(block.parentHash)) {
      throw new Error('inconsistent RPC block identity');
    }
    return block;
  }

  private async fetchRangeLogsChunk<T extends { number: bigint }>(
    addresses: Address[],
    blocks: readonly T[],
  ): Promise<{
    logs: Awaited<ReturnType<PublicClient['getLogs']>>;
    fallbackBlocks: T[];
  }> {
    const outLogs: Awaited<ReturnType<PublicClient['getLogs']>> = [];
    const outFallbackBlocks: T[] = [];
    await this.collectRangeLogsChunk(addresses, blocks, outLogs, outFallbackBlocks);
    return { logs: outLogs, fallbackBlocks: outFallbackBlocks };
  }

  private async collectRangeLogsChunk<T extends { number: bigint }>(
    addresses: Address[],
    blocks: readonly T[],
    outLogs: Awaited<ReturnType<PublicClient['getLogs']>>,
    outFallbackBlocks: T[],
  ): Promise<void> {
    if (blocks.length === 0) return;
    if (blocks.length === 1) {
      outFallbackBlocks.push(blocks[0]!);
      return;
    }
    if (this.effectiveRangeSpan === 1) {
      this.healthyRangeChunks += 1;
      if (this.healthyRangeChunks >= AvaQuery.RANGE_SPAN_RECOVERY_THRESHOLD) {
        this.effectiveRangeSpan = Math.min(this.syncBatchSize, 2);
        this.healthyRangeChunks = 0;
      } else {
        this.metrics.rangeFallbacks += 1;
        for (let i = 0; i < blocks.length; i++) outFallbackBlocks.push(blocks[i]!);
        return;
      }
    }
    if (blocks.length > this.effectiveRangeSpan) {
      let index = 0;
      while (index < blocks.length) {
        const span = Math.max(2, this.effectiveRangeSpan);
        const slice = blocks.slice(index, index + span);
        await this.collectRangeLogsChunk(addresses, slice, outLogs, outFallbackBlocks);
        index += slice.length;
        if (this.effectiveRangeSpan === 1 && index < blocks.length) {
          for (let j = index; j < blocks.length; j++) outFallbackBlocks.push(blocks[j]!);
          return;
        }
      }
      return;
    }
    try {
      const logs = await this.withRpcRetry(() => this.client.getLogs({
        address: addresses,
        fromBlock: blocks[0]!.number,
        toBlock: blocks.at(-1)!.number,
      }));
      this.metrics.rangeWindows += 1;
      if (this.effectiveRangeSpan < this.syncBatchSize) {
        this.healthyRangeChunks += 1;
        if (this.healthyRangeChunks >= AvaQuery.RANGE_SPAN_RECOVERY_THRESHOLD) {
          this.effectiveRangeSpan = Math.min(this.syncBatchSize, this.effectiveRangeSpan * 2);
          this.healthyRangeChunks = 0;
        }
      } else {
        this.healthyRangeChunks = 0;
      }
      for (let i = 0; i < logs.length; i++) outLogs.push(logs[i]!);
    } catch (error) {
      if (!isRangeLimitError(error)) throw error;
      this.healthyRangeChunks = 0;
      if (blocks.length > 2) {
        this.metrics.rangeBisections += 1;
        const mid = Math.floor(blocks.length / 2);
        this.effectiveRangeSpan = Math.min(this.effectiveRangeSpan, Math.max(2, mid));
        await this.collectRangeLogsChunk(addresses, blocks.slice(0, mid), outLogs, outFallbackBlocks);
        if (this.effectiveRangeSpan === 1) {
          for (let i = mid; i < blocks.length; i++) outFallbackBlocks.push(blocks[i]!);
        } else {
          await this.collectRangeLogsChunk(addresses, blocks.slice(mid), outLogs, outFallbackBlocks);
        }
        return;
      }
      this.metrics.rangeFallbacks += 1;
      this.effectiveRangeSpan = 1;
      for (let i = 0; i < blocks.length; i++) outFallbackBlocks.push(blocks[i]!);
    }
  }

  private async fetchWindow(
    numbers: readonly bigint[],
    previousHash: string | undefined,
  ): Promise<{ number: bigint; blockHeight: string; block: Awaited<ReturnType<PublicClient['getBlock']>>; decoded: DecodedBlockLog[] }[]> {
    const addresses = this.watchedAddresses;
    if (this.logFetchMode === 'range' && numbers.length > 1) {
      // Fetch all block headers first to anchor parent-hash linkage before range log fetching.
      const blocks = await mapBounded(numbers, async number => ({
        number, block: await this.getBlockAt(number),
      }));
      this.assertContiguousChain(blocks, previousHash);
      const byHeight = new Map(blocks.map(item => [item.number, item.block]));
      const { logs: rangeLogs, fallbackBlocks } = await this.fetchRangeLogsChunk(addresses, blocks);
      const fallbackHeights = fallbackBlocks.length > 0 ? new Set(fallbackBlocks.map(item => item.number)) : undefined;
      const logsByHeight = new Map<bigint, Awaited<ReturnType<PublicClient['getLogs']>>>();
      for (const log of rangeLogs) {
        if (
          !log
          || log.removed
          || typeof log.blockNumber !== 'bigint'
          || !isBytes32Hex(log.blockHash)
          || typeof log.logIndex !== 'number'
          || !Number.isSafeInteger(log.logIndex)
          || log.logIndex < 0
          || !isBytes32Hex(log.transactionHash)
        ) {
          throw new Error('inconsistent RPC log identity');
        }
        const block = byHeight.get(log.blockNumber);
        if (!block || !sameBlockHash(log.blockHash, block.hash)) {
          throw new Error('chain changed while fetching logs; retry required');
        }
        let bucket = logsByHeight.get(log.blockNumber);
        if (!bucket) { bucket = []; logsByHeight.set(log.blockNumber, bucket); }
        bucket.push(log);
      }
      // When a range returns zero logs for a block, fetch by block hash if the bloom is unavailable, invalid, or may match a watched address.
      const blocksNeedingProof: typeof blocks = [];
      for (const item of blocks) {
        if (fallbackHeights?.has(item.number) || (logsByHeight.get(item.number)?.length ?? 0) > 0) continue;
        const bloom = (item.block as { logsBloom?: string | null }).logsBloom;
        if (bloom === ZERO_BLOOM) {
          this.metrics.bloomSkippedBlocks += 1;
        } else if (typeof bloom !== 'string' || !BLOOM_HEX.test(bloom)
          || anyProbeMatchesBloom(bloom, this.watchedBloomProbes)) {
          blocksNeedingProof.push(item);
        } else {
          this.metrics.bloomSkippedBlocks += 1;
        }
      }
      if (blocksNeedingProof.length > 0) {
        this.metrics.bloomVerifiedBlocks += blocksNeedingProof.length;
      }
      const perBlockFetch = fallbackBlocks.length === 0
        ? blocksNeedingProof
        : blocksNeedingProof.length === 0
          ? fallbackBlocks
          : [...fallbackBlocks, ...blocksNeedingProof];
      if (perBlockFetch.length > 0) {
        const fetched = await mapBounded(perBlockFetch, async ({ number, block }) => ({
          number,
          logs: await this.withRpcRetry(() => this.client.getLogs({ address: addresses, blockHash: block.hash! })),
        }));
        for (const { number, logs } of fetched) {
          if (logs.length > 0) logsByHeight.set(number, logs);
        }
      }
      if (logsByHeight.size === 0) {
        return blocks.map(({ number, block }) => ({ number, blockHeight: height(number), block, decoded: [] }));
      }
      const caseItems: PendingCaseAttribution[] = [];
      const results = blocks.map(({ number, block }) => {
        const blockLogs = logsByHeight.get(number);
        const decoded = blockLogs && blockLogs.length > 0
          ? decodeBlockLogsSync(number, block.hash!, blockLogs, this.sourcesByAddress, caseItems)
          : [];
        return { number, blockHeight: height(number), block, decoded };
      });
      if (caseItems.length > 0) await this.resolveCaseAppIds(caseItems);
      for (const item of results) {
        for (const event of item.decoded) event.argsJson = JSON.stringify(event.args);
      }
      return results;
    }
    // A window can be committed only after all its reads succeed.
    const caseItems: PendingCaseAttribution[] = [];
    const batch = await mapBounded(numbers, async number => {
      const block = await this.getBlockAt(number);
      const logs = await this.withRpcRetry(() => this.client.getLogs({ address: addresses, blockHash: block.hash }));
      const decoded = logs.length > 0
        ? decodeBlockLogsSync(number, block.hash, logs, this.sourcesByAddress, caseItems)
        : [];
      return { number, blockHeight: height(number), block, decoded };
    });
    this.assertContiguousChain(batch, previousHash);
    if (caseItems.length > 0) await this.resolveCaseAppIds(caseItems);
    for (const item of batch) {
      for (const event of item.decoded) event.argsJson = JSON.stringify(event.args);
    }
    return batch;
  }

  private assertContiguousChain(
    items: readonly { block: { hash: Hex | null; parentHash: Hex } }[],
    previousHash: string | undefined,
  ): void {
    let parent = previousHash;
    for (const item of items) {
      if (parent && !sameBlockHash(item.block.parentHash, parent)) throw new Error('chain changed during sync; retry required');
      parent = item.block.hash!;
    }
  }

  private async resolveCaseAppIds(caseItems: readonly PendingCaseAttribution[]): Promise<void> {
    await mapBounded(caseItems, async item => {
      // Attribute application scope for this event through the configured registry's case records.
      const record = await this.withRpcRetry(() => this.client.readContract({
        address: item.address, abi: correctionsAbi, functionName: 'getCase',
        args: [item.caseId], blockHash: item.blockHash, requireCanonical: true,
      }));
      if (record.id !== item.caseId) throw new Error('inconsistent correction case identity');
      item.args.appId = record.input.appId;
    });
  }

  private async completePendingBackfill(
    pending: PendingBackfill,
    tip: Row | undefined,
    insertEvent: ReturnType<DatabaseSync['prepare']>,
  ): Promise<{ height: bigint; hash: string } | undefined> {
    const addedSources = new Map<string, [string, IndexedSource]>();
    const addedAddresses: Address[] = [];
    for (const name of pending.sources) {
      const source = Object.hasOwn(this.sources, name) ? this.sources[name] : undefined;
      if (!source) throw new Error('query database configuration mismatch');
      addedSources.set(source.address, this.sourcesByAddress.get(source.address)!);
      addedAddresses.push(source.address);
    }
    const endHeight = tip ? BigInt(String(tip.height)) : this.startBlock - 1n;
    let cursor = BigInt(pending.nextBlock);
    if (cursor < this.startBlock) cursor = this.startBlock;
    let verifiedTip: { height: bigint; hash: string } | undefined;
    while (cursor <= endHeight) {
      const numbers: bigint[] = [];
      for (let n = cursor; n <= endHeight && numbers.length < this.syncBatchSize; n++) numbers.push(n);
      const rows = numbers.map(n => {
        const blockHeight = height(n);
        const row = this.stmtBlockHash.get(blockHeight) as Row | undefined;
        if (!row) throw new Error('missing canonical block for source backfill');
        return { number: n, blockHeight, hash: row.hash as Hex };
      });
      const caseItems: PendingCaseAttribution[] = [];
      // Always fetch backfill logs by canonical blockHash: q_blocks does not store logsBloom,
      // so range eth_getLogs cannot verify empty blocks against a lagging RPC log index.
      const batch = await mapBounded(rows, async ({ number, blockHeight, hash }) => {
        const logs = await this.withRpcRetry(() => this.client.getLogs({ address: addedAddresses, blockHash: hash }));
        const decoded = logs.length > 0
          ? decodeBlockLogsSync(number, hash, logs, addedSources, caseItems)
          : [];
        return { number, blockHeight, decoded };
      });
      if (caseItems.length > 0) await this.resolveCaseAppIds(caseItems);
      const last = rows.at(-1)!;
      const checked = await this.getBlockAt(last.number);
      if (!sameBlockHash(last.hash, checked.hash)) throw new Error('chain changed while fetching logs; retry required');
      verifiedTip = { height: last.number, hash: last.hash };
      for (const item of batch) {
        for (const event of item.decoded) event.argsJson = JSON.stringify(event.args);
      }
      const nextBlock = (last.number + 1n).toString();
      const pendingMetaJson = json({ ...pending, nextBlock } satisfies PendingBackfill);
      let committedEvents = 0;
      this.transaction(() => {
        for (const { blockHeight, decoded } of batch) {
          for (const event of decoded) {
            insertEvent.run(blockHeight, event.logIndex, event.source, event.address, event.event, event.argsJson!, event.transactionHash);
            committedEvents += 1;
          }
        }
        this.setMeta('pending_backfill', pendingMetaJson);
      });
      this.eventsSinceOptimize += committedEvents;
      this.optimizeIfNeeded();
      cursor = last.number + 1n;
    }
    this.transaction(() => {
      this.setMeta('config', pending.targetConfig);
      this.db.prepare("DELETE FROM q_meta WHERE key = 'pending_backfill'").run();
      this.syncRelayTargetsIfPresent();
    });
    this.hasPendingBackfill = false;
    return verifiedTip;
  }

  /** Extend the relay's allowed targets in the same transaction as source expansion, if the relay table exists. */
  private syncRelayTargetsIfPresent(): void {
    const table = this.db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 't_meta'").get();
    if (!table) return;
    const row = this.db.prepare("SELECT value FROM t_meta WHERE id = 'context'").get() as { value: string } | undefined;
    if (!row) return;
    const parsed = JSON.parse(row.value) as { chainId: number; genesisHash: Hex; targets: string[]; confirmations: number };
    const nextTargets = [...new Set([...parsed.targets, ...Object.values(this.sources).map(s => s.address.toLowerCase())])].sort();
    this.db.prepare("UPDATE t_meta SET value = ? WHERE id = 'context'").run(JSON.stringify({ ...parsed, targets: nextTargets }));
  }

  /** Test whether the index currently pairs this block height with the supplied hash. */
  hasCanonicalBlock(blockNumber: bigint, blockHash: Hex): boolean {
    if (!isUint256BigInt(blockNumber) || !isBytes32Hex(blockHash)) return false;
    const row = this.stmtBlockHash.get(height(blockNumber)) as Row | undefined;
    return sameBlockHash(row?.hash, blockHash);
  }

  /** Indexed ascending scan of all canonical events for one source from an optional starting block. */
  sourceEvents(source: string, fromBlock?: bigint): QueryEvent[] {
    if (typeof source !== 'string') throw new QueryFilterError('invalid event source');
    if (fromBlock !== undefined && !isUint256BigInt(fromBlock)) throw new QueryFilterError('fromBlock must be nonnegative');
    this.ensureEventIndexes();
    if (fromBlock === undefined) {
      const stmt = this.sourceEventsAllInUse ? this.db.prepare(SQL_SOURCE_EVENTS_ALL) : this.stmtSourceEventsAll;
      return (stmt.all(source) as Row[]).map(rowToEvent);
    }
    const stmt = this.sourceEventsFromInUse ? this.db.prepare(SQL_SOURCE_EVENTS_FROM) : this.stmtSourceEventsFrom;
    return (stmt.all(source, height(fromBlock)) as Row[]).map(rowToEvent);
  }

  /** Streaming indexed ascending scan of canonical events for one source from an optional starting block. */
  iterateSourceEvents(source: string, fromBlock?: bigint): IterableIterator<QueryEvent> {
    if (typeof source !== 'string') throw new QueryFilterError('invalid event source');
    if (fromBlock !== undefined && !isUint256BigInt(fromBlock)) throw new QueryFilterError('fromBlock must be nonnegative');
    this.ensureEventIndexes();
    const minHeight = fromBlock === undefined ? undefined : height(fromBlock);
    const useAll = minHeight === undefined;
    const self = this;
    // Reuse the prepared statement when idle; acquire inside the generator so early return() before next() cannot leak the slot.
    return (function* (): IterableIterator<QueryEvent> {
      const inUse = useAll ? self.sourceEventsAllInUse : self.sourceEventsFromInUse;
      const stmt = inUse
        ? self.db.prepare(useAll ? SQL_SOURCE_EVENTS_ALL : SQL_SOURCE_EVENTS_FROM)
        : (useAll ? self.stmtSourceEventsAll : self.stmtSourceEventsFrom);
      if (!inUse) {
        if (useAll) self.sourceEventsAllInUse = true;
        else self.sourceEventsFromInUse = true;
      }
      try {
        const rows = (minHeight === undefined
          ? stmt.iterate(source)
          : stmt.iterate(source, minHeight)) as IterableIterator<Row>;
        for (const row of rows) {
          yield rowToEvent(row);
        }
      } finally {
        if (!inUse) {
          if (useAll) self.sourceEventsAllInUse = false;
          else self.sourceEventsFromInUse = false;
        }
      }
    })();
  }

  /** Indexed lookup of canonical events referencing a specific receiptDigest for a source. */
  eventsByReceiptDigest(source: string, digest: Hex): QueryEvent[] {
    if (typeof source !== 'string') throw new QueryFilterError('invalid event source');
    if (!isBytes32Hex(digest)) throw new QueryFilterError('invalid receiptDigest');
    this.ensureEventIndexes();
    const rows = this.stmtEventsByReceiptDigest.all(source, digest.toLowerCase()) as Row[];
    return rows.map(rowToEvent);
  }

  /** Indexed lookup of the newest canonical OffchainBatchAnchored event matching a prepared batch. */
  latestAnchoredBatchEvent(
    source: string,
    filter: { batchRoot: Hex; appId: Hex; workflowKey: Hex; packageId: bigint | string; leafCount: number },
  ): QueryEvent | undefined {
    if (typeof source !== 'string') throw new QueryFilterError('invalid event source');
    if (!isObjectRecord(filter)) throw new QueryFilterError('invalid batch filter');
    if (!isBytes32Hex(filter.batchRoot)) throw new QueryFilterError('invalid batchRoot');
    if (!isBytes32Hex(filter.appId)) throw new QueryFilterError('invalid appId');
    if (!isBytes32Hex(filter.workflowKey)) throw new QueryFilterError('invalid workflowKey');
    const packageId = typeof filter.packageId === 'number' ? undefined : parseUint256Input(filter.packageId);
    if (packageId === undefined) throw new QueryFilterError('invalid packageId');
    if (!Number.isSafeInteger(filter.leafCount) || filter.leafCount < 0) {
      throw new QueryFilterError('invalid leafCount');
    }
    this.ensureEventIndexes();
    const row = this.stmtLatestAnchoredBatch.get(
      source,
      filter.batchRoot.toLowerCase(),
      filter.appId.toLowerCase(),
      filter.workflowKey.toLowerCase(),
      packageId.toString(),
      String(filter.leafCount),
    ) as Row | undefined;
    return row ? rowToEvent(row) : undefined;
  }

  private queryBoundedIndexedRows(
    sqlPair: BoundedSqlPair,
    params: readonly (string | number)[],
    maxBlock: bigint | undefined,
    limit: number,
  ): { readonly rows: Row[]; readonly truncated: boolean } {
    if (maxBlock !== undefined && !isUint256BigInt(maxBlock)) throw new QueryFilterError('invalid maxBlock');
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 2000) throw new QueryFilterError('invalid limit');
    this.ensureEventIndexes();
    const rows = (maxBlock === undefined
      ? this.prepareStatic(sqlPair[0]).all(...params, limit + 1)
      : this.prepareStatic(sqlPair[1]).all(...params, height(maxBlock), limit + 1)) as Row[];
    return sliceBoundedRows(rows, limit);
  }

  private queryBoundedIndexed(
    sqlPair: BoundedSqlPair,
    params: readonly (string | number)[],
    maxBlock: bigint | undefined,
    limit: number,
  ): BoundedQueryEvents {
    const { rows, truncated } = this.queryBoundedIndexedRows(sqlPair, params, maxBlock, limit);
    return { items: rows.map(rowToEvent), truncated };
  }

  private queryBoundedBigInts(
    sqlPair: BoundedSqlPair,
    params: readonly (string | number)[],
    maxBlock: bigint | undefined,
    limit: number,
  ): BoundedItems<bigint> {
    const { rows, truncated } = this.queryBoundedIndexedRows(sqlPair, params, maxBlock, limit);
    const items: bigint[] = [];
    for (const row of rows) {
      if (row.val !== null && row.val !== undefined) items.push(BigInt(String(row.val)));
    }
    return { items, truncated };
  }

  private queryBoundedBigIntGroups(
    sqlPair: BoundedSqlPair,
    ids: readonly bigint[],
    invalidIdMessage: string,
    maxBlock: bigint | undefined,
    limitPerGroup: number,
  ): Map<bigint, BoundedItems<bigint>> {
    if (maxBlock !== undefined && !isUint256BigInt(maxBlock)) throw new QueryFilterError('invalid maxBlock');
    if (!Number.isSafeInteger(limitPerGroup) || limitPerGroup < 1 || limitPerGroup > 2000) {
      throw new QueryFilterError('invalid limit');
    }
    const results = new Map<bigint, BoundedItems<bigint>>();
    if (!Array.isArray(ids)) throw new QueryFilterError(invalidIdMessage);
    const uniqueIdStrings: string[] = [];
    for (const id of ids) {
      if (!isPositiveUint256BigInt(id)) throw new QueryFilterError(invalidIdMessage);
      if (!results.has(id)) {
        results.set(id, { items: [], truncated: false });
        uniqueIdStrings.push(id.toString());
      }
    }
    if (uniqueIdStrings.length === 0) return results;
    this.ensureEventIndexes();
    const idsJson = JSON.stringify(uniqueIdStrings);
    const sqlLimit = limitPerGroup + 1;
    const rows = (maxBlock === undefined
      ? this.prepareStatic(sqlPair[0]).all(sqlLimit, idsJson)
      : this.prepareStatic(sqlPair[1]).all(height(maxBlock), sqlLimit, idsJson)) as {
        group_id: string;
        vals: string | null;
      }[];
    for (const row of rows) {
      const groupId = BigInt(row.group_id);
      const parsed = row.vals ? (JSON.parse(row.vals) as (string | number | null)[]) : [];
      const items: bigint[] = [];
      let truncated = false;
      for (const raw of parsed) {
        if (raw === null || raw === undefined) continue;
        if (items.length < limitPerGroup) {
          items.push(BigInt(String(raw)));
        } else {
          truncated = true;
          break;
        }
      }
      results.set(groupId, { items, truncated });
    }
    return results;
  }

  /** Indexed lookup of the RecognisedStateFormed event for one recognised state ID. */
  recognisedStateFormedEvent(stateId: bigint, maxBlock?: bigint): QueryEvent | undefined {
    if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
    if (maxBlock !== undefined && !isUint256BigInt(maxBlock)) throw new QueryFilterError('invalid maxBlock');
    this.ensureEventIndexes();
    const row = (maxBlock === undefined
      ? this.prepareStatic(SQL_FORMED_BY_ID[0]).get(stateId.toString())
      : this.prepareStatic(SQL_FORMED_BY_ID[1]).get(stateId.toString(), height(maxBlock))) as Row | undefined;
    return row ? rowToEvent(row) : undefined;
  }

  /** Read the indexed formation block and transition ID. */
  recognisedStateFormedMeta(
    stateId: bigint,
    maxBlock?: bigint,
  ): { readonly blockNumber: bigint; readonly transitionId?: bigint } | undefined {
    if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
    if (maxBlock !== undefined && !isUint256BigInt(maxBlock)) throw new QueryFilterError('invalid maxBlock');
    this.ensureEventIndexes();
    const row = (maxBlock === undefined
      ? this.prepareStatic(SQL_FORMED_META_BY_ID[0]).get(stateId.toString())
      : this.prepareStatic(SQL_FORMED_META_BY_ID[1]).get(stateId.toString(), height(maxBlock))) as Row | undefined;
    if (!row) return undefined;
    return {
      blockNumber: BigInt(unpadHeight(String(row.height))),
      ...(row.transition_id !== null && row.transition_id !== undefined
        ? { transitionId: BigInt(String(row.transition_id)) }
        : {}),
    };
  }

  /** Batched lookup of indexed formation block and transition ID for multiple recognised states. */
  recognisedStateFormedMetaForStates(
    stateIds: readonly bigint[],
    maxBlock?: bigint,
  ): Map<bigint, { readonly blockNumber: bigint; readonly transitionId?: bigint }> {
    if (maxBlock !== undefined && !isUint256BigInt(maxBlock)) throw new QueryFilterError('invalid maxBlock');
    const results = new Map<bigint, { readonly blockNumber: bigint; readonly transitionId?: bigint }>();
    if (!Array.isArray(stateIds)) throw new QueryFilterError('invalid stateId');
    const seen = new Set<bigint>();
    const uniqueIdStrings: string[] = [];
    for (const stateId of stateIds) {
      if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
      if (!seen.has(stateId)) {
        seen.add(stateId);
        uniqueIdStrings.push(stateId.toString());
      }
    }
    if (uniqueIdStrings.length === 0) return results;
    this.ensureEventIndexes();
    const idsJson = JSON.stringify(uniqueIdStrings);
    const rows = (maxBlock === undefined
      ? this.prepareStatic(SQL_FORMED_META_BY_STATES[0]).all(idsJson)
      : this.prepareStatic(SQL_FORMED_META_BY_STATES[1]).all(height(maxBlock), idsJson)) as {
        state_id: string;
        meta: string | null;
      }[];
    for (const row of rows) {
      if (!row.meta) continue;
      const parsed = JSON.parse(row.meta) as [string, string | number | null];
      results.set(BigInt(row.state_id), {
        blockNumber: BigInt(unpadHeight(String(parsed[0]))),
        ...(parsed[1] !== null && parsed[1] !== undefined
          ? { transitionId: BigInt(String(parsed[1])) }
          : {}),
      });
    }
    return results;
  }

  /** Indexed lookup of RecognisedStateFormed events for one governed object ID. */
  recognisedStatesFormedForObject(objectId: bigint, maxBlock?: bigint, limit = 16): BoundedQueryEvents {
    if (!isPositiveUint256BigInt(objectId)) throw new QueryFilterError('invalid objectId');
    return this.queryBoundedIndexed(SQL_FORMED_BY_OBJECT, [objectId.toString()], maxBlock, limit);
  }

  /** Read the IDs of recognised states formed for this governed object. */
  recognisedStateIdsFormedForObject(objectId: bigint, maxBlock?: bigint, limit = 16): BoundedItems<bigint> {
    if (!isPositiveUint256BigInt(objectId)) throw new QueryFilterError('invalid objectId');
    return this.queryBoundedBigInts(SQL_FORMED_IDS_BY_OBJECT, [objectId.toString()], maxBlock, limit);
  }

  /** Batched lookup of formed recognised state IDs for multiple governed objects bounded per object in SQL. */
  recognisedStateIdsFormedForObjects(
    objectIds: readonly bigint[],
    maxBlock?: bigint,
    limitPerObject = 16,
  ): Map<bigint, BoundedItems<bigint>> {
    return this.queryBoundedBigIntGroups(
      SQL_FORMED_IDS_BY_OBJECTS,
      objectIds,
      'invalid objectId',
      maxBlock,
      limitPerObject,
    );
  }

  /** Indexed lookup of RecognisedStateTransitioned events for one recognised state ID. */
  recognisedStateTransitions(stateId: bigint, maxBlock?: bigint, limit = 200): BoundedQueryEvents {
    if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
    return this.queryBoundedIndexed(SQL_STATE_TRANSITIONS, [stateId.toString()], maxBlock, limit);
  }

  /** Read indexed transition IDs for this recognised state. */
  recognisedStateTransitionIds(stateId: bigint, maxBlock?: bigint, limit = 200): BoundedItems<bigint> {
    if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
    return this.queryBoundedBigInts(SQL_STATE_TRANSITION_IDS, [stateId.toString()], maxBlock, limit);
  }

  /** Batched lookup of indexed transition IDs for multiple recognised states bounded per state in SQL. */
  recognisedStateTransitionIdsForStates(
    stateIds: readonly bigint[],
    maxBlock?: bigint,
    limitPerState = 200,
  ): Map<bigint, BoundedItems<bigint>> {
    return this.queryBoundedBigIntGroups(
      SQL_STATE_TRANSITION_IDS_BY_STATES,
      stateIds,
      'invalid stateId',
      maxBlock,
      limitPerState,
    );
  }

  /** Indexed lookup of ChallengeFiled events targeting a specific recognised state ID. */
  coreChallengesForState(stateId: bigint, maxBlock?: bigint, limit = 100): BoundedQueryEvents {
    if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
    return this.queryBoundedIndexed(SQL_CORE_CHALLENGES, [stateId.toString()], maxBlock, limit);
  }

  /** Read indexed challenge IDs for this recognised state. */
  coreChallengeIdsForState(stateId: bigint, maxBlock?: bigint, limit = 100): BoundedItems<bigint> {
    if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
    return this.queryBoundedBigInts(SQL_CORE_CHALLENGE_IDS, [stateId.toString()], maxBlock, limit);
  }

  /** Batched lookup of indexed challenge IDs targeting multiple recognised states bounded per state in SQL. */
  coreChallengeIdsForStates(
    stateIds: readonly bigint[],
    maxBlock?: bigint,
    limitPerState = 100,
  ): Map<bigint, BoundedItems<bigint>> {
    return this.queryBoundedBigIntGroups(
      SQL_CORE_CHALLENGE_IDS_BY_STATES,
      stateIds,
      'invalid stateId',
      maxBlock,
      limitPerState,
    );
  }

  /** Indexed lookup of requests-contract events keyed by requestId. */
  requestEventsByRequestId(
    event: 'RequestCreated' | 'RequestApproved' | 'RequestChallengeFiled',
    requestId: bigint,
    maxBlock?: bigint,
    limit = 100,
  ): BoundedQueryEvents {
    if (typeof event !== 'string') throw new QueryFilterError('invalid event name');
    if (!isPositiveUint256BigInt(requestId)) throw new QueryFilterError('invalid requestId');
    return this.queryBoundedIndexed(SQL_REQUEST_EVENTS, [event, requestId.toString()], maxBlock, limit);
  }

  /** Read indexed challenge IDs for this request. */
  requestChallengeIds(requestId: bigint, maxBlock?: bigint, limit = 100): BoundedItems<bigint> {
    if (!isPositiveUint256BigInt(requestId)) throw new QueryFilterError('invalid requestId');
    return this.queryBoundedBigInts(SQL_REQUEST_CHALLENGE_IDS, ['RequestChallengeFiled', requestId.toString()], maxBlock, limit);
  }

  /** Lookup of RequestCreated events directly referencing a recognisedStateId via q_events_requests_by_state. */
  requestsCreatedForState(stateId: bigint, maxBlock?: bigint, limit = 200): BoundedQueryEvents {
    if (!isPositiveUint256BigInt(stateId)) throw new QueryFilterError('invalid stateId');
    return this.queryBoundedIndexed(SQL_REQUESTS_FOR_STATE, [stateId.toString()], maxBlock, limit);
  }

  /** Read one event type from a source at an exact block, optionally restricted to one transaction. */
  sourceEventsAtBlock(
    source: string,
    event: string,
    blockNumber: bigint,
    limit = 200,
    transactionHash?: Hex,
  ): BoundedQueryEvents {
    if (typeof source !== 'string') throw new QueryFilterError('invalid event source');
    if (typeof event !== 'string') throw new QueryFilterError('invalid event name');
    if (!isUint256BigInt(blockNumber)) throw new QueryFilterError('invalid blockNumber');
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 2000) throw new QueryFilterError('invalid limit');
    if (transactionHash !== undefined && !isBytes32Hex(transactionHash)) {
      throw new QueryFilterError('invalid transactionHash');
    }
    this.ensureEventIndexes();
    const rows = (transactionHash === undefined
      ? this.prepareStatic(SQL_SOURCE_EVENTS_AT_BLOCK).all(source, event, height(blockNumber), limit + 1)
      : this.prepareStatic(SQL_SOURCE_EVENTS_AT_BLOCK_TX).all(source, event, height(blockNumber), transactionHash.toLowerCase(), limit + 1)
    ) as Row[];
    const { rows: bounded, truncated } = sliceBoundedRows(rows, limit);
    return { items: bounded.map(rowToEvent), truncated };
  }

  private queryAppWindowRows(
    selectFrom: string,
    source: string,
    event: string,
    appId: Hex,
    options: { fromBlock?: bigint; toBlock?: bigint; limit?: number } = {},
  ): { readonly rows: Row[]; readonly truncated: boolean } {
    if (typeof source !== 'string') throw new QueryFilterError('invalid event source');
    if (typeof event !== 'string') throw new QueryFilterError('invalid event name');
    if (!isBytes32Hex(appId)) throw new QueryFilterError('invalid appId');
    if (!isObjectRecord(options)) throw new QueryFilterError('invalid window options');
    const limit = options.limit === undefined ? 1000 : options.limit;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 5000) throw new QueryFilterError('invalid limit');
    if (options.fromBlock !== undefined && !isUint256BigInt(options.fromBlock)) throw new QueryFilterError('invalid fromBlock');
    if (options.toBlock !== undefined && !isUint256BigInt(options.toBlock)) throw new QueryFilterError('invalid toBlock');
    this.ensureEventIndexes();
    const where = [
      'e.source = ?',
      'e.event = ?',
      "lower(json_extract(e.args, '$.appId')) = ?",
    ];
    const params: (string | number)[] = [source, event, appId.toLowerCase()];
    if (options.fromBlock !== undefined) {
      where.push('e.height >= ?');
      params.push(height(options.fromBlock));
    }
    if (options.toBlock !== undefined) {
      where.push('e.height <= ?');
      params.push(height(options.toBlock));
    }
    const sql = `${selectFrom} WHERE ${where.join(' AND ')} ${ORDER_EVENTS_ASC} LIMIT ?`;
    const rows = this.prepareStatic(sql).all(...params, limit + 1) as Row[];
    return sliceBoundedRows(rows, limit);
  }

  /** Indexed bounded window query for one (source, event, appId) using q_events_source_event_app_order. */
  appEventsInWindow(
    source: string,
    event: string,
    appId: Hex,
    options: { fromBlock?: bigint; toBlock?: bigint; limit?: number } = {},
  ): { items: QueryEvent[]; truncated: boolean } {
    const { rows, truncated } = this.queryAppWindowRows(SELECT_EVENTS_JOIN, source, event, appId, options);
    return { items: rows.map(rowToEvent), truncated };
  }

  /** Read a bounded window of registered governed object IDs for an application. */
  governedObjectIdsInWindow(
    appId: Hex,
    options: { fromBlock?: bigint; toBlock?: bigint; limit?: number } = {},
  ): BoundedItems<bigint> {
    const { rows, truncated } = this.queryAppWindowRows(
      "SELECT json_extract(e.args, '$.id') AS val FROM q_events e",
      'kernel',
      'GovernedObjectRegistered',
      appId,
      options,
    );
    const items: bigint[] = [];
    for (const row of rows) {
      if (row.val !== null && row.val !== undefined) items.push(BigInt(String(row.val)));
    }
    return { items, truncated };
  }

  /** Read request IDs and, for impact reports, their immutable support mode when indexed. */
  requestCreatedSummariesInWindow(
    appId: Hex,
    options: { fromBlock?: bigint; toBlock?: bigint; limit?: number; includeSupport?: boolean } = {},
  ): BoundedItems<CreatedRequestSummary> {
    if (!isObjectRecord(options)) throw new QueryFilterError('invalid window options');
    // Both creation paths emit RequestSupportBound immediately before RequestCreated.
    // Use a pinned contract read when the adjacent log leaves the support mode unknown.
    const select = "SELECT json_extract(e.args, '$.requestId') AS request_id, json_extract(e.args, '$.recognisedStateId') AS state_id";
    const { rows, truncated } = this.queryAppWindowRows(
      options.includeSupport
        ? `${select}, json_type(s.args, '$.exactCommitment') AS binding FROM q_events e
          LEFT JOIN q_events s ON s.height = e.height AND s.log_index = e.log_index - 1 AND s.source = e.source
            AND s.address = e.address AND s.transaction_hash = e.transaction_hash AND s.event = 'RequestSupportBound'
            AND json_extract(s.args, '$.requestId') = json_extract(e.args, '$.requestId')`
        : `${select} FROM q_events e`,
      'requests',
      'RequestCreated',
      appId,
      options,
    );
    const items: CreatedRequestSummary[] = [];
    for (const row of rows) {
      if (row.request_id !== null && row.request_id !== undefined && row.state_id !== null && row.state_id !== undefined) {
        items.push({
          requestId: BigInt(String(row.request_id)),
          recognisedStateId: BigInt(String(row.state_id)),
          ...(row.binding === 'true' || row.binding === 'false' ? { exactCommitment: row.binding === 'true' } : {}),
        });
      }
    }
    return { items, truncated };
  }

  /** Optimize query stats before truncating the WAL on the final open SQLite handle. */
  checkpointWalTruncate(): void {
    this.optimizeIfNeeded(true);
    tryCheckpointWalTruncate(this.db);
  }

  close(): void {
    this.optimizeIfNeeded(true);
    this.staticStmtCache.clear();
    this.stmtCache.clear();
    this.db.close();
  }
  private prepareStatic(sql: string): ReturnType<DatabaseSync['prepare']> {
    let stmt = this.staticStmtCache.get(sql);
    if (!stmt) {
      stmt = this.db.prepare(sql);
      this.staticStmtCache.set(sql, stmt);
    }
    return stmt;
  }
  private prepareCached(sql: string): ReturnType<DatabaseSync['prepare']> {
    return prepareCachedStatement(this.db, this.stmtCache, sql, AvaQuery.MAX_STMT_CACHE);
  }
  private decodeCursor(raw: string, fingerprint: string, where: readonly string[], values: readonly (string | number)[]): {
    cursorHeight: string; logIndex: number;
  } {
    try {
      const cursor = decodeCursorPayload(raw, 4096) as { v: number; b: string; h: string; l: number; f: string; i: string };
      const cursorBlock = isObjectRecord(cursor) ? parseUint256Decimal(cursor.b) : undefined;
      if (!isObjectRecord(cursor) || cursor.v !== 1 || cursorBlock === undefined
        || !isBytes32Hex(cursor.h)
        || !Number.isSafeInteger(cursor.l) || cursor.l < 0 || cursor.f !== fingerprint || cursor.i !== this.indexId) {
        throw new Error();
      }
      const cursorHeight = height(cursorBlock);
      const existsSql = `SELECT 1 FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE ${where.length ? `${where.join(' AND ')} AND ` : ''}e.height = ? AND e.log_index = ? AND lower(b.hash) = ?`;
      const event = this.prepareCached(existsSql).get(...values, cursorHeight, cursor.l, cursor.h.toLowerCase());
      if (!event) throw new Error();
      return { cursorHeight, logIndex: cursor.l };
    } catch { throw new QueryCursorError('invalid or orphaned event cursor'); }
  }
  private tip(): Row | undefined { return this.stmtTip.get() as Row | undefined; }
  private meta(key: string): string | undefined { return (this.stmtMetaGet.get(key) as Row | undefined)?.value as string | undefined; }
  private setMeta(key: string, value: string): void {
    this.optimizedClean = false;
    this.stmtMetaSet.run(key, value);
    if (key === 'chain') {
      this.cachedChain = undefined;
      this.cachedChainJson = value;
    }
  }
  private transaction(action: () => void): void {
    this.optimizedClean = false;
    inImmediateTxn(this.db, action);
  }
}
