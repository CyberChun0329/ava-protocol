import Fastify, { type FastifyInstance, type FastifyRequest, type FastifyReply } from 'fastify';
import { timingSafeEqual } from 'node:crypto';
import { chmod, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { BaseError, ContractFunctionRevertedError, getAddress, isAddress, toFunctionSelector, zeroAddress, zeroHash, type Abi, type AbiFunction, type Address, type Hex, type PublicClient } from 'viem';
import { AvaReadError, AvaSdk, AvaExtensions, ExplainTargetNotFoundError, MAX_EXPLAIN_DEPENDENCY_DEPTH, RequestResolutionOutcome, avaAbis, avaExtensionAbis, challengesAbi,
  correctionsAbi, decisionsAbi, decodeDelegatedL1Signature, decodeHierarchicalL1SignatureEnvelope, evidenceAbi, executionAbi, explainDependenciesAbi, explainRequestOnChain,
  hasDeployedContractCode, kernelAbi, offchainAnchorAbi, procedureAbi, readChallengesAndCorrectionsAtPoint, readContractsCanonical, readContractsCanonicalSettled,
  readRejection, requestsAbi, resolveReadPoint, unwrapCanonicalResult, withCanonicalSnapshot,
  type CanonicalBlockPoint, type CanonicalReadCall, type CanonicalSettledReadResult, type CorrectionImpactReport, type DownstreamAffectedRequestWire,
  type DownstreamDependentStateWire, type QueryEvent, type SignedOffchainReceipt } from '@ava-protocol/sdk';
import { AvaQuery, QueryCursorError, QueryFilterError } from './query.ts';
import { AvaTransactions, TransactionConflictError, TransactionValidationError } from './transactions.ts';
import {
  AvaOffchainStore, OffchainReceiptConflictError, OffchainReceiptValidationError,
  type AnchorBatchMatch, type PreparedOffchainBatch, type StoredOffchainBatch, type StoredOffchainReceipt,
} from './offchain-store.ts';
import { WorkQueue, WorkQueueFullError, WorkQueueCancelledError } from './work-queue.ts';
import {
  LOCAL_CHAIN_ID, NON_MAINNET_RELAY_CHAIN_IDS, NON_NEGATIVE_DECIMAL_RE, resolveChainPolicy, sameBlockHash, type ServiceChainPolicy,
} from './chain-policy.ts';

export {
  NON_MAINNET_RELAY_CHAIN_IDS, type ServiceChainPolicy,
  AvaOffchainStore, OffchainReceiptConflictError, OffchainReceiptValidationError,
  type AnchorBatchMatch, type PreparedOffchainBatch, type StoredOffchainBatch, type StoredOffchainReceipt,
};

export interface ServiceOptions {
  client: PublicClient;
  sdk: AvaSdk;
  extensions?: AvaExtensions;
  databasePath: string;
  token: string;
  confirmations?: number;
  startBlock?: bigint;
  syncBatchSize?: number;
  logFetchMode?: 'per-block' | 'range';
  allowSourceExpansion?: boolean;
  rpcMaxRetries?: number;
  rpcRetryBaseDelayMs?: number;
  /** Chain ID, relay policy, and optional chain pin. Defaults to relay mode on chain 31337. */
  chainPolicy?: ServiceChainPolicy;
  projectionConcurrency?: number;
  queryConcurrency?: number;
  queryQueueLimit?: number;
  recordQueryConcurrency?: number;
  recordQueryQueueLimit?: number;
  transactionConcurrency?: number;
  transactionQueueLimit?: number;
  /** Minimum fee bump percentage required for same-nonce replacements (integer 0..1000, default 10). */
  minReplacementBumpPercent?: number;
  /** Use indexedArgs to add indexes without changing source identity. Omitting it later retains the indexes. */
  additionalSources?: Record<string, { address: Address; abi: Abi; indexedArgs?: readonly string[] }>;
  /** Indexed reads wait for sync by default. Set 'cached' to read the current SQLite index immediately. */
  readFreshness?: 'sync' | 'cached';
  /** Require a bearer token on GET queries. GET access is open by default, and health and metrics stay open in either mode. */
  requireAuthOnReads?: boolean;
  /** Expose Prometheus text metrics at GET /metrics. Disabled by default. */
  enableMetricsEndpoint?: boolean;
  /** Enable admission of signed L1 receipts, batch preparation, and unified projections. Disabled by default. */
  enableOffchainReceipts?: boolean;
  /** Anchor extension address for receipt admission. Defaults to extensions.addresses.offchainAnchor. */
  offchainAnchorAddress?: Address;
  /** Receives unexpected internal and RPC errors. HTTP clients receive a generic 503 response. */
  onError?: (error: unknown, context: { method: string; url: string }) => void;
}
const LOCAL_HOST_RE = /^(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const IMPACT_SCAN_LIMIT = 2000;
const MAX_IMPACT_DOWNSTREAM_NODES = 1024;
const MULTICALL_CHUNK = 128;
const MULTICALL_CHUNK_CONCURRENCY = 4;
const FALLBACK_CONCURRENCY = 8;
function abiFunctionSelector(abi: Abi, name: string): Hex {
  const item = abi.find((entry): entry is AbiFunction => entry.type === 'function' && entry.name === name);
  if (!item) throw new Error(`Missing ABI function ${name}`);
  return toFunctionSelector(item).toLowerCase() as Hex;
}
const REQUEST_CREATED_SELECTORS: ReadonlySet<string> = new Set([
  abiFunctionSelector(requestsAbi, 'createRequest'),
  abiFunctionSelector(requestsAbi, 'createAndApproveRequest'),
  abiFunctionSelector(requestsAbi, 'createSupportedRequest'),
  abiFunctionSelector(requestsAbi, 'createSupportedAndApproveRequest'),
  abiFunctionSelector(requestsAbi, 'createDecisionRequest'),
  abiFunctionSelector(requestsAbi, 'createDecisionRequestForPackage'),
]);
const REQUEST_APPROVED_SELECTORS: ReadonlySet<string> = new Set([
  abiFunctionSelector(requestsAbi, 'approve'),
  abiFunctionSelector(requestsAbi, 'createAndApproveRequest'),
  abiFunctionSelector(requestsAbi, 'createSupportedAndApproveRequest'),
]);
const DECISION_CHOOSE_SELECTORS: ReadonlySet<string> = new Set([
  abiFunctionSelector(decisionsAbi, 'choose'),
]);
const decimal = { type: 'string', pattern: '^(0|[1-9][0-9]{0,18})$' } as const;
const positiveDecimal = { type: 'string', pattern: '^[1-9][0-9]{0,18}$' } as const;
const bytes32Schema = { type: 'string', pattern: '^0x[0-9a-fA-F]{64}$' } as const;
const addressSchema = { type: 'string', pattern: '^0x[0-9a-fA-F]{40}$' } as const;
const afterSchema = { type: 'string', minLength: 1, maxLength: 2000 } as const;
const limitSchema = { type: 'integer', minimum: 1, maximum: 100, default: 50 } as const;
const safeIdSchema = { type: 'string', pattern: '^[A-Za-z0-9._:-]{1,128}$', not: { enum: ['.', '..'] } } as const;
const txKeySchema = safeIdSchema;
const rawTxSchema = { type: 'string', pattern: '^0x[0-9a-fA-F]+$', maxLength: 140_000 } as const;
const listSchema = { type: 'object', additionalProperties: false,
  properties: { appId: bytes32Schema, after: afterSchema, limit: limitSchema } };
const positiveIdParamsSchema = {
  params: { type: 'object', required: ['id'], properties: { id: positiveDecimal } },
};
const txKeyParams = { type: 'object', required: ['key'], properties: { key: txKeySchema } };
const txKeyParamsSchema = { params: txKeyParams };
const keyedRawTxSchema = {
  params: txKeyParams,
  body: { type: 'object', required: ['serializedTransaction'], additionalProperties: false, properties: {
    serializedTransaction: rawTxSchema,
  } },
};
const batchIdParamsSchema = {
  params: { type: 'object', required: ['batchId'], properties: { batchId: safeIdSchema } },
};
const offchainListQuerySchema = (statuses: readonly string[]) => ({
  querystring: {
    type: 'object', additionalProperties: false,
    properties: {
      appId: bytes32Schema,
      workflowKey: bytes32Schema,
      status: { type: 'string', enum: [...statuses] },
      after: afterSchema,
      limit: limitSchema,
    },
  },
});

const stringifyBigInt = (_key: string, value: unknown) => (typeof value === 'bigint' ? value.toString() : value);

function isRevertError(error: unknown): boolean {
  return error instanceof BaseError && Boolean(error.walk(err => err instanceof ContractFunctionRevertedError));
}

function decodeSettledSupport(
  res: CanonicalSettledReadResult,
): Awaited<ReturnType<AvaSdk['support']>> | 'fallback' {
  if (res.status === 'success') return { usable: true as const };
  const rejection = readRejection(res.error);
  if (rejection) return { usable: false as const, ...rejection };
  if (isRevertError(res.error)) return 'fallback';
  throw new AvaReadError();
}

type DecisionCandidateMatch =
  | { readonly candidate: QueryEvent; readonly status: 'unique'; readonly decision: QueryEvent; readonly decisionId?: string }
  | { readonly candidate: QueryEvent; readonly status: 'none' }
  | { readonly candidate: QueryEvent; readonly status: 'multiple' };

function matchDecisionCandidates(
  candidates: readonly QueryEvent[],
  sameTxDecisions: readonly QueryEvent[],
): DecisionCandidateMatch[] {
  const matches: DecisionCandidateMatch[] = [];
  let dcIdx = 0;
  for (const candidate of candidates) {
    const candLogIndex = Number(candidate.logIndex);
    while (dcIdx < sameTxDecisions.length && Number(sameTxDecisions[dcIdx]!.logIndex) <= candLogIndex) {
      dcIdx++;
    }
    const remaining = sameTxDecisions.length - dcIdx;
    if (remaining === 0) {
      matches.push({ candidate, status: 'none' });
    } else if (remaining > 1) {
      matches.push({ candidate, status: 'multiple' });
    } else {
      const decision = sameTxDecisions[dcIdx]!;
      const rawDecisionId = decision.args.decisionId;
      const decIdStr = rawDecisionId !== undefined ? String(rawDecisionId) : undefined;
      matches.push({
        candidate,
        status: 'unique',
        decision,
        ...(decIdStr !== undefined && NON_NEGATIVE_DECIMAL_RE.test(decIdStr) ? { decisionId: decIdStr } : {}),
      });
    }
  }
  return matches;
}

function enqueueCall<K>(
  calls: CanonicalReadCall[],
  index: Map<K, number>,
  key: K,
  address: Address,
  abi: Abi,
  functionName: string,
  args?: readonly unknown[],
): boolean {
  if (index.has(key)) return false;
  index.set(key, calls.length);
  calls.push(args === undefined ? { address, abi, functionName } : { address, abi, functionName, args });
  return true;
}

// Keep the admission slot until both reads settle and report errors in argument order.
async function readPair<A, B>(first: Promise<A>, second: Promise<B>): Promise<[A, B]> {
  const [a, b] = await Promise.allSettled([first, second]);
  if (a.status === 'rejected') throw a.reason;
  if (b.status === 'rejected') throw b.reason;
  return [a.value, b.value];
}

async function runBounded(count: number, concurrency: number, fn: (index: number) => Promise<void>): Promise<void> {
  if (count <= 0) return;
  let next = 0;
  let failed = false;
  let firstIndex = count;
  let firstError: unknown;
  await Promise.all(
    Array.from({ length: Math.min(Math.max(1, concurrency), count) }, async () => {
      while (!failed && next < count) {
        const idx = next++;
        try {
          await fn(idx);
        } catch (error) {
          failed = true;
          if (idx < firstIndex) {
            firstIndex = idx;
            firstError = error;
          }
          return;
        }
      }
    }),
  );
  if (failed) throw firstError;
}

async function mapChunksBounded<T, R>(
  items: readonly T[],
  chunkSize: number,
  concurrency: number,
  fn: (chunk: readonly T[]) => Promise<readonly R[]>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const step = Math.max(1, chunkSize);
  if (items.length <= step) return (await fn(items)) as R[];
  const chunkCount = Math.ceil(items.length / step);
  const chunks = new Array<readonly R[]>(chunkCount);
  await runBounded(chunkCount, concurrency, async idx => {
    const start = idx * step;
    chunks[idx] = await fn(items.slice(start, start + step));
  });
  const out: R[] = [];
  for (const chunk of chunks) {
    for (const item of chunk) out.push(item);
  }
  return out;
}

export interface AvaServiceInstance {
  app: FastifyInstance;
  sync: () => ReturnType<AvaQuery['sync']>;
  query: AvaQuery;
  transactions: AvaTransactions | undefined;
  offchainStore?: AvaOffchainStore;
  mode: 'read-only' | 'relay';
  chainId: number;
}
export interface AvaRelayService extends AvaServiceInstance {
  transactions: AvaTransactions;
  mode: 'relay';
}

/** Local HTTP service combining indexed chain queries, optional transaction relay, and optional L1 receipt storage. */
export async function buildAvaService(options: ServiceOptions & { chainPolicy?: undefined }): Promise<AvaRelayService>;
export async function buildAvaService(options: ServiceOptions & { chainPolicy: ServiceChainPolicy & { mode: 'relay' } }): Promise<AvaRelayService>;
export async function buildAvaService(options: ServiceOptions): Promise<AvaServiceInstance>;
export async function buildAvaService(options: ServiceOptions): Promise<AvaServiceInstance> {
  const projectionConcurrency = options.projectionConcurrency ?? 8;
  if (!Number.isSafeInteger(projectionConcurrency) || projectionConcurrency < 1 || projectionConcurrency > 100) {
    throw new Error('projectionConcurrency must be an integer between 1 and 100');
  }
  const queryConcurrency = options.queryConcurrency ?? 64;
  const queryWork = new WorkQueue(queryConcurrency, options.queryQueueLimit ?? 64);
  const recordQueryConcurrency = options.recordQueryConcurrency ?? queryConcurrency;
  const recordQueryWork = new WorkQueue(recordQueryConcurrency,
    options.recordQueryQueueLimit ?? options.queryQueueLimit ?? 64);
  const projections = new WorkQueue(projectionConcurrency, recordQueryConcurrency * projectionConcurrency);
  if (!TOKEN_RE.test(options.token)) throw new Error('A random local bearer token is required');
  const readFreshness = options.readFreshness ?? 'sync';
  if (readFreshness !== 'sync' && readFreshness !== 'cached') {
    throw new Error('readFreshness must be sync or cached');
  }
  const { chainId: expectedChainId, mode, expectedGenesisHash, chainAnchorBlock, finalityTag } =
    resolveChainPolicy(options.chainPolicy);
  const wrongChainMessage = expectedChainId === LOCAL_CHAIN_ID
    ? 'Local chain 31337 required'
    : `Configured chain ${expectedChainId} required`;
  if (options.sdk.deployment.chainId !== expectedChainId) {
    throw new Error(wrongChainMessage);
  }
  if (options.extensions) {
    const configured = options.extensions.sdk.deployment;
    if (configured.chainId !== options.sdk.deployment.chainId || Object.entries(options.sdk.deployment.addresses)
        .some(([name, address]) => configured.addresses[name as keyof typeof avaAbis].toLowerCase() !== address.toLowerCase())) {
      throw new Error('Optional extensions must use the service Core');
    }
  }
  const offchainAnchorAddress = options.offchainAnchorAddress ?? options.extensions?.addresses.offchainAnchor;
  if (options.enableOffchainReceipts === true) {
    if (!offchainAnchorAddress || !isAddress(offchainAnchorAddress) || offchainAnchorAddress === zeroAddress) {
      throw new Error('An offchainAnchor address is required when enableOffchainReceipts is true');
    }
    if (options.offchainAnchorAddress && options.extensions?.addresses.offchainAnchor
      && options.offchainAnchorAddress.toLowerCase() !== options.extensions.addresses.offchainAnchor.toLowerCase()) {
      throw new Error('offchainAnchorAddress does not match extensions.addresses.offchainAnchor');
    }
  }
  const [chainIdResult, startupPointResult] = await Promise.allSettled([
    options.client.getChainId(),
    resolveReadPoint(options.client),
  ]);
  if (chainIdResult.status === 'rejected') throw chainIdResult.reason;
  if (chainIdResult.value !== expectedChainId) throw new Error(wrongChainMessage);
  if (startupPointResult.status === 'rejected') throw startupPointResult.reason;
  const startupPoint = startupPointResult.value as CanonicalBlockPoint;
  const { corrections, execution } = await options.sdk.withPinnedHelpers(startupPoint, async pinned => {
    if (options.extensions) await options.extensions.verify(options.client, pinned);
    else await options.sdk.verify(options.client, pinned);
    if (options.enableOffchainReceipts === true && offchainAnchorAddress && !options.extensions?.addresses.offchainAnchor) {
      const code = await options.client.getCode({ address: offchainAnchorAddress, ...pinned });
      if (!hasDeployedContractCode(code)) throw new Error('No code at offchainAnchor');
      const hostKernel = await options.client.readContract({
        address: offchainAnchorAddress,
        abi: offchainAnchorAbi,
        functionName: 'GOVERNANCE_KERNEL',
        ...pinned,
      });
      if (hostKernel.toLowerCase() !== options.sdk.deployment.addresses.kernel.toLowerCase()) {
        throw new Error('AVA offchainAnchor GOVERNANCE_KERNEL mismatch');
      }
    }
    const [corrections, execution] = await readPair(
      options.sdk.corrections(options.client, pinned),
      options.sdk.execution(options.client, pinned),
    );
    return { corrections, execution };
  });
  await mkdir(dirname(options.databasePath), { recursive: true, mode: 0o700 });
  const sources: Record<string, { address: Address; abi: Abi; indexedArgs?: readonly string[] }> =
    Object.fromEntries(Object.entries(avaAbis).map(([name, abi]) =>
      [name, { address: options.sdk.deployment.addresses[name as keyof typeof avaAbis], abi: abi as Abi }]));
  sources.corrections = { address: corrections.address, abi: correctionsAbi };
  sources.execution = { address: execution.address, abi: executionAbi };
  for (const [name, abi] of Object.entries(avaExtensionAbis)) {
    const address = options.extensions?.addresses[name as keyof typeof avaExtensionAbis];
    if (address) {
      sources[name] = name === 'delegation'
        ? { address, abi, indexedArgs: ['mandateId', 'delegate', 'principalSubjectId', 'principalAccount'] }
        : { address, abi };
    }
  }
  if (options.enableOffchainReceipts === true && offchainAnchorAddress && !sources.offchainAnchor) {
    sources.offchainAnchor = { address: offchainAnchorAddress, abi: offchainAnchorAbi };
  }
  for (const name of Object.keys(options.additionalSources ?? {})) {
    if (name in avaExtensionAbis) throw new Error('Additional source cannot replace a reserved optional AVA contract');
    if (name in sources) throw new Error('Additional source cannot replace a Core contract');
  }
  Object.assign(sources, options.additionalSources);
  const transactions = mode === 'relay'
    ? new AvaTransactions({ client: options.client, databasePath: options.databasePath,
        allowedTargets: Object.values(sources).map(source => source.address), confirmations: options.confirmations,
        concurrency: options.transactionConcurrency, maxPending: options.transactionQueueLimit,
        allowSourceExpansion: options.allowSourceExpansion, chainId: expectedChainId, expectedGenesisHash, chainAnchorBlock,
        minReplacementBumpPercent: options.minReplacementBumpPercent })
    : undefined;
  let query: AvaQuery;
  let offchainStore: AvaOffchainStore | undefined;
  let onQueryCommitted: ((health: ReturnType<AvaQuery['health']>) => void) | undefined;
  try {
    query = new AvaQuery({ client: options.client, databasePath: options.databasePath, sources,
      confirmations: options.confirmations, startBlock: options.startBlock, syncBatchSize: options.syncBatchSize,
      logFetchMode: options.logFetchMode, allowSourceExpansion: options.allowSourceExpansion,
      expectedChainId, expectedGenesisHash, chainAnchorBlock, finalityTag,
      rpcMaxRetries: options.rpcMaxRetries, rpcRetryBaseDelayMs: options.rpcRetryBaseDelayMs,
      onCommitted: health => onQueryCommitted?.(health) });
    if (options.enableOffchainReceipts === true && offchainAnchorAddress) {
      offchainStore = new AvaOffchainStore({
        client: options.client,
        databasePath: options.databasePath,
        chainId: expectedChainId,
        authorityMatrixAddress: options.sdk.deployment.addresses.authority,
        identityRegistryAddress: options.sdk.deployment.addresses.identities,
        rulePackageRegistryAddress: options.sdk.deployment.addresses.packages,
        anchorAddress: offchainAnchorAddress,
        batchOptions: options.sdk.batchOptions,
      });
    }
  } catch (error) { offchainStore?.close(); transactions?.close(); throw error; }
  const chmodDbFiles = async () => {
    await chmod(options.databasePath, 0o600);
    for (const suffix of ['-wal', '-shm']) {
      try { await chmod(`${options.databasePath}${suffix}`, 0o600); } catch { /* sidecar may not exist yet */ }
    }
  };
  await chmodDbFiles();
  const app = Fastify({
    logger: false,
    bodyLimit: 150_000,
    requestTimeout: 30_000,
    keepAliveTimeout: 5_000,
  });
  app.server.headersTimeout = 10_000;
  app.addHook('onSend', (_request, reply, payload, done) => {
    reply.header('cache-control', 'no-store');
    reply.header('x-content-type-options', 'nosniff');
    reply.header('cross-origin-resource-policy', 'same-origin');
    done(null, payload);
  });
  app.setReplySerializer(payload =>
    typeof payload === 'string' ? payload : JSON.stringify(payload, stringifyBigInt));
  const persistedCheckpoint = offchainStore?.getReconcileCheckpoint();
  let lastOffchainAnchorBlock: bigint | undefined = persistedCheckpoint?.block;
  let lastOffchainAnchorHash: Hex | undefined = persistedCheckpoint?.hash;
  let lastScannedBlock: bigint | undefined = persistedCheckpoint?.block;
  let lastScannedHash: Hex | undefined = persistedCheckpoint?.hash;
  let needsEmptyReset = persistedCheckpoint !== undefined;
  function reconcileOffchainEvents(health: ReturnType<AvaQuery['health']>, isFinal = false): void {
    if (!offchainStore) return;
    const currentBlock = health.indexedBlock !== undefined ? BigInt(health.indexedBlock) : undefined;
    if (currentBlock === undefined || !health.indexedBlockHash) {
      if (!needsEmptyReset) return;
      offchainStore.reconcileEvents([], { fullReset: true, checkpoint: null });
      lastOffchainAnchorBlock = undefined;
      lastOffchainAnchorHash = undefined;
      lastScannedBlock = undefined;
      lastScannedHash = undefined;
      needsEmptyReset = false;
      return;
    }
    if (currentBlock === lastOffchainAnchorBlock && sameBlockHash(lastOffchainAnchorHash, health.indexedBlockHash)) return;
    const canonicalParentIntact = lastOffchainAnchorBlock !== undefined
      && lastOffchainAnchorHash !== undefined
      && currentBlock > lastOffchainAnchorBlock
      && query.hasCanonicalBlock(lastOffchainAnchorBlock, lastOffchainAnchorHash);
    const nextCheckpoint = { block: currentBlock, hash: health.indexedBlockHash };
    if (canonicalParentIntact) {
      const scannedCursorIntact = lastScannedBlock !== undefined
        && lastScannedHash !== undefined
        && lastScannedBlock >= lastOffchainAnchorBlock!
        && currentBlock >= lastScannedBlock
        && query.hasCanonicalBlock(lastScannedBlock, lastScannedHash);
      const delta = scannedCursorIntact && currentBlock === lastScannedBlock
        ? []
        : query.sourceEvents('offchainAnchor', (scannedCursorIntact ? lastScannedBlock! : lastOffchainAnchorBlock!) + 1n);
      if (delta.length === 0 && !isFinal) {
        lastScannedBlock = currentBlock;
        lastScannedHash = health.indexedBlockHash;
        return;
      }
      offchainStore.reconcileEvents(delta, { fullReset: false, checkpoint: nextCheckpoint });
    } else {
      offchainStore.reconcileEvents(
        query.sourceEvents('offchainAnchor'),
        { fullReset: true, checkpoint: nextCheckpoint },
      );
    }
    lastOffchainAnchorBlock = currentBlock;
    lastOffchainAnchorHash = health.indexedBlockHash;
    lastScannedBlock = currentBlock;
    lastScannedHash = health.indexedBlockHash;
    needsEmptyReset = true;
  }
  onQueryCommitted = health => reconcileOffchainEvents(health, false);
  let syncing: ReturnType<AvaQuery['sync']> | undefined;
  const sync = () => {
    // Share one sync across callers. The commit hook reconciles off-chain receipts after each index commit.
    if (!syncing) {
      syncing = query.sync().then(health => {
        reconcileOffchainEvents(health, true);
        return health;
      }).finally(() => { syncing = undefined; });
    }
    return syncing;
  };
  const closeStores = () => {
    try { offchainStore?.close(); } finally {
      try { transactions?.close(); } finally {
        query.checkpointWalTruncate();
        query.close();
      }
    }
  };
  try {
    const initial = await sync();
    if (initial.chainId === undefined || !initial.genesisHash) throw new Error('Missing verified chain identity');
    transactions?.bindChain(initial.chainId, initial.genesisHash);
    await chmodDbFiles();
  } catch (error) {
    closeStores();
    throw error;
  }
  function waitForSync(signal: AbortSignal): ReturnType<AvaQuery['sync']> {
    if (signal.aborted) return Promise.reject(new WorkQueueCancelledError());
    // Disconnecting cancels this caller's wait while the shared sync continues.
    return new Promise((resolve, reject) => {
      const cancel = () => reject(new WorkQueueCancelledError());
      signal.addEventListener('abort', cancel, { once: true });
      void sync().then(value => {
        signal.removeEventListener('abort', cancel); resolve(value);
      }, error => {
        signal.removeEventListener('abort', cancel); reject(error);
      });
    });
  }
  const readSnapshot = <T>(read: () => Promise<T>, signal: AbortSignal) => {
    const runRead = () => {
      if (signal.aborted) return Promise.reject(new WorkQueueCancelledError());
      return read();
    };
    return readFreshness === 'cached' ? runRead() : waitForSync(signal).then(runRead);
  };
  // Disconnecting releases queued admission. An active transaction continues.
  async function requestWork<T>(request: FastifyRequest, reply: FastifyReply,
    operation: (signal: AbortSignal) => Promise<T>): Promise<T> {
    const controller = new AbortController();
    const abort = () => controller.abort();
    const closed = () => { if (!reply.raw.writableFinished) abort(); };
    request.raw.once('aborted', abort);
    reply.raw.once('close', closed);
    if (request.raw.aborted || reply.raw.destroyed || (reply.raw.closed && !reply.raw.writableFinished)) abort();
    try { return await operation(controller.signal); }
    finally { request.raw.removeListener('aborted', abort); reply.raw.removeListener('close', closed); }
  }
  function admittedQuery<T>(request: FastifyRequest, reply: FastifyReply,
    work: WorkQueue, operation: (signal: AbortSignal) => Promise<T>): Promise<T> {
    return requestWork(request, reply, signal => work.run(() => operation(signal), { signal }));
  }
  function admittedSnapshot<T>(request: FastifyRequest, reply: FastifyReply, read: () => Promise<T>): Promise<T> {
    return admittedQuery(request, reply, queryWork, signal => readSnapshot(read, signal));
  }
  async function projectPage<T, U>(values: T[], read: (value: T) => Promise<U>, signal: AbortSignal): Promise<U[]> {
    const items = new Array<U>(values.length);
    let next = 0, failure: { error: unknown } | undefined;
    await Promise.all(Array.from({ length: Math.min(projectionConcurrency, values.length) }, async () => {
      while (!failure && next < values.length) {
        const index = next++;
        try {
          await projections.run(async () => {
            if (!failure) items[index] = await read(values[index]!);
          }, { signal });
        } catch (error) { failure ??= { error }; }
      }
    }));
    if (failure) throw failure.error;
    if (signal.aborted) throw new WorkQueueCancelledError();
    return items;
  }

  const expectedBearer = Buffer.from(`Bearer ${options.token}`);
  const coreContracts = options.sdk.contracts(options.client);

  async function readAtIndexedSnapshot<T>(
    indexedBlock: string,
    indexedBlockHash: Hex,
    read: (point: CanonicalBlockPoint) => Promise<T>,
  ): Promise<T> {
    const point: CanonicalBlockPoint = { blockHash: indexedBlockHash, requireCanonical: true };
    const blockNumber = BigInt(indexedBlock);
    let result: { value: T } | { error: unknown };
    try {
      result = { value: await read(point) };
    } catch (error) {
      if (error instanceof WorkQueueFullError || error instanceof WorkQueueCancelledError) throw error;
      result = { error };
    }

    // A missing record or contract rejection is meaningful only at a confirmed snapshot.
    let current: Awaited<ReturnType<typeof options.client.getBlock>>;
    try {
      current = await options.client.getBlock({ blockNumber });
    } catch (blockError) {
      if ('error' in result && !(result.error instanceof ExplainTargetNotFoundError) && !readRejection(result.error)) {
        throw result.error;
      }
      throw blockError;
    }
    if (current?.number !== blockNumber || !sameBlockHash(current.hash, indexedBlockHash)) {
      throw new Error('Query snapshot changed');
    }
    if ('error' in result) throw result.error;
    return result.value;
  }

  async function projectCanonicalPage<T, U>(
    readPage: () => { items: T[]; nextCursor?: string },
    projectItem: (item: T, pinned: CanonicalBlockPoint) => Promise<U>,
    signal: AbortSignal,
    projectBatch?: (items: T[], pinned: CanonicalBlockPoint) => Promise<U[]>,
  ) {
    const { health, page } = await readSnapshot(async () => ({ health: query.health(), page: readPage() }), signal);
    if (health.indexedBlock === undefined) return { asOf: health, items: [] };
    if (!health.indexedBlockHash) throw new Error('No indexed block hash');
    if (page.items.length === 0) return { asOf: health, items: [], ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}) };
    // Use the page's recorded asOf checkpoint for live reads outside the index queue.
    const items = await readAtIndexedSnapshot(health.indexedBlock, health.indexedBlockHash, point =>
      options.sdk.withPinnedHelpers(point, pinned => (
        projectBatch
          ? projections.run(async () => {
              const results = await projectBatch(page.items, pinned);
              if (signal.aborted) throw new WorkQueueCancelledError();
              return results;
            }, { signal })
          : projectPage(page.items, item => projectItem(item, pinned), signal)
      )));
    return { asOf: health, items, ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}) };
  }

  app.addHook('onRequest', (request, reply, done) => {
    if (!LOCAL_HOST_RE.test(request.headers.host ?? '')) {
      reply.code(403).send({ error: 'local_host_required' });
      return;
    }
    const routeUrl = request.routeOptions.url;
    const requiresBearer = request.method !== 'GET'
      || (options.requireAuthOnReads === true && routeUrl !== '/health' && routeUrl !== '/metrics');
    if (requiresBearer) {
      const actual = Buffer.from(request.headers.authorization ?? '');
      if (actual.length !== expectedBearer.length || !timingSafeEqual(actual, expectedBearer)) {
        reply.code(401).send({ error: 'bearer_token_required' });
        return;
      }
    }
    done();
  });
  app.setErrorHandler((error, _request, reply) => {
    if ((error as { validation?: unknown }).validation) return reply.code(400).send({ error: 'invalid_request' });
    if (error instanceof Fastify.errorCodes.FST_ERR_CTP_BODY_TOO_LARGE
      || error instanceof Fastify.errorCodes.FST_ERR_CTP_INVALID_MEDIA_TYPE
      || error instanceof Fastify.errorCodes.FST_ERR_CTP_INVALID_CONTENT_LENGTH
      || error instanceof Fastify.errorCodes.FST_ERR_CTP_EMPTY_JSON_BODY
      || error instanceof Fastify.errorCodes.FST_ERR_CTP_INVALID_JSON_BODY) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    if (error instanceof WorkQueueFullError) return reply.code(429).send({ error: 'work_queue_full' });
    if (error instanceof WorkQueueCancelledError) return reply.code(503).send({ error: 'request_cancelled' });
    if (error instanceof QueryCursorError) return reply.code(400).send({ error: 'invalid_cursor' });
    if (error instanceof QueryFilterError) return reply.code(400).send({ error: 'invalid_request' });
    if (error instanceof TransactionConflictError) return reply.code(409).send({ error: 'transaction_conflict' });
    if (error instanceof TransactionValidationError) return reply.code(400).send({ error: 'invalid_transaction' });
    if (error instanceof OffchainReceiptConflictError) return reply.code(409).send({ error: 'offchain_receipt_conflict' });
    if (error instanceof OffchainReceiptValidationError) return reply.code(400).send({ error: 'invalid_offchain_receipt' });
    // RPC errors may contain serialized transactions or provider URLs. Keep them out of HTTP errors.
    if (options.onError) {
      try { options.onError(error, { method: _request.method, url: _request.url }); } catch { /* ignore observer errors */ }
    }
    return reply.code(503).send({ error: 'chain_or_query_unavailable' });
  });
  app.get('/health', async () => query.health());
  if (options.enableMetricsEndpoint === true) {
    app.get('/metrics', async (_request, reply) => {
      const h = query.health();
      const m = h.syncMetrics;
      const lines = [
        '# TYPE ava_service_synced gauge',
        `ava_service_synced ${h.status === 'synced' ? 1 : 0}`,
      ];
      if (h.indexedBlock !== undefined) lines.push(`ava_service_indexed_block ${h.indexedBlock}`);
      if (h.headBlock !== undefined) lines.push(`ava_service_head_block ${h.headBlock}`);
      if (m?.lagBlocks !== undefined) lines.push(`ava_service_sync_lag_blocks ${m.lagBlocks}`);
      if (m) {
        lines.push(
          `ava_service_range_windows_total ${m.rangeWindows}`,
          `ava_service_range_bisections_total ${m.rangeBisections}`,
          `ava_service_range_fallbacks_total ${m.rangeFallbacks}`,
          `ava_service_bloom_verified_blocks_total ${m.bloomVerifiedBlocks}`,
          `ava_service_bloom_skipped_blocks_total ${m.bloomSkippedBlocks}`,
          `ava_service_rpc_retries_total ${m.rpcRetries}`,
        );
      }
      return reply.type('text/plain; version=0.0.4; charset=utf-8').send(`${lines.join('\n')}\n`);
    });
  }
  app.post('/v1/sync', async (request, reply) => admittedQuery(request, reply, queryWork, signal => waitForSync(signal)));
  app.get<{ Querystring: { source?: string; expectedSourceAddress?: Address; event?: string; appId?: Hex;
    fromBlock?: string; after?: string; limit?: number; argName?: string; argValue?: string;
    beforeBlock?: string; beforeLogIndex?: number; order?: 'asc' | 'desc'; atBlock?: string; atHash?: Hex } }>(
    '/v1/events', { schema: { querystring: { type: 'object', additionalProperties: false,
      dependencies: { argName: ['argValue', 'source'], argValue: ['argName'],
        beforeBlock: ['beforeLogIndex'], beforeLogIndex: ['beforeBlock'], atBlock: ['atHash'], atHash: ['atBlock'],
        expectedSourceAddress: ['source'] }, properties: {
      source: { type: 'string', minLength: 1, maxLength: 80 }, event: { type: 'string', minLength: 1, maxLength: 100 },
      expectedSourceAddress: addressSchema,
      argName: { type: 'string', pattern: '^[A-Za-z_][A-Za-z0-9_]{0,99}$' },
      argValue: { type: 'string', maxLength: 1024 },
      beforeBlock: decimal, beforeLogIndex: { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
      order: { type: 'string', enum: ['asc', 'desc'] }, atBlock: decimal, atHash: bytes32Schema,
      appId: bytes32Schema, fromBlock: decimal, after: afterSchema,
      limit: limitSchema,
    } } } }, async (request, reply) => admittedSnapshot(request, reply, async () => {
      const q = request.query;
      return { asOf: query.health(), ...query.events({ source: q.source, expectedSourceAddress: q.expectedSourceAddress,
        event: q.event, appId: q.appId, after: q.after, limit: q.limit, order: q.order,
        fromBlock: q.fromBlock === undefined ? undefined : BigInt(q.fromBlock),
        arg: q.argName === undefined ? undefined : { name: q.argName, value: q.argValue! },
        before: q.beforeBlock === undefined ? undefined : { blockNumber: BigInt(q.beforeBlock), logIndex: q.beforeLogIndex! },
        at: q.atBlock === undefined ? undefined : { blockNumber: BigInt(q.atBlock), blockHash: q.atHash! } }) };
    }));

  const canBatchReads = options.sdk.batchOptions?.multicallAddress !== undefined
    || options.sdk.batchOptions?.deployless === true
    || options.client.chain?.contracts?.multicall3?.address !== undefined;
  type ExecutionHelperT = Awaited<ReturnType<AvaSdk['execution']>>;
  type ExecutionRecordT = NonNullable<Awaited<ReturnType<AvaSdk['request']>>['execution']>;
  type ExecutionDeclarationT = Awaited<ReturnType<ExecutionHelperT['read']['getDeclaration']>>;
  type ExecutionAttemptT = Awaited<ReturnType<ExecutionHelperT['read']['getAttempt']>>;
  type ExecutionReportT = Awaited<ReturnType<ExecutionHelperT['read']['getReport']>>;
  type ExecutionRecoveryT = Awaited<ReturnType<ExecutionHelperT['read']['getRecovery']>>;
  const readSplitExecutionDetails = async (
    helperAddress: Address,
    requestCount: number,
    splitIndices: readonly number[],
    declarations: readonly ExecutionDeclarationT[],
    pinned: CanonicalBlockPoint,
  ): Promise<(ExecutionRecordT | null)[]> => {
    const executions = new Array<ExecutionRecordT | null>(requestCount).fill(null);
    if (splitIndices.length === 0) return executions;
    const execCalls: CanonicalReadCall[] = [];
    const attemptIdxById = new Map<bigint, number>();
    const reportIdxById = new Map<bigint, number>();
    const recoveryIdxById = new Map<bigint, number>();
    for (const declaration of declarations) {
      if (declaration.latestAttemptId !== 0n) {
        enqueueCall(execCalls, attemptIdxById, declaration.latestAttemptId, helperAddress, executionAbi, 'getAttempt', [declaration.latestAttemptId]);
      }
      if (declaration.liveAttemptId !== 0n) {
        enqueueCall(execCalls, attemptIdxById, declaration.liveAttemptId, helperAddress, executionAbi, 'getAttempt', [declaration.liveAttemptId]);
      }
      if (declaration.latestReportId !== 0n) {
        enqueueCall(execCalls, reportIdxById, declaration.latestReportId, helperAddress, executionAbi, 'getReport', [declaration.latestReportId]);
      }
      if (declaration.latestRecoveryId !== 0n) {
        enqueueCall(execCalls, recoveryIdxById, declaration.latestRecoveryId, helperAddress, executionAbi, 'getRecovery', [declaration.latestRecoveryId]);
      }
    }
    const execResults = execCalls.length > 0
      ? await readContractsCanonical(options.client, execCalls, pinned, options.sdk.batchOptions)
      : [];
    for (let k = 0; k < splitIndices.length; k++) {
      const declaration = declarations[k]!;
      executions[splitIndices[k]!] = {
        helper: helperAddress,
        declaration,
        latestAttempt: declaration.latestAttemptId === 0n ? null : (execResults[attemptIdxById.get(declaration.latestAttemptId)!] as ExecutionAttemptT),
        liveAttempt: declaration.liveAttemptId === 0n ? null : (execResults[attemptIdxById.get(declaration.liveAttemptId)!] as ExecutionAttemptT),
        latestReport: declaration.latestReportId === 0n ? null : (execResults[reportIdxById.get(declaration.latestReportId)!] as ExecutionReportT),
        latestRecovery: declaration.latestRecoveryId === 0n ? null : (execResults[recoveryIdxById.get(declaration.latestRecoveryId)!] as ExecutionRecoveryT),
      };
    }
    return executions;
  };
  const readSplitExecutions = async (
    helperAddress: Address,
    requestIds: readonly bigint[],
    splitIndices: readonly number[],
    pinned: CanonicalBlockPoint,
  ): Promise<(ExecutionRecordT | null)[]> => {
    if (splitIndices.length === 0) return new Array<ExecutionRecordT | null>(requestIds.length).fill(null);
    const declarations = (await readContractsCanonical(
      options.client,
      splitIndices.map(i => ({
        address: helperAddress,
        abi: executionAbi,
        functionName: 'getDeclaration',
        args: [requestIds[i]!],
      })),
      pinned,
      options.sdk.batchOptions,
    )) as ExecutionDeclarationT[];
    return readSplitExecutionDetails(helperAddress, requestIds.length, splitIndices, declarations, pinned);
  };
  type CoreRequestItemT = Awaited<ReturnType<AvaSdk['request']>>;
  type RequestSupportT = Awaited<ReturnType<AvaSdk['support']>>;
  async function resolveSettledSupports(
    requestIds: readonly bigint[],
    settled: readonly CanonicalSettledReadResult[],
    point: CanonicalBlockPoint,
  ): Promise<RequestSupportT[]> {
    const supports = new Array<RequestSupportT>(requestIds.length);
    const fallbackIndices: number[] = [];
    for (let i = 0; i < requestIds.length; i++) {
      const decodedSupport = decodeSettledSupport(settled[i]!);
      if (decodedSupport === 'fallback') {
        // Retry a subcall directly when Multicall3 provides too little data to establish a contract revert.
        fallbackIndices.push(i);
      } else {
        supports[i] = decodedSupport;
      }
    }
    if (fallbackIndices.length > 0) {
      await runBounded(fallbackIndices.length, FALLBACK_CONCURRENCY, async pos => {
        const idx = fallbackIndices[pos]!;
        supports[idx] = await options.sdk.support(options.client, requestIds[idx]!, point);
      });
    }
    return supports;
  }
  async function batchCoreRequests(
    requestIds: readonly bigint[],
    pinned: CanonicalBlockPoint,
    includeSupport?: false,
  ): Promise<CoreRequestItemT[]>;
  async function batchCoreRequests(
    requestIds: readonly bigint[],
    pinned: CanonicalBlockPoint,
    includeSupport: true,
  ): Promise<(CoreRequestItemT & { support: RequestSupportT })[]>;
  async function batchCoreRequests(
    requestIds: readonly bigint[],
    pinned: CanonicalBlockPoint,
    includeSupport = false,
  ): Promise<CoreRequestItemT[] | (CoreRequestItemT & { support: RequestSupportT })[]> {
    type RequestT = Awaited<ReturnType<typeof coreContracts.requests.read.getRequest>>;
    type ChallengeT = Awaited<ReturnType<typeof coreContracts.requests.read.getRequestChallenge>>;
    const requestsAddress = options.sdk.deployment.addresses.requests;
    const round1Calls: CanonicalReadCall[] = [
      { address: requestsAddress, abi: requestsAbi, functionName: 'EXECUTION' },
    ];
    for (const requestId of requestIds) {
      round1Calls.push(
        { address: requestsAddress, abi: requestsAbi, functionName: 'getRequest', args: [requestId] },
        { address: requestsAddress, abi: requestsAbi, functionName: 'lastResolutionIdByRequest', args: [requestId] },
      );
      if (includeSupport) {
        round1Calls.push({ address: requestsAddress, abi: requestsAbi, functionName: 'validateCurrentSupport', args: [requestId] });
      }
      round1Calls.push({ address: execution.address, abi: executionAbi, functionName: 'isSplit', args: [requestId] });
    }
    const round1 = await readContractsCanonicalSettled(options.client, round1Calls, pinned, options.sdk.batchOptions);
    const actualExecution = unwrapCanonicalResult<Address>(round1[0]!);
    const executionMatches = actualExecution.toLowerCase() === execution.address.toLowerCase();
    const stride = includeSupport ? 4 : 3;
    const records = new Array<RequestT>(requestIds.length);
    const resolutionIds = new Array<bigint>(requestIds.length);
    const supportSettled = includeSupport ? new Array<CanonicalSettledReadResult>(requestIds.length) : undefined;
    const splitIndices: number[] = [];
    for (let i = 0; i < requestIds.length; i++) {
      const base = 1 + i * stride;
      records[i] = unwrapCanonicalResult<RequestT>(round1[base]!);
      resolutionIds[i] = unwrapCanonicalResult<bigint>(round1[base + 1]!);
      if (includeSupport) {
        supportSettled![i] = round1[base + 2]!;
      }
      if (executionMatches && unwrapCanonicalResult<boolean>(round1[base + stride - 1]!)) {
        splitIndices.push(i);
      }
    }
    const supportsPromise = includeSupport
      ? resolveSettledSupports(requestIds, supportSettled!, pinned)
      : Promise.resolve<RequestSupportT[]>([]);
    const round2And3Promise = (async () => {
      const round2Calls: CanonicalReadCall[] = [];
      const challengeIdxById = new Map<bigint, number>();
      for (let i = 0; i < requestIds.length; i++) {
        const resolutionId = resolutionIds[i]!;
        if (resolutionId !== 0n) {
          enqueueCall(round2Calls, challengeIdxById, resolutionId, requestsAddress, requestsAbi, 'getRequestChallenge', [resolutionId]);
        }
      }
      const execStartIdx = round2Calls.length;
      if (executionMatches) {
        for (const i of splitIndices) {
          round2Calls.push({
            address: actualExecution,
            abi: executionAbi,
            functionName: 'getDeclaration',
            args: [requestIds[i]!],
          });
        }
      } else {
        for (const requestId of requestIds) {
          round2Calls.push({
            address: actualExecution,
            abi: executionAbi,
            functionName: 'isSplit',
            args: [requestId],
          });
        }
      }
      const round2 = round2Calls.length > 0
        ? await readContractsCanonical(options.client, round2Calls, pinned, options.sdk.batchOptions)
        : [];
      let executions: (ExecutionRecordT | null)[];
      if (executionMatches) {
        const declarations = round2.slice(execStartIdx, execStartIdx + splitIndices.length) as ExecutionDeclarationT[];
        executions = await readSplitExecutionDetails(actualExecution, requestIds.length, splitIndices, declarations, pinned);
      } else {
        const actualSplitIndices: number[] = [];
        for (let i = 0; i < requestIds.length; i++) {
          if (round2[execStartIdx + i] as boolean) actualSplitIndices.push(i);
        }
        executions = await readSplitExecutions(actualExecution, requestIds, actualSplitIndices, pinned);
      }
      return { challengeIdxById, round2, executions };
    })();
    const [supports, { challengeIdxById, round2, executions }] = await readPair(supportsPromise, round2And3Promise);
    const out = new Array<CoreRequestItemT & { support?: RequestSupportT }>(requestIds.length);
    for (let i = 0; i < requestIds.length; i++) {
      const resolutionId = resolutionIds[i]!;
      const resolution = resolutionId === 0n ? null : (round2[challengeIdxById.get(resolutionId)!] as ChallengeT);
      out[i] = includeSupport
        ? { record: records[i]!, resolutionId, resolution, execution: executions[i] ?? null, support: supports[i]! }
        : { record: records[i]!, resolutionId, resolution, execution: executions[i] ?? null };
    }
    return out as CoreRequestItemT[] | (CoreRequestItemT & { support: RequestSupportT })[];
  }
  type CorrectionCaseItem =
    | Awaited<ReturnType<AvaSdk['correctionCase']>>
    | Awaited<ReturnType<AvaExtensions['correctionCase']>>;
  const batchCorrections = async (
    caseIdStrings: string[],
    appId: Hex,
    pinned: CanonicalBlockPoint,
  ): Promise<CorrectionCaseItem[]> => {
    type CoreCorrectionT = Awaited<ReturnType<AvaSdk['correctionCase']>>;
    type CaseT = CoreCorrectionT['record'];
    type ReviewT = NonNullable<CoreCorrectionT['review']>;
    type FindingT = NonNullable<CoreCorrectionT['finding']>;
    type SourceChallengeT = Awaited<ReturnType<typeof coreContracts.challenges.read.getChallenge>>;
    type RequestChallengeT = Awaited<ReturnType<typeof coreContracts.requests.read.getRequestChallenge>>;
    type CompensationT = NonNullable<CoreCorrectionT['compensation']>;
    type ExtCorrectionT = Awaited<ReturnType<AvaExtensions['correctionCase']>>;
    type ProcedureOriginT = Extract<NonNullable<ExtCorrectionT['originRecord']>, { family: 'procedure' }>;
    type ProcedureChallengeT = ProcedureOriginT['record'];
    type ProcedureResolutionT = NonNullable<ProcedureOriginT['resolution']>;
    type DecisionT = ProcedureOriginT['decision']['record'];

    const caseIds = caseIdStrings.map(id => BigInt(id));
    const a = options.sdk.deployment.addresses;
    const round1Calls: CanonicalReadCall[] = [
      { address: a.kernel, abi: kernelAbi, functionName: 'CORRECTIONS' },
    ];
    for (const caseId of caseIds) {
      round1Calls.push(
        { address: corrections.address, abi: correctionsAbi, functionName: 'getCase', args: [caseId] },
        { address: corrections.address, abi: correctionsAbi, functionName: 'findingIdByCase', args: [caseId] },
      );
    }
    const round1 = await readContractsCanonicalSettled(options.client, round1Calls, pinned, options.sdk.batchOptions);
    const registryAddress = unwrapCanonicalResult<Address>(round1[0]!);
    if (registryAddress.toLowerCase() !== corrections.address.toLowerCase()) {
      throw new Error('Inconsistent correction case projection');
    }
    const appIdLower = appId.toLowerCase();
    const records = new Array<CaseT>(caseIds.length);
    const findingIds = new Array<bigint>(caseIds.length);
    for (let i = 0; i < caseIds.length; i++) {
      const base = 1 + i * 2;
      const record = unwrapCanonicalResult<CaseT>(round1[base]!);
      const findingId = unwrapCanonicalResult<bigint>(round1[base + 1]!);
      if (record.id !== caseIds[i]! || record.input.appId.toLowerCase() !== appIdLower) {
        throw new Error('Inconsistent correction case projection');
      }
      records[i] = record;
      findingIds[i] = findingId;
    }

    const challengesLower = a.challenges.toLowerCase();
    const requestsLower = a.requests.toLowerCase();
    const procedureAddress = options.extensions?.addresses.procedure;
    const procedureLower = procedureAddress?.toLowerCase();

    const round2Calls: CanonicalReadCall[] = [];
    const reviewIdxById = new Map<bigint, number>();
    const sourceChallengeIdxById = new Map<bigint, number>();
    const requestChallengeIdxById = new Map<bigint, number>();
    const compensationIdxById = new Map<bigint, number>();
    const procedureChallengeIdxById = new Map<bigint, number>();
    let procedureDecisionRegistryIdx = -1;
    const findingIdxById = new Map<bigint, number>();
    const supersededIdxById = new Map<bigint, number>();
    const originKinds = new Array<'none' | 'source' | 'request' | 'procedure'>(caseIds.length);

    for (let i = 0; i < caseIds.length; i++) {
      const record = records[i]!;
      const findingId = findingIds[i]!;
      const originLower = record.origin.toLowerCase();
      const isSourceOrigin = record.input.kind === 0 && originLower === challengesLower;
      const isRequestOrigin = (record.input.kind === 1 || record.input.kind === 2) && originLower === requestsLower;
      const isProcedureOrigin = record.input.kind === 3 && procedureAddress !== undefined && originLower === procedureLower;
      originKinds[i] = isSourceOrigin ? 'source' : isRequestOrigin ? 'request' : isProcedureOrigin ? 'procedure' : 'none';

      if (record.reviewId !== 0n) {
        enqueueCall(round2Calls, reviewIdxById, record.reviewId, registryAddress, correctionsAbi, 'getReview', [record.reviewId]);
      }
      if (isSourceOrigin) {
        enqueueCall(round2Calls, sourceChallengeIdxById, record.input.originCaseId, a.challenges, challengesAbi, 'getChallenge', [record.input.originCaseId]);
      } else if (isRequestOrigin) {
        if (enqueueCall(round2Calls, requestChallengeIdxById, record.input.originCaseId, a.requests, requestsAbi, 'getRequestChallenge', [record.input.originCaseId])) {
          // A known challenge can have an empty compensation record. Read compensation alongside the challenge.
          compensationIdxById.set(record.input.originCaseId, round2Calls.length);
          round2Calls.push({ address: a.requests, abi: requestsAbi, functionName: 'getCompensation', args: [record.input.originCaseId] });
        }
      } else if (isProcedureOrigin) {
        enqueueCall(round2Calls, procedureChallengeIdxById, record.input.originCaseId, procedureAddress, procedureAbi, 'getChallenge', [record.input.originCaseId]);
        if (procedureDecisionRegistryIdx === -1) {
          procedureDecisionRegistryIdx = round2Calls.length;
          round2Calls.push({ address: procedureAddress, abi: procedureAbi, functionName: 'DECISION_REGISTRY' });
        }
      }
      if (findingId !== 0n && enqueueCall(round2Calls, findingIdxById, findingId, registryAddress, correctionsAbi, 'getFinding', [findingId])) {
        supersededIdxById.set(findingId, round2Calls.length);
        round2Calls.push({ address: registryAddress, abi: correctionsAbi, functionName: 'supersededByFindingId', args: [findingId] });
      }
    }

    const round2 = round2Calls.length > 0
      ? await readContractsCanonical(options.client, round2Calls, pinned, options.sdk.batchOptions)
      : [];

    const round3Calls: CanonicalReadCall[] = [];
    const procedureResolutionIdxById = new Map<bigint, number>();
    const decisionBaseIdxById = new Map<bigint, number>();
    const decisionRegistry = procedureDecisionRegistryIdx === -1
      ? undefined
      : (round2[procedureDecisionRegistryIdx] as Address);

    if (procedureAddress && decisionRegistry) {
      for (let i = 0; i < caseIds.length; i++) {
        if (originKinds[i] !== 'procedure') continue;
        const record = records[i]!;
        const procRecord = round2[procedureChallengeIdxById.get(record.input.originCaseId)!] as ProcedureChallengeT;
        if (procRecord.resolutionId !== 0n) {
          enqueueCall(round3Calls, procedureResolutionIdxById, procRecord.resolutionId, procedureAddress, procedureAbi, 'getResolution', [procRecord.resolutionId]);
        }
        if (enqueueCall(round3Calls, decisionBaseIdxById, procRecord.decisionId, decisionRegistry, decisionsAbi, 'getDecision', [procRecord.decisionId])) {
          round3Calls.push(
            { address: decisionRegistry, abi: decisionsAbi, functionName: 'procedureDisposition', args: [procRecord.decisionId] },
            { address: decisionRegistry, abi: decisionsAbi, functionName: 'procedureReviewIdByDecision', args: [procRecord.decisionId] },
            { address: decisionRegistry, abi: decisionsAbi, functionName: 'constitutionalReviewIdByDecision', args: [procRecord.decisionId] },
          );
        }
      }
    }

    const round3 = round3Calls.length > 0
      ? await readContractsCanonical(options.client, round3Calls, pinned, options.sdk.batchOptions)
      : [];

    const execRequestById = new Map<bigint, Awaited<ReturnType<AvaSdk['request']>>>();
    if (decisionBaseIdxById.size > 0) {
      const seenExecReqIds = new Set<bigint>();
      for (const baseIdx of decisionBaseIdxById.values()) {
        const decRecord = round3[baseIdx] as DecisionT;
        if (decRecord.executionRequestId !== 0n) seenExecReqIds.add(decRecord.executionRequestId);
      }
      if (seenExecReqIds.size > 0) {
        const uniqueExecReqIds = [...seenExecReqIds];
        const loadedExecRequests = await batchCoreRequests(uniqueExecReqIds, pinned);
        for (let k = 0; k < uniqueExecReqIds.length; k++) {
          execRequestById.set(uniqueExecReqIds[k]!, loadedExecRequests[k]!);
        }
      }
    }

    return caseIds.map((_, i): CorrectionCaseItem => {
      const record = records[i]!;
      const findingId = findingIds[i]!;
      const review = record.reviewId === 0n ? null : (round2[reviewIdxById.get(record.reviewId)!] as ReviewT);
      const finding = findingId === 0n ? null : (round2[findingIdxById.get(findingId)!] as FindingT);
      const supersededBy = findingId === 0n ? 0n : (round2[supersededIdxById.get(findingId)!] as bigint);
      const originKind = originKinds[i]!;
      if (originKind === 'procedure') {
        const procRecord = round2[procedureChallengeIdxById.get(record.input.originCaseId)!] as ProcedureChallengeT;
        const resolution = procRecord.resolutionId === 0n
          ? null
          : (round3[procedureResolutionIdxById.get(procRecord.resolutionId)!] as ProcedureResolutionT);
        const baseIdx = decisionBaseIdxById.get(procRecord.decisionId)!;
        const decRecord = round3[baseIdx] as DecisionT;
        const decision = {
          record: decRecord,
          procedureDispositionId: round3[baseIdx + 1] as bigint,
          procedureReviewId: round3[baseIdx + 2] as bigint,
          constitutionalReviewId: round3[baseIdx + 3] as bigint,
          execution: decRecord.executionRequestId === 0n ? null : execRequestById.get(decRecord.executionRequestId)!,
        };
        return {
          registry: registryAddress,
          record,
          finding,
          supersededBy,
          review,
          originRecord: { family: 'procedure' as const, record: procRecord, resolution, decision },
          compensation: null,
        };
      }
      const originRecord = originKind === 'source'
        ? { family: 'source' as const, record: round2[sourceChallengeIdxById.get(record.input.originCaseId)!] as SourceChallengeT }
        : originKind === 'request'
          ? { family: 'request' as const, record: round2[requestChallengeIdxById.get(record.input.originCaseId)!] as RequestChallengeT }
          : null;
      const compensation = originRecord?.family === 'request'
        && originRecord.record.outcome === RequestResolutionOutcome.Compensate
        ? (round2[compensationIdxById.get(record.input.originCaseId)!] as CompensationT)
        : null;
      return { registry: registryAddress, record, finding, supersededBy, review, originRecord, compensation };
    });
  };

  app.get<{ Querystring: { appId: Hex; after?: string; limit?: number } }>(
    '/v1/corrections',
    { schema: { querystring: { type: 'object', required: ['appId'], additionalProperties: false,
      properties: { appId: bytes32Schema, after: afterSchema, limit: limitSchema },
    } } }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, signal =>
      projectCanonicalPage<string, CorrectionCaseItem>(
        () => query.correctionCaseIdsPage(request.query),
        async (id, pinned) => {
          const caseId = BigInt(id);
          const item = await (options.extensions ?? options.sdk).correctionCase(options.client, caseId, pinned);
          if (item.record.id !== caseId || item.registry.toLowerCase() !== corrections.address.toLowerCase()
              || item.record.input.appId.toLowerCase() !== request.query.appId.toLowerCase()) {
            throw new Error('Inconsistent correction case projection');
          }
          return item;
        },
        signal,
        canBatchReads
          ? (caseIds, pinned) => batchCorrections(caseIds, request.query.appId, pinned)
          : undefined,
      )));
  const batchObjects = (ids: string[], pinned: CanonicalBlockPoint) => readContractsCanonical(
    options.client,
    ids.map(id => ({
      address: options.sdk.deployment.addresses.kernel,
      abi: kernelAbi,
      functionName: 'getGovernedObject',
      args: [BigInt(id)],
    })),
    pinned,
    options.sdk.batchOptions,
  ) as Promise<Awaited<ReturnType<typeof coreContracts.kernel.read.getGovernedObject>>[]>;
  const batchRecognitions = async (ids: string[], pinned: CanonicalBlockPoint) => {
    type RecognisedStateT = Awaited<ReturnType<typeof coreContracts.kernel.read.getRecognisedState>>;
    type GovernedObjectT = Awaited<ReturnType<typeof coreContracts.kernel.read.getGovernedObject>>;
    type TransitionT = Awaited<ReturnType<typeof coreContracts.kernel.read.getRecognisedStateTransition>>;
    const kernelAddress = options.sdk.deployment.addresses.kernel;
    const states = (await readContractsCanonical(
      options.client,
      ids.map(id => ({
        address: kernelAddress,
        abi: kernelAbi,
        functionName: 'getRecognisedState',
        args: [BigInt(id)],
      })),
      pinned,
      options.sdk.batchOptions,
    )) as RecognisedStateT[];
    const detailCalls: CanonicalReadCall[] = [];
    const objectIdxById = new Map<bigint, number>();
    const transitionIdxById = new Map<bigint, number>();
    for (const state of states) {
      enqueueCall(detailCalls, objectIdxById, state.governedObjectId, kernelAddress, kernelAbi, 'getGovernedObject', [state.governedObjectId]);
      enqueueCall(detailCalls, transitionIdxById, state.lastTransitionId, kernelAddress, kernelAbi, 'getRecognisedStateTransition', [state.lastTransitionId]);
    }
    const details = await readContractsCanonical(options.client, detailCalls, pinned, options.sdk.batchOptions);
    return states.map(state => ({
      state,
      object: details[objectIdxById.get(state.governedObjectId)!] as GovernedObjectT,
      transition: details[transitionIdxById.get(state.lastTransitionId)!] as TransitionT,
    }));
  };
  const batchRequests = (ids: string[], pinned: CanonicalBlockPoint) =>
    batchCoreRequests(ids.map(id => BigInt(id)), pinned, true);
  type PageItem =
    | Awaited<ReturnType<typeof batchObjects>>[number]
    | Awaited<ReturnType<typeof batchRecognitions>>[number]
    | Awaited<ReturnType<typeof batchRequests>>[number];
  for (const kind of ['objects', 'recognitions', 'requests'] as const) {
    app.get<{ Querystring: { appId?: Hex; after?: string; limit?: number } }>(`/v1/${kind}`,
      { schema: { querystring: listSchema } }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, signal =>
        projectCanonicalPage<string, PageItem>(
          () => query.idsPage(kind, request.query),
          async (id, pinned) => {
            if (kind === 'objects') return coreContracts.kernel.read.getGovernedObject([BigInt(id)], pinned);
            if (kind === 'recognitions') return options.sdk.recognition(options.client, BigInt(id), pinned);
            const [record, support] = await readPair(
              options.sdk.request(options.client, BigInt(id), pinned),
              options.sdk.support(options.client, BigInt(id), pinned),
            );
            return { ...record, support };
          },
          signal,
          canBatchReads
            ? async (ids, pinned): Promise<PageItem[]> => {
                if (kind === 'objects') return batchObjects(ids, pinned);
                if (kind === 'recognitions') return batchRecognitions(ids, pinned);
                return batchRequests(ids, pinned);
              }
            : undefined,
        )));
  }

  app.get<{ Params: { id: string } }>('/v1/requests/:id/explain', {
    schema: positiveIdParamsSchema,
  }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, async signal => {
    const requestId = BigInt(request.params.id);
    const asOf = await readSnapshot(async () => query.health(), signal);
    const indexSynced = asOf.status === 'synced' && asOf.indexedBlock !== undefined && asOf.indexedBlockHash !== undefined;
    const maxBlock = indexSynced ? BigInt(asOf.indexedBlock!) : undefined;
    const pinnedPoint: CanonicalBlockPoint | undefined = indexSynced
      ? { blockHash: asOf.indexedBlockHash!, requireCanonical: true }
      : undefined;

    let supplementalTruncated = !indexSynced;
    const extraLimitations: string[] = [];

    const hasDelegation = Boolean(options.extensions?.addresses.delegation);
    let createdEvent: QueryEvent | undefined;
    let approvedEvent: QueryEvent | undefined;
    let requestChallengeIds: bigint[] = [];
    if (maxBlock !== undefined) {
      if (hasDelegation) {
        const createdRes = query.requestEventsByRequestId('RequestCreated', requestId, maxBlock, 1);
        createdEvent = createdRes.items[0];
        if (createdRes.truncated) {
          supplementalTruncated = true;
          extraLimitations.push(`RequestCreated lookup for request #${requestId} exceeded cap (1); additional indexed events were omitted.`);
        }
        const approvedRes = query.requestEventsByRequestId('RequestApproved', requestId, maxBlock, 1);
        approvedEvent = approvedRes.items[0];
        if (approvedRes.truncated) {
          supplementalTruncated = true;
          extraLimitations.push(`RequestApproved lookup for request #${requestId} exceeded cap (1); additional indexed events were omitted.`);
        }
      }
      const reqChallengesRes = query.requestChallengeIds(requestId, maxBlock, 100);
      requestChallengeIds = reqChallengesRes.items;
      if (reqChallengesRes.truncated) {
        supplementalTruncated = true;
        extraLimitations.push(`RequestChallengeFiled lookup for request #${requestId} reached cap (100); additional request challenges may exist.`);
      }
      extraLimitations.push(
        `Indexed event provenance (transition history, challenges, and delegated executions) covers canonical AvaQuery history up to block ${asOf.indexedBlock}.`,
      );
    } else {
      extraLimitations.push(
        'index_not_synced: AvaQuery index has no synced canonical blocks yet; explanation reflects live on-chain storage only and omits indexed transition history, prior challenges, and delegated execution attribution.',
      );
    }
    extraLimitations.push(
      'Events whose Solidity ABI omits workflowKey are attributed via canonical on-chain request/state/object references rather than workflowKey event filters.',
    );

    const blockEventsCache = new Map<string, ReturnType<AvaQuery['sourceEventsAtBlock']>>();
    const cachedBlockEvents = (
      source: string,
      event: string,
      blockNumber: string,
      transactionHash: Hex,
    ): ReturnType<AvaQuery['sourceEventsAtBlock']> => {
      const txLower = transactionHash.toLowerCase() as Hex;
      const cacheKey = `${source}:${event}:${blockNumber}:${txLower}`;
      let res = blockEventsCache.get(cacheKey);
      if (!res) {
        res = query.sourceEventsAtBlock(source, event, BigInt(blockNumber), 200, txLower);
        blockEventsCache.set(cacheKey, res);
      }
      return res;
    };

    interface SameTxDelegationWindow {
      readonly delegationTruncated: boolean;
      readonly boundaryTruncated: boolean;
      readonly prevBoundaryLogIndex: number;
      readonly targetLogIndex: number;
      readonly windowDelegations: readonly QueryEvent[];
    }
    const resolveSameTxWindow = (
      kind: 'created' | 'approved',
      targetEvent: QueryEvent,
    ): SameTxDelegationWindow => {
      const boundaryEventName = kind === 'created' ? 'RequestCreated' : 'RequestApproved';
      const delegationRes = cachedBlockEvents('delegation', 'DelegatedActionExecuted', targetEvent.blockNumber, targetEvent.transactionHash);
      const boundaryRes = cachedBlockEvents('requests', boundaryEventName, targetEvent.blockNumber, targetEvent.transactionHash);
      const targetLogIndex = Number(targetEvent.logIndex);
      if (delegationRes.truncated || boundaryRes.truncated) {
        return {
          delegationTruncated: delegationRes.truncated,
          boundaryTruncated: boundaryRes.truncated,
          prevBoundaryLogIndex: -1,
          targetLogIndex,
          windowDelegations: [],
        };
      }
      let prevBoundaryLogIndex = -1;
      for (const e of boundaryRes.items) {
        const evLogIndex = Number(e.logIndex);
        if (evLogIndex < targetLogIndex && evLogIndex > prevBoundaryLogIndex) {
          prevBoundaryLogIndex = evLogIndex;
        }
      }
      const windowDelegations: QueryEvent[] = [];
      for (const e of delegationRes.items) {
        const evLogIndex = Number(e.logIndex);
        if (evLogIndex > prevBoundaryLogIndex && evLogIndex < targetLogIndex) {
          windowDelegations.push(e);
        }
      }
      return {
        delegationTruncated: false,
        boundaryTruncated: false,
        prevBoundaryLogIndex,
        targetLogIndex,
        windowDelegations,
      };
    };
    const resolveApprovedDecisionsWindow = (
      window: SameTxDelegationWindow,
      targetEvent: QueryEvent,
    ): { readonly truncated: boolean; readonly decisions: readonly QueryEvent[] } => {
      const decisionChosenRes = cachedBlockEvents('decisions', 'DecisionChosen', targetEvent.blockNumber, targetEvent.transactionHash);
      if (decisionChosenRes.truncated) return { truncated: true, decisions: [] };
      const decisions: QueryEvent[] = [];
      for (const e of decisionChosenRes.items) {
        const evLogIndex = Number(e.logIndex);
        if (evLogIndex > window.prevBoundaryLogIndex && evLogIndex < window.targetLogIndex) {
          decisions.push(e);
        }
      }
      return { truncated: false, decisions };
    };

    const decisionsAddress = options.extensions?.addresses.decisions;
    const hasDecisionsSource = Boolean(sources.decisions);
    type ImmutableDecisionRef = { readonly requestId: bigint; readonly executionRequestId: bigint };
    type ApprovedDecisionCheck =
      | { readonly boundDecisionReqId: bigint; readonly decisionsById: ReadonlyMap<string, ImmutableDecisionRef> }
      | 'unavailable';
    let approvedWindow: SameTxDelegationWindow | undefined;
    let approvedDecisionsWindow: { readonly truncated: boolean; readonly decisions: readonly QueryEvent[] } | undefined;
    let approvedDecisionCheck: ApprovedDecisionCheck = 'unavailable';
    let pendingDecisionRead:
      | {
          readonly orderedIds: readonly string[];
          readonly settled: Promise<
            | { readonly ok: true; readonly value: CanonicalSettledReadResult[] }
            | { readonly ok: false; readonly reason: unknown }
          >;
        }
      | undefined;
    if (hasDelegation && approvedEvent && pinnedPoint && decisionsAddress && hasDecisionsSource) {
      approvedWindow = resolveSameTxWindow('approved', approvedEvent);
      if (!approvedWindow.delegationTruncated && !approvedWindow.boundaryTruncated) {
        const decisionsLower = decisionsAddress.toLowerCase();
        const decisionsCandidates = approvedWindow.windowDelegations.filter(e =>
          typeof e.args.target === 'string'
          && e.args.target.toLowerCase() === decisionsLower
          && typeof e.args.selector === 'string'
          && DECISION_CHOOSE_SELECTORS.has(e.args.selector.toLowerCase()),
        );
        if (decisionsCandidates.length > 0) {
          approvedDecisionsWindow = resolveApprovedDecisionsWindow(approvedWindow, approvedEvent);
          if (!approvedDecisionsWindow.truncated) {
            const candidateDecisionIds = new Set<string>();
            for (const match of matchDecisionCandidates(decisionsCandidates, approvedDecisionsWindow.decisions)) {
              if (match.status === 'unique' && match.decisionId !== undefined) {
                candidateDecisionIds.add(match.decisionId);
              }
            }
            if (candidateDecisionIds.size > 0) {
              const orderedIds = [...candidateDecisionIds];
              const calls: CanonicalReadCall[] = orderedIds.map((decId): CanonicalReadCall => ({
                address: decisionsAddress,
                abi: decisionsAbi,
                functionName: 'getDecision',
                args: [BigInt(decId)],
              }));
              pendingDecisionRead = {
                orderedIds,
                settled: readContractsCanonicalSettled(
                  options.client,
                  calls,
                  pinnedPoint,
                  options.sdk.batchOptions,
                ).then(
                  value => ({ ok: true as const, value }),
                  reason => ({ ok: false as const, reason }),
                ),
              };
            }
          }
        }
      }
    }

    const findMandateForEvent = (
      kind: 'created' | 'approved',
      authorityId: Hex,
      targetEvent: QueryEvent | undefined,
      expectedTargetSelectors: ReadonlyArray<{ readonly target: Address; readonly selectors: ReadonlySet<string> }>,
    ): {
      readonly mandateId?: bigint;
      readonly truncated: boolean;
      readonly limitation?: string;
    } => {
      if (!hasDelegation || !targetEvent || authorityId === zeroHash || expectedTargetSelectors.length === 0) {
        return { truncated: false };
      }
      const boundaryEventName = kind === 'created' ? 'RequestCreated' : 'RequestApproved';
      const window = kind === 'approved' && approvedWindow !== undefined
        ? approvedWindow
        : resolveSameTxWindow(kind, targetEvent);
      if (window.delegationTruncated || window.boundaryTruncated) {
        const reasons: string[] = [];
        if (window.delegationTruncated) {
          reasons.push(`DelegatedActionExecuted lookup at block ${targetEvent.blockNumber} reached cap (200)`);
        }
        if (window.boundaryTruncated) {
          reasons.push(`${boundaryEventName} lookup at block ${targetEvent.blockNumber} reached cap (200)`);
        }
        return {
          truncated: true,
          limitation: `${reasons.join('; ')}; delegated execution attribution for ${boundaryEventName} could not be uniquely determined from logs.`,
        };
      }

      const authLower = authorityId.toLowerCase();
      const selectorsByTarget = new Map<string, ReadonlySet<string>>(
        expectedTargetSelectors.map(entry => [entry.target.toLowerCase(), entry.selectors]),
      );
      const candidates: QueryEvent[] = [];
      for (const e of window.windowDelegations) {
        if (
          typeof e.args.principalSubjectId !== 'string'
          || e.args.principalSubjectId.toLowerCase() !== authLower
          || typeof e.args.target !== 'string'
          || typeof e.args.selector !== 'string'
          || e.args.mandateId === undefined
        ) {
          continue;
        }
        const allowedSelectors = selectorsByTarget.get(e.args.target.toLowerCase());
        if (!allowedSelectors || !allowedSelectors.has(e.args.selector.toLowerCase())) continue;
        candidates.push(e);
      }

      if (candidates.length === 0) {
        return { truncated: false };
      }

      let liveCandidates = candidates;
      if (kind === 'approved' && decisionsAddress) {
        const decisionsLower = decisionsAddress.toLowerCase();
        const hasDecisionsCandidate = candidates.some(
          e => typeof e.args.target === 'string' && e.args.target.toLowerCase() === decisionsLower,
        );
        if (hasDecisionsCandidate) {
          if (!hasDecisionsSource) {
            return {
              truncated: false,
              limitation: `Delegated execution attribution for RequestApproved at block ${targetEvent.blockNumber} could not be uniquely determined from logs because AVADecisionRegistry events are not indexed.`,
            };
          }
          const dcWindow = approvedDecisionsWindow ?? resolveApprovedDecisionsWindow(window, targetEvent);
          if (dcWindow.truncated) {
            return {
              truncated: true,
              limitation: `DecisionChosen lookup at block ${targetEvent.blockNumber} reached cap (200); delegated execution attribution for RequestApproved could not be uniquely determined from logs.`,
            };
          }
          const filtered: QueryEvent[] = [];
          const decisionsCandidates: QueryEvent[] = [];
          for (const candidate of candidates) {
            if (String(candidate.args.target).toLowerCase() !== decisionsLower) {
              filtered.push(candidate);
            } else {
              decisionsCandidates.push(candidate);
            }
          }
          let unmatchedDecisionsAmbiguity = false;
          for (const match of matchDecisionCandidates(decisionsCandidates, dcWindow.decisions)) {
            if (match.status !== 'unique') {
              if (match.status === 'none') unmatchedDecisionsAmbiguity = true;
              continue;
            }
            const dc = match.decision;
            if (approvedDecisionCheck === 'unavailable') {
              unmatchedDecisionsAmbiguity = true;
              continue;
            }
            if (approvedDecisionCheck.boundDecisionReqId === 0n) {
              continue;
            }
            const dec = match.decisionId !== undefined
              ? approvedDecisionCheck.decisionsById.get(match.decisionId)
              : undefined;
            if (dec === undefined) {
              unmatchedDecisionsAmbiguity = true;
              continue;
            }
            if (
              dec.requestId === approvedDecisionCheck.boundDecisionReqId
              && String(dec.requestId) === String(dc.args.requestId)
              && dec.executionRequestId === requestId
            ) {
              filtered.push(match.candidate);
            }
          }
          if (unmatchedDecisionsAmbiguity) {
            return {
              truncated: false,
              limitation: `Delegated execution attribution for RequestApproved at block ${targetEvent.blockNumber} could not be uniquely determined from logs.`,
            };
          }
          liveCandidates = filtered;
        }
      }

      if (liveCandidates.length === 0) {
        return { truncated: false };
      }
      if (liveCandidates.length > 1) {
        return {
          truncated: false,
          limitation: `Multiple unmatched DelegatedActionExecuted events preceded ${boundaryEventName} at block ${targetEvent.blockNumber}; delegation attribution could not be uniquely determined from logs.`,
        };
      }
      return {
        mandateId: BigInt(String(liveCandidates[0]!.args.mandateId)),
        truncated: false,
      };
    };

    try {
      return await explainRequestOnChain(options.client, options.sdk, requestId, {
        point: pinnedPoint,
        ...(maxBlock !== undefined ? { pinnedBlockNumber: maxBlock } : {}),
        extensions: options.extensions,
        supplemental: {
          requestChallengeIds,
          truncated: supplementalTruncated,
          resolveStateHistory: stateIds => {
            const transitionIdsByStateId = new Map<bigint, bigint[]>();
            const coreChallengeIds: bigint[] = [];
            let historyTruncated = false;
            const historyLimitations: string[] = [];
            if (maxBlock !== undefined) {
              for (const stateId of stateIds) {
                const tids: bigint[] = [];
                const formed = query.recognisedStateFormedMeta(stateId, maxBlock);
                if (formed?.transitionId !== undefined) {
                  tids.push(formed.transitionId);
                }
                const trRes = query.recognisedStateTransitionIds(stateId, maxBlock, 200);
                for (const tid of trRes.items) tids.push(tid);
                if (trRes.truncated) {
                  historyTruncated = true;
                  historyLimitations.push(`RecognisedStateTransitioned lookup for state #${stateId} reached cap (200); additional transitions may exist.`);
                }
                if (tids.length > 0) transitionIdsByStateId.set(stateId, tids);
                const chRes = query.coreChallengeIdsForState(stateId, maxBlock, 100);
                for (const cid of chRes.items) coreChallengeIds.push(cid);
                if (chRes.truncated) {
                  historyTruncated = true;
                  historyLimitations.push(`ChallengeFiled lookup for state #${stateId} reached cap (100); additional core challenges may exist.`);
                }
              }
            }
            return {
              transitionIdsByStateId,
              coreChallengeIds,
              truncated: historyTruncated,
              limitations: historyLimitations,
            };
          },
          resolveDelegationMandates: async ({ creatorAuthorityId, allocatorAuthorityId, decisionRequestId }) => {
            if (pendingDecisionRead) {
              const readOutcome = await pendingDecisionRead.settled;
              if (decisionRequestId > 0n) {
                if (!readOutcome.ok) throw readOutcome.reason;
                const decisionsById = new Map<string, ImmutableDecisionRef>();
                for (let i = 0; i < pendingDecisionRead.orderedIds.length; i++) {
                  const entry = readOutcome.value[i]!;
                  if (entry.status === 'success') {
                    const dec = entry.result as { readonly requestId: bigint; readonly executionRequestId: bigint };
                    decisionsById.set(pendingDecisionRead.orderedIds[i]!, {
                      requestId: dec.requestId,
                      executionRequestId: dec.executionRequestId,
                    });
                  } else if (!readRejection(entry.error) && !isRevertError(entry.error)) {
                    throw entry.error;
                  }
                }
                approvedDecisionCheck = { boundDecisionReqId: decisionRequestId, decisionsById };
              } else {
                approvedDecisionCheck = { boundDecisionReqId: 0n, decisionsById: new Map() };
              }
            }
            const creatorTargetSelectors = [
              { target: options.sdk.deployment.addresses.requests, selectors: REQUEST_CREATED_SELECTORS },
            ];
            const allocatorTargetSelectors = decisionsAddress
              ? [
                  { target: options.sdk.deployment.addresses.requests, selectors: REQUEST_APPROVED_SELECTORS },
                  { target: decisionsAddress, selectors: DECISION_CHOOSE_SELECTORS },
                ]
              : [{ target: options.sdk.deployment.addresses.requests, selectors: REQUEST_APPROVED_SELECTORS }];
            const creatorMatch = findMandateForEvent('created', creatorAuthorityId, createdEvent, creatorTargetSelectors);
            const allocatorMatch = findMandateForEvent('approved', allocatorAuthorityId, approvedEvent, allocatorTargetSelectors);
            const delegationLimitations: string[] = [];
            if (creatorMatch.limitation) delegationLimitations.push(creatorMatch.limitation);
            if (allocatorMatch.limitation) delegationLimitations.push(allocatorMatch.limitation);
            return {
              creatorMandateId: creatorMatch.mandateId,
              allocatorMandateId: allocatorMatch.mandateId,
              truncated: creatorMatch.truncated || allocatorMatch.truncated,
              limitations: delegationLimitations,
            };
          },
          extraLimitations,
        },
      });
    } catch (error) {
      if (!(error instanceof ExplainTargetNotFoundError)) throw error;
      reply.code(404);
      return { error: 'request_not_found' };
    } finally {
      if (pendingDecisionRead) await pendingDecisionRead.settled;
    }
  }));

  app.get<{ Params: { id: string } }>('/v1/recognitions/:id/impact', {
    schema: positiveIdParamsSchema,
  }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, async signal => {
    const rootStateId = BigInt(request.params.id);
    const asOf = await readSnapshot(async () => query.health(), signal);
    if (asOf.status !== 'synced' || asOf.indexedBlock === undefined || !asOf.indexedBlockHash) {
      return reply.code(503).send({
        error: 'index_not_synced',
        message: 'AvaQuery index is not synced; downstream impact analysis requires indexed chain blocks.',
      });
    }
    const indexedBlock = asOf.indexedBlock;
    const indexedBlockHash = asOf.indexedBlockHash;
    const maxBlock = BigInt(indexedBlock);
    const impactChunkSize = canBatchReads ? MULTICALL_CHUNK : 1;
    const impactChunkConcurrency = canBatchReads ? MULTICALL_CHUNK_CONCURRENCY : FALLBACK_CONCURRENCY;

    try {
      return await readAtIndexedSnapshot(indexedBlock, indexedBlockHash, async point => {
        const a = options.sdk.deployment.addresses;
        type StateT = Awaited<ReturnType<typeof coreContracts.kernel.read.getRecognisedState>>;
        type ObjectT = Awaited<ReturnType<typeof coreContracts.kernel.read.getGovernedObject>>;
        type EvidenceRefT = Awaited<ReturnType<typeof coreContracts.evidence.read.getEvidenceReference>>;
        type RequestT = Awaited<ReturnType<typeof coreContracts.requests.read.getRequest>>;
        type WitnessT = Awaited<ReturnType<typeof coreContracts.requests.read.getSupportWitness>>[number];

        const wave1 = await readContractsCanonicalSettled(options.client, [
          { address: a.kernel, abi: kernelAbi, functionName: 'getRecognisedState', args: [rootStateId] },
          { address: a.kernel, abi: kernelAbi, functionName: 'DEPENDENCIES' },
          { address: a.kernel, abi: kernelAbi, functionName: 'CORRECTIONS' },
        ], point, options.sdk.batchOptions);
        const rootEntry = wave1[0]!;
        let rootState: StateT;
        if (rootEntry.status === 'success') {
          rootState = rootEntry.result as StateT;
        } else if (readRejection(rootEntry.error)) {
          throw new ExplainTargetNotFoundError('recognition', rootStateId);
        } else if (isRevertError(rootEntry.error)) {
          try {
            rootState = await coreContracts.kernel.read.getRecognisedState([rootStateId], point);
          } catch (directError) {
            if (readRejection(directError)) {
              throw new ExplainTargetNotFoundError('recognition', rootStateId);
            }
            throw directError;
          }
        } else {
          throw rootEntry.error;
        }
        const dependenciesAddress = unwrapCanonicalResult<Address>(wave1[1]!);
        const correctionsAddress = unwrapCanonicalResult<Address>(wave1[2]!);

        let truncated = false;
        const limitations: string[] = [];

        const rootCoreChallengesRes = query.coreChallengeIdsForState(rootStateId, maxBlock, 100);
        const rootCoreChallengeIds = rootCoreChallengesRes.items;
        if (rootCoreChallengesRes.truncated) {
          truncated = true;
          limitations.push(`ChallengeFiled lookup for root state #${rootStateId} reached cap (100); additional core challenges may exist.`);
        }

        const formedMeta = query.recognisedStateFormedMeta(rootStateId, maxBlock);
        const fromBlock = formedMeta?.blockNumber;
        if (!formedMeta && asOf.startBlock !== undefined && BigInt(asOf.startBlock) > 0n) {
          truncated = true;
          limitations.push(
            `Root state formation event predates configured startBlock (${asOf.startBlock}); earlier downstream dependents or requests may be missing from the index.`,
          );
        }

        limitations.push(
          `Downstream discovery scans indexed AvaQuery events up to canonical block ${maxBlock}; historical descendants and completed effects are never mutated.`,
        );
        limitations.push(
          'Events whose Solidity ABI omits workflowKey are not globally filtered by workflowKey; impact discovery scopes by appId and canonical on-chain dependency links.',
        );

        // Synchronous SQLite discovery windows for candidate downstream objects and requests.
        const objWindow = query.governedObjectIdsInWindow(rootState.appId, {
          fromBlock,
          toBlock: maxBlock,
          limit: IMPACT_SCAN_LIMIT,
        });
        const candidateObjectSet = new Set<bigint>();
        for (const objId of objWindow.items) {
          if (objId > rootState.governedObjectId) candidateObjectSet.add(objId);
        }
        const candidateObjectIds = [...candidateObjectSet];

        const reqWindow = query.requestCreatedSummariesInWindow(rootState.appId, {
          fromBlock,
          toBlock: maxBlock,
          limit: IMPACT_SCAN_LIMIT,
          includeSupport: true,
        });
        const seenReqIds = new Set<bigint>();
        const candidateRequests = reqWindow.items.filter(({ requestId }) => {
          if (seenReqIds.has(requestId)) return false;
          seenReqIds.add(requestId);
          return true;
        });

        interface DiscoveredDownstreamEntry {
          readonly depth: number;
          readonly stateId: bigint | null;
          readonly governedObjectId: bigint;
          readonly parentStateId: bigint;
          readonly pinnedSourceTransitionId: bigint;
        }

        // Walk the dependency graph before loading records for affected requests.
        const discoverDownstreamGraph = async () => {
          const downstreamLimitations: string[] = [];
          let downstreamTruncated = false;
          if (objWindow.truncated) {
            downstreamTruncated = true;
            downstreamLimitations.push(`GovernedObjectRegistered scan reached cap (${IMPACT_SCAN_LIMIT} events); additional downstream objects may exist.`);
          }
          const reverseAdj = new Map<bigint, { readonly objectId: bigint; readonly pinnedSourceTransitionId: bigint }[]>();
          const depLists = await mapChunksBounded(candidateObjectIds, impactChunkSize, impactChunkConcurrency, chunk =>
            readContractsCanonical(options.client, chunk.map(objectId => ({
              address: dependenciesAddress, abi: explainDependenciesAbi, functionName: 'getDependencies', args: [objectId],
            })), point, options.sdk.batchOptions) as Promise<(readonly { readonly recognisedStateId: bigint; readonly transitionId: bigint }[])[]>);
          for (let i = 0; i < candidateObjectIds.length; i++) {
            const objId = candidateObjectIds[i]!;
            for (const dep of depLists[i] ?? []) {
              if (dep.recognisedStateId <= 0n) continue;
              let bucket = reverseAdj.get(dep.recognisedStateId);
              if (!bucket) { bucket = []; reverseAdj.set(dep.recognisedStateId, bucket); }
              bucket.push({ objectId: objId, pinnedSourceTransitionId: dep.transitionId });
            }
          }

          const discoveredDownstream: DiscoveredDownstreamEntry[] = [];
          const affectedStateIds = new Set<bigint>([rootStateId]);
          const formedStatesCache = new Map<bigint, readonly bigint[]>();
          const truncatedFormedObjects = new Set<bigint>();
          const getFormedStateIds = (objectId: bigint): readonly bigint[] => {
            let cached = formedStatesCache.get(objectId);
            if (cached === undefined) {
              const res = query.recognisedStateIdsFormedForObject(objectId, maxBlock, 16);
              cached = res.items;
              formedStatesCache.set(objectId, cached);
              if (res.truncated && !truncatedFormedObjects.has(objectId)) {
                truncatedFormedObjects.add(objectId);
                downstreamTruncated = true;
                downstreamLimitations.push(`RecognisedStateFormed lookup for governed object #${objectId} reached cap (16); additional states may exist.`);
              }
            }
            return cached;
          };

          let frontier: bigint[] = [rootStateId];
          const visitedEdges = new Set<string>();
          let depthTruncated = false;
          let nodeTruncated = false;
          for (let depth = 1; depth <= MAX_EXPLAIN_DEPENDENCY_DEPTH && frontier.length > 0 && !nodeTruncated; depth++) {
            const nextFrontier: bigint[] = [];
            for (const parentStateId of frontier) {
              for (const child of reverseAdj.get(parentStateId) ?? []) {
                const edgeKey = `${parentStateId}:${child.objectId}:${child.pinnedSourceTransitionId}`;
                if (visitedEdges.has(edgeKey)) continue;
                visitedEdges.add(edgeKey);
                const formedStateIds = getFormedStateIds(child.objectId);
                if (formedStateIds.length === 0) {
                  if (discoveredDownstream.length >= MAX_IMPACT_DOWNSTREAM_NODES) {
                    nodeTruncated = true;
                    break;
                  }
                  discoveredDownstream.push({
                    depth,
                    stateId: null,
                    governedObjectId: child.objectId,
                    parentStateId,
                    pinnedSourceTransitionId: child.pinnedSourceTransitionId,
                  });
                } else {
                  for (const childStateId of formedStateIds) {
                    if (discoveredDownstream.length >= MAX_IMPACT_DOWNSTREAM_NODES) {
                      nodeTruncated = true;
                      break;
                    }
                    discoveredDownstream.push({
                      depth,
                      stateId: childStateId,
                      governedObjectId: child.objectId,
                      parentStateId,
                      pinnedSourceTransitionId: child.pinnedSourceTransitionId,
                    });
                    if (!affectedStateIds.has(childStateId)) {
                      affectedStateIds.add(childStateId);
                      nextFrontier.push(childStateId);
                    }
                  }
                }
                if (nodeTruncated) break;
              }
              if (nodeTruncated) break;
            }
            if (!nodeTruncated && depth === MAX_EXPLAIN_DEPENDENCY_DEPTH && nextFrontier.some(sid => (reverseAdj.get(sid)?.length ?? 0) > 0)) {
              depthTruncated = true;
            }
            frontier = nextFrontier;
          }
          if (nodeTruncated) {
            downstreamTruncated = true;
            downstreamLimitations.push(`Downstream dependency traversal reached node cap (${MAX_IMPACT_DOWNSTREAM_NODES} entries); additional dependents may exist.`);
          }
          if (depthTruncated) {
            downstreamTruncated = true;
            downstreamLimitations.push(`Downstream dependency BFS reached maximum depth (${MAX_EXPLAIN_DEPENDENCY_DEPTH}); deeper dependents may exist.`);
          }

          return {
            discoveredDownstream,
            affectedStateIds,
            truncated: downstreamTruncated,
            limitations: downstreamLimitations,
          };
        };

        // Batch the state, object and dependency checks for the discovered graph.
        const hydrateDownstreamStates = async (discoveredDownstream: readonly DiscoveredDownstreamEntry[]) => {
          const downStateIds = new Set<bigint>();
          const statelessObjIds = new Set<bigint>();
          const downObjIds = new Set<bigint>();
          for (const d of discoveredDownstream) {
            downObjIds.add(d.governedObjectId);
            if (d.stateId !== null) downStateIds.add(d.stateId);
            else statelessObjIds.add(d.governedObjectId);
          }

          const hydrationCalls: CanonicalReadCall[] = [];
          for (const sid of downStateIds) {
            hydrationCalls.push({ address: a.kernel, abi: kernelAbi, functionName: 'getRecognisedState', args: [sid] });
          }
          const statelessStart = hydrationCalls.length;
          for (const oid of statelessObjIds) {
            hydrationCalls.push({ address: a.kernel, abi: kernelAbi, functionName: 'getGovernedObject', args: [oid] });
          }
          const depBatchStart = hydrationCalls.length;
          const uniqueDownstreamObjectIds = [...downObjIds];
          const depSlices: bigint[][] = [];
          for (let offset = 0; offset < uniqueDownstreamObjectIds.length; offset += MULTICALL_CHUNK) {
            const slice = uniqueDownstreamObjectIds.slice(offset, offset + MULTICALL_CHUNK);
            depSlices.push(slice);
            hydrationCalls.push({
              address: dependenciesAddress,
              abi: explainDependenciesAbi,
              functionName: 'dependenciesCurrentBatch',
              args: [slice],
            });
          }

          const hydrationResults = await mapChunksBounded(hydrationCalls, impactChunkSize, impactChunkConcurrency, chunk =>
            readContractsCanonical(options.client, chunk, point, options.sdk.batchOptions));

          const stateMap = new Map<bigint, StateT>();
          let resIdx = 0;
          for (const sid of downStateIds) stateMap.set(sid, hydrationResults[resIdx++] as StateT);
          const objectMap = new Map<bigint, ObjectT>();
          resIdx = statelessStart;
          for (const oid of statelessObjIds) objectMap.set(oid, hydrationResults[resIdx++] as ObjectT);
          const depCurrentMap = new Map<bigint, boolean>();
          for (let c = 0; c < depSlices.length; c++) {
            const slice = depSlices[c]!;
            const flags = hydrationResults[depBatchStart + c] as readonly boolean[];
            for (let i = 0; i < slice.length; i++) depCurrentMap.set(slice[i]!, Boolean(flags[i]));
          }

          // Count each downstream state once when several dependency paths reach it.
          const uniqueDownstreamCurrency = new Map<string, boolean>();
          let invalidatedDownstreamStateCount = 0;
          const downstreamStates: DownstreamDependentStateWire[] = discoveredDownstream.map(item => {
            const liveDependenciesCurrent = depCurrentMap.get(item.governedObjectId) ?? false;
            const dedupKey = item.stateId !== null ? `s:${item.stateId}` : `o:${item.governedObjectId}`;
            const prevCurr = uniqueDownstreamCurrency.get(dedupKey);
            if (prevCurr === undefined) {
              uniqueDownstreamCurrency.set(dedupKey, liveDependenciesCurrent);
              if (!liveDependenciesCurrent) invalidatedDownstreamStateCount += 1;
            } else if (prevCurr && !liveDependenciesCurrent) {
              uniqueDownstreamCurrency.set(dedupKey, false);
              invalidatedDownstreamStateCount += 1;
            }
            const st = item.stateId !== null ? stateMap.get(item.stateId)! : undefined;
            const src = st ?? objectMap.get(item.governedObjectId)!;
            return {
              depth: item.depth,
              stateId: st ? st.id.toString() : null,
              governedObjectId: (st ? st.governedObjectId : src.id).toString(),
              appId: src.appId,
              workflowKey: src.workflowKey,
              packageId: src.packageId.toString(),
              stage: st ? Number(st.stage) : null,
              status: st ? Number(st.status) : null,
              lastTransitionId: st ? st.lastTransitionId.toString() : null,
              parentStateId: item.parentStateId.toString(),
              pinnedSourceTransitionId: item.pinnedSourceTransitionId.toString(),
              liveDependenciesCurrent,
              historicalPreserved: true as const,
            };
          });

          return {
            downstreamStates,
            downstreamStateCount: uniqueDownstreamCurrency.size,
            invalidatedDownstreamStateCount,
          };
        };

        // Exact requests only reference their primary state. Scoped requests can name additional witnesses.
        const fetchRequestWitnesses = async () => {
          const calls: CanonicalReadCall[] = [];
          const lookups: { requestId: bigint; mode: number; witness: number }[] = [];
          for (const { requestId, exactCommitment } of candidateRequests) {
            if (exactCommitment === true) continue;
            const call = { address: a.requests, abi: requestsAbi, args: [requestId] };
            const mode = exactCommitment === undefined
              ? calls.push({ ...call, functionName: 'scopedSupportByRequest' }) - 1
              : -1;
            const witness = calls.push({ ...call, functionName: 'getSupportWitness' }) - 1;
            lookups.push({ requestId, mode, witness });
          }
          const results = await mapChunksBounded(calls, impactChunkSize, impactChunkConcurrency,
            slice => readContractsCanonical(options.client, slice, point, options.sdk.batchOptions));
          const witnessesByRequest = new Map<bigint, readonly WitnessT[]>();
          for (const { requestId, mode, witness } of lookups) {
            if (mode === -1 || results[mode]) witnessesByRequest.set(requestId, results[witness] as readonly WitnessT[]);
          }
          return witnessesByRequest;
        };

        type MatchedRequest = {
          readonly requestId: bigint;
          readonly matchedVia: 'primary' | 'witness' | 'both';
          readonly matchedStateIds: readonly string[];
        };
        const hydrateMatchedRequests = async (matchedRequests: readonly MatchedRequest[]) => {
          const downstreamRequests: DownstreamAffectedRequestWire[] = [];
          let completedEffectCount = 0;
          let openRequestCount = 0;
          if (matchedRequests.length === 0) {
            return { downstreamRequests, completedEffectCount, openRequestCount };
          }

          const records = await mapChunksBounded(matchedRequests, impactChunkSize, impactChunkConcurrency, slice =>
            readContractsCanonical(options.client, slice.map(m => ({
              address: a.requests, abi: requestsAbi, functionName: 'getRequest', args: [m.requestId],
            })), point, options.sdk.batchOptions) as Promise<RequestT[]>);

          const isOpen = (rec: RequestT) => !rec.cancelled && !rec.consumed && !rec.completed;
          const openRequestIds = matchedRequests.filter((_, i) => isOpen(records[i]!)).map(m => m.requestId);
          const openSupportSettled = await mapChunksBounded(openRequestIds, impactChunkSize, impactChunkConcurrency, chunk =>
            readContractsCanonicalSettled(options.client, chunk.map(requestId => ({
              address: a.requests, abi: requestsAbi, functionName: 'validateCurrentSupport', args: [requestId],
            })), point, options.sdk.batchOptions));
          const openSupports = await resolveSettledSupports(openRequestIds, openSupportSettled, point);

          for (let i = 0; i < matchedRequests.length; i++) {
            const match = matchedRequests[i]!;
            const rec = records[i]!;
            if (rec.completed) completedEffectCount += 1;
            const liveSupport = isOpen(rec) ? openSupports[openRequestCount++] : undefined;
            downstreamRequests.push({
              requestId: rec.id.toString(),
              appId: rec.appId,
              workflowKey: rec.workflowKey,
              packageId: rec.packageId.toString(),
              recognisedStateId: rec.input.recognisedStateId.toString(),
              matchedVia: match.matchedVia,
              matchedStateIds: match.matchedStateIds,
              approved: rec.allocator.toLowerCase() !== zeroAddress,
              cancelled: Boolean(rec.cancelled),
              consumed: Boolean(rec.consumed),
              completed: Boolean(rec.completed),
              effectHash: rec.effectHash,
              liveSupportCurrent: liveSupport ? liveSupport.usable : null,
              ...(liveSupport && !liveSupport.usable && liveSupport.reason ? { supportRejectionCode: liveSupport.reason } : {}),
            });
          }

          return { downstreamRequests, completedEffectCount, openRequestCount };
        };

        // Wait for root and downstream reads to settle. Report any root error first.
        const root = readPair(
          rootState.evidenceReceiptId > 0n
            ? readContractsCanonical(options.client, [
                { address: a.evidence, abi: evidenceAbi, functionName: 'getEvidenceReference', args: [rootState.evidenceReceiptId] },
                { address: a.evidence, abi: evidenceAbi, functionName: 'isEvidenceAvailableForPackage', args: [rootState.evidenceReceiptId, rootState.packageId] },
              ], point, options.sdk.batchOptions)
            : Promise.resolve([null, false]),
          readChallengesAndCorrectionsAtPoint(
            options.client, options.sdk, correctionsAddress, { coreChallengeIds: rootCoreChallengeIds }, point,
          ),
        );
        let rootFailure: { error: unknown } | undefined;
        root.catch(error => { rootFailure = { error }; });

        const readDownstream = async () => {
          const [graph, witnesses] = await readPair(discoverDownstreamGraph(), fetchRequestWitnesses());
          if (rootFailure) throw rootFailure.error;
          if (graph.truncated) truncated = true;
          limitations.push(...graph.limitations);
          if (reqWindow.truncated) {
            truncated = true;
            limitations.push(`RequestCreated scan reached cap (${IMPACT_SCAN_LIMIT} events); additional downstream requests may exist.`);
          }

          const matches: MatchedRequest[] = [];
          for (const { requestId, recognisedStateId } of candidateRequests) {
            const primary = graph.affectedStateIds.has(recognisedStateId);
            let matched: Set<bigint> | undefined;
            for (const witness of witnesses.get(requestId) ?? []) {
              if (graph.affectedStateIds.has(witness.recognisedStateId)) {
                (matched ??= new Set()).add(witness.recognisedStateId);
              }
            }
            if (!primary && !matched) continue;
            if (primary) matched?.add(recognisedStateId);
            matches.push({
              requestId,
              matchedVia: matched ? (primary ? 'both' : 'witness') : 'primary',
              matchedStateIds: matched
                ? [...matched].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0)).map(String)
                : [recognisedStateId.toString()],
            });
          }
          return readPair(hydrateDownstreamStates(graph.discoveredDownstream), hydrateMatchedRequests(matches));
        };
        const [[rootEvidenceBatch, rootCorrections], [states, requests]] = await readPair(root, readDownstream());
        const rootEvidenceRef = rootEvidenceBatch[0] as EvidenceRefT | null;
        const rootEvidenceAvailable = Boolean(rootEvidenceBatch[1]);
        const { downstreamStates, downstreamStateCount, invalidatedDownstreamStateCount } = states;
        const { downstreamRequests, completedEffectCount, openRequestCount } = requests;

        const report: CorrectionImpactReport = {
          readBlock: {
            blockNumber: indexedBlock,
            blockHash: indexedBlockHash,
          },
          rootState: {
            stateId: rootState.id.toString(),
            governedObjectId: rootState.governedObjectId.toString(),
            appId: rootState.appId,
            workflowKey: rootState.workflowKey,
            packageId: rootState.packageId.toString(),
            stage: Number(rootState.stage),
            status: Number(rootState.status),
            lastTransitionId: rootState.lastTransitionId.toString(),
            evidenceReceiptId: rootState.evidenceReceiptId.toString(),
            evidenceCommitment: rootEvidenceRef ? rootEvidenceRef.commitment : zeroHash,
            evidenceStatus: rootEvidenceRef ? Number(rootEvidenceRef.status) : 0,
            evidenceAvailableForPackage: rootEvidenceAvailable,
          },
          corrections: rootCorrections,
          downstreamStates,
          downstreamRequests,
          summary: {
            downstreamStateCount,
            invalidatedDownstreamStateCount,
            downstreamRequestCount: downstreamRequests.length,
            completedEffectCount,
            openRequestCount,
          },
          truncated,
          limitations,
        };
        return report;
      });
    } catch (error) {
      if (error instanceof ExplainTargetNotFoundError) return reply.code(404).send({ error: 'recognition_not_found' });
      throw error;
    }
  }));
  function relayWork<T>(
    request: FastifyRequest,
    reply: FastifyReply,
    operation: (relay: AvaTransactions, signal: AbortSignal) => Promise<T>,
  ) {
    if (!transactions) return reply.code(403).send({ error: 'relay_disabled_read_only' });
    return requestWork(request, reply, signal => operation(transactions, signal));
  }
  app.post<{ Body: { key: string; serializedTransaction: Hex } }>('/v1/transactions', { schema: { body: {
    type: 'object', required: ['key', 'serializedTransaction'], additionalProperties: false, properties: {
      key: txKeySchema,
      serializedTransaction: rawTxSchema,
    },
  } } }, async (request, reply) => relayWork(request, reply, (relay, signal) =>
    relay.submit(request.body.key, request.body.serializedTransaction, { signal })));
  app.post<{ Params: { key: string }; Body: { serializedTransaction: Hex } }>('/v1/transactions/:key/recover', {
    schema: keyedRawTxSchema,
  }, async (request, reply) => relayWork(request, reply, (relay, signal) =>
    relay.recover(request.params.key, request.body.serializedTransaction, { signal })));
  app.post<{ Params: { key: string }; Body: { serializedTransaction: Hex } }>('/v1/transactions/:key/replace', {
    schema: keyedRawTxSchema,
  }, async (request, reply) => relayWork(request, reply, (relay, signal) =>
    relay.replace(request.params.key, request.body.serializedTransaction, { signal })));
  app.get<{ Params: { key: string } }>('/v1/transactions/:key', { schema: txKeyParamsSchema },
    async (request, reply) => relayWork(request, reply, async (relay, signal) => {
      const transaction = await relay.get(request.params.key, { signal });
      return transaction ?? reply.code(404).send({ error: 'transaction_not_found' });
    }));
  if (offchainStore) {
    const store = offchainStore;
    app.post<{ Body: { receipt: string | SignedOffchainReceipt | Record<string, unknown>; allowCounterfactualErc6492?: boolean } }>(
      '/v1/offchain/receipts',
      { schema: { body: {
        type: 'object', required: ['receipt'], additionalProperties: false,
        properties: {
          receipt: { anyOf: [{ type: 'string', minLength: 2, maxLength: 100_000 }, { type: 'object' }] },
          allowCounterfactualErc6492: { type: 'boolean' },
        },
      } } },
      async (request, reply) => admittedQuery(request, reply, recordQueryWork, async () => {
        const stored = await store.submit(request.body.receipt, {
          allowCounterfactualErc6492: request.body.allowCounterfactualErc6492,
        });
        // Reconcile against any already-indexed materialization or revocation events for this digest.
        const matching = query.eventsByReceiptDigest('offchainAnchor', stored.digest);
        if (matching.length === 0) return stored;
        store.reconcileEvents(matching, { fullReset: false });
        return store.get(stored.digest) ?? stored;
      }),
    );
    app.get<{ Querystring: { appId?: Hex; workflowKey?: Hex; status?: string; after?: string; limit?: number } }>(
      '/v1/offchain/receipts',
      { schema: offchainListQuerySchema(['signed', 'batched', 'anchored', 'materialized', 'revoked']) },
      async (request, reply) => admittedSnapshot(request, reply, async () =>
        ({ asOf: query.health(), ...store.listPage(request.query) })),
    );
    app.get<{ Params: { digest: Hex } }>(
      '/v1/offchain/receipts/:digest',
      { schema: { params: { type: 'object', required: ['digest'], properties: { digest: bytes32Schema } } } },
      async (request, reply) => admittedSnapshot(request, reply, async () => {
        const receipt = store.get(request.params.digest);
        return receipt ?? reply.code(404).send({ error: 'offchain_receipt_not_found' });
      }),
    );
    app.get<{ Querystring: { appId?: Hex; workflowKey?: Hex; status?: 'prepared' | 'anchored'; after?: string; limit?: number } }>(
      '/v1/offchain/batches',
      { schema: offchainListQuerySchema(['prepared', 'anchored']) },
      async (request, reply) => admittedSnapshot(request, reply, async () =>
        ({ asOf: query.health(), ...store.listBatchesPage(request.query) })),
    );
    app.get<{ Params: { batchId: string } }>(
      '/v1/offchain/batches/:batchId',
      { schema: batchIdParamsSchema },
      async (request, reply) => admittedSnapshot(request, reply, async () => {
        const batch = store.getBatch(request.params.batchId);
        return batch ?? reply.code(404).send({ error: 'offchain_batch_not_found' });
      }),
    );
    app.post<{ Body: { appId: Hex; workflowKey: Hex; packageId: string; roleKey: Hex; authorityId: Hex;
      batchURI?: string; maxReceipts?: number } }>(
      '/v1/offchain/batches/prepare',
      { schema: { body: {
        type: 'object', required: ['appId', 'workflowKey', 'packageId', 'roleKey', 'authorityId'],
        additionalProperties: false,
        properties: {
          appId: bytes32Schema,
          workflowKey: bytes32Schema,
          packageId: positiveDecimal,
          roleKey: bytes32Schema,
          authorityId: bytes32Schema,
          batchURI: { type: 'string', minLength: 1, maxLength: 2048 },
          maxReceipts: { type: 'integer', minimum: 1, maximum: 1000 },
        },
      } } },
      async (request, reply) => admittedQuery(request, reply, recordQueryWork, async () =>
        store.prepareBatch({
          appId: request.body.appId,
          workflowKey: request.body.workflowKey,
          packageId: BigInt(request.body.packageId),
          roleKey: request.body.roleKey,
          authorityId: request.body.authorityId,
          batchURI: request.body.batchURI,
          maxReceipts: request.body.maxReceipts,
        })),
    );
    app.post<{ Params: { batchId: string } }>(
      '/v1/offchain/batches/:batchId/release',
      { schema: batchIdParamsSchema },
      async (request, reply) => admittedQuery(request, reply, recordQueryWork, async () =>
        store.releasePreparedBatch(request.params.batchId)),
    );
    app.get<{ Querystring: { appId: Hex; workflowKey?: Hex; limit?: number } }>(
      '/v1/projections/unified',
      { schema: { querystring: {
        type: 'object', required: ['appId'], additionalProperties: false,
        properties: {
          appId: bytes32Schema,
          workflowKey: bytes32Schema,
          limit: limitSchema,
        },
      } } },
      async (request, reply) => admittedSnapshot(request, reply, async () => {
        const limit = request.query.limit ?? 50;
        const scope = { appId: request.query.appId, workflowKey: request.query.workflowKey };
        // Reserve half the response limit for receipts and fill remaining capacity from either source.
        const halfOffchain = Math.ceil(limit / 2);
        const offchainFirst = store.listPage({ ...scope, limit: halfOffchain });
        const offchainItems = offchainFirst.items;
        const chainLimit = limit - offchainItems.length;
        const chainItems = chainLimit > 0 ? query.events({ ...scope, limit: chainLimit }).items : [];
        const remaining = limit - offchainItems.length - chainItems.length;
        if (remaining > 0 && offchainItems.length === halfOffchain && offchainFirst.nextCursor) {
          offchainItems.push(...store.listPage({ ...scope, after: offchainFirst.nextCursor, limit: remaining }).items);
        }
        const items: unknown[] = [];
        for (const item of offchainItems) {
          let delegation: { mandateId: string; verifyingContract: Address; kind: number } | undefined;
          try {
            const decoded = decodeDelegatedL1Signature(item.signed.signature)
              ?? decodeHierarchicalL1SignatureEnvelope(item.signed.signature);
            if (decoded) {
              delegation = {
                mandateId: decoded.mandateId.toString(),
                verifyingContract: decoded.verifyingContract,
                kind: decoded.kind,
              };
            }
          } catch {
            // Omit delegation metadata when the ERC-1271 envelope cannot be decoded.
          }
          items.push({
            substrate: item.substrate,
            kind: 'offchain-receipt' as const,
            digest: item.digest,
            appId: item.appId,
            workflowKey: item.workflowKey,
            timestamp: item.issuedAt,
            ...(delegation ? { delegation } : {}),
            record: item,
          });
        }
        for (const event of chainItems) {
          items.push({
            substrate: 'onchain' as const,
            kind: 'chain-event' as const,
            source: event.source,
            event: event.event,
            blockNumber: event.blockNumber,
            logIndex: event.logIndex,
            transactionHash: event.transactionHash,
            record: event,
          });
        }
        return { asOf: query.health(), items };
      }),
    );
  }
  if (options.extensions?.addresses.delegation) {
    const ext = options.extensions;
    app.get<{ Params: { id: string } }>('/v1/delegation/mandates/:id', {
      schema: positiveIdParamsSchema,
    }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, async signal => {
      const id = BigInt(request.params.id);
      const { asOf, events } = await readSnapshot(async () => ({
        asOf: query.health(),
        events: query.events({
          source: 'delegation',
          arg: { name: 'mandateId', value: request.params.id },
          limit: 100,
          order: 'asc',
        }).items,
      }), signal);
      const delegationAddress = ext.addresses.delegation!;
      const delegationAbi = avaExtensionAbis.delegation;
      let principalHint: Address | undefined;
      for (const ev of events) {
        if (ev.event !== 'MandateGranted' && ev.event !== 'DelegatedActionExecuted') continue;
        const candidate = ev.args.principalAccount;
        if (typeof candidate === 'string' && isAddress(candidate) && candidate.toLowerCase() !== zeroAddress) {
          principalHint = candidate as Address;
          break;
        }
      }
      const readAtPoint = async (point: CanonicalBlockPoint) => {
        const wave1Calls: CanonicalReadCall[] = [
          { address: delegationAddress, abi: delegationAbi, functionName: 'getMandate', args: [id] },
          { address: delegationAddress, abi: delegationAbi, functionName: 'isMandateActive', args: [id] },
        ];
        if (principalHint) {
          wave1Calls.push({ address: delegationAddress, abi: delegationAbi, functionName: 'principalEpoch', args: [principalHint] });
        }
        const wave1 = await readContractsCanonicalSettled(options.client, wave1Calls, point, options.sdk.batchOptions);
        let mandate: Awaited<ReturnType<AvaExtensions['mandate']>>;
        if (wave1[0]!.status === 'success') {
          mandate = wave1[0]!.result as Awaited<ReturnType<AvaExtensions['mandate']>>;
        } else if (!readRejection(wave1[0]!.error) && isRevertError(wave1[0]!.error)) {
          mandate = await ext.mandate(options.client, id, point);
        } else {
          throw wave1[0]!.error;
        }
        let active: boolean;
        if (wave1[1]!.status === 'success') {
          active = wave1[1]!.result as boolean;
        } else if (!readRejection(wave1[1]!.error) && isRevertError(wave1[1]!.error)) {
          active = await ext.isMandateActive(options.client, id, point);
        } else {
          throw wave1[1]!.error;
        }
        const epochRes = wave1[2];
        const currentPrincipalEpoch = principalHint
          && epochRes?.status === 'success'
          && mandate.principalAccount.toLowerCase() === principalHint.toLowerCase()
          ? (epochRes.result as bigint)
          : await ext.principalEpoch(options.client, mandate.principalAccount, point);
        return { mandate, active, currentPrincipalEpoch };
      };
      let loaded: { mandate: Awaited<ReturnType<AvaExtensions['mandate']>>; active: boolean; currentPrincipalEpoch: bigint };
      try {
        loaded = asOf.indexedBlock !== undefined && asOf.indexedBlockHash
          ? await readAtIndexedSnapshot(asOf.indexedBlock, asOf.indexedBlockHash, readAtPoint)
          : await withCanonicalSnapshot(options.client, snap => readAtPoint(snap.point));
      } catch (error) {
        if (readRejection(error)) return reply.code(404).send({ error: 'mandate_not_found' });
        throw error;
      }
      return { asOf, ...loaded, events };
    }));
    app.get<{ Querystring: { appId?: Hex; mandateId?: string; delegate?: Address; after?: string; limit?: number } }>(
      '/v1/delegation/executions',
      { schema: { querystring: {
        type: 'object', additionalProperties: false,
        not: { required: ['mandateId', 'delegate'] },
        properties: {
          appId: bytes32Schema,
          mandateId: positiveDecimal,
          delegate: addressSchema,
          after: afterSchema,
          limit: limitSchema,
        },
      } } },
      async (request, reply) => {
        let normalizedDelegate: Address | undefined;
        if (request.query.delegate !== undefined) {
          const rawDelegate = request.query.delegate;
          const hexBody = rawDelegate.slice(2);
          if (
            hexBody !== hexBody.toLowerCase()
            && hexBody !== hexBody.toUpperCase()
            && !isAddress(rawDelegate, { strict: true })
          ) {
            return reply.code(400).send({ error: 'invalid_request' });
          }
          normalizedDelegate = getAddress(rawDelegate);
        }
        const arg = request.query.mandateId !== undefined
          ? { name: 'mandateId', value: request.query.mandateId }
          : normalizedDelegate !== undefined
            ? { name: 'delegate', value: normalizedDelegate }
            : undefined;
        return admittedSnapshot(request, reply, async () => {
          const page = query.events({
            source: 'delegation',
            event: 'DelegatedActionExecuted',
            appId: request.query.appId,
            arg,
            after: request.query.after,
            limit: request.query.limit,
            order: 'desc',
          });
          return { asOf: query.health(), ...page };
        });
      },
    );
  }
  app.addHook('onClose', async () => {
    await Promise.all([queryWork.idle(), recordQueryWork.idle(), ...(transactions ? [transactions.drain()] : [])]);
    await syncing?.catch(() => {});
    closeStores();
  });
  return { app, sync, query, transactions, ...(offchainStore ? { offchainStore } : {}), mode, chainId: expectedChainId };
}
