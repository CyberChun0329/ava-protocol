import Fastify, { type FastifyInstance, type FastifyRequest, type FastifyReply } from 'fastify';
import { createHash, timingSafeEqual } from 'node:crypto';
import { mkdir } from 'node:fs/promises';
import { createServer } from 'node:http';
import { dirname } from 'node:path';
import { getAddress, isAddress, zeroAddress, type Abi, type Address, type Hex, type PublicClient } from 'viem';
import {
  AvaSdk, AvaExtensions, ExplainTargetNotFoundError, avaAbis, avaExtensionAbis,
  correctionsAbi, decodeDelegatedL1Signature, decodeHierarchicalL1SignatureEnvelope,
  executionAbi, hasDeployedContractCode, offchainAnchorAbi, readContractsCanonicalSettled,
  readRejection, resolveReadPoint, withCanonicalSnapshot,
  type CanonicalBlockPoint, type CanonicalReadCall, type SignedOffchainReceipt,
} from '@ava-protocol/sdk';
import { createBatchReaders, readRequestSupport, type CorrectionCaseItem } from './batch-readers.ts';
import {
  LOCAL_CHAIN_ID, NON_MAINNET_RELAY_CHAIN_IDS, isPlainObject, isReservedObjectKey, resolveChainPolicy, sameBlockHash, type ServiceChainPolicy,
} from './chain-policy.ts';
import { mapBounded, readPair } from './concurrency.ts';
import { registerExplainRoute } from './explain-route.ts';
import { registerImpactRoute } from './impact-route.ts';
import {
  AvaOffchainStore, OffchainReceiptConflictError, OffchainReceiptValidationError,
  type AnchorBatchMatch, type PreparedOffchainBatch, type StoredOffchainBatch, type StoredOffchainReceipt,
} from './offchain-store.ts';
import { AvaQuery, QueryCursorError, QueryFilterError, type QueryEvent } from './query.ts';
import type { ServiceRouteRuntime } from './route-runtime.ts';
import { directReadCall, resolveSettledRead } from './settled-read.ts';
import { assertValidDatabasePath, chmodDbFiles } from './sqlite.ts';
import { AvaTransactions, TransactionConflictError, TransactionValidationError } from './transactions.ts';
import { WorkQueue, WorkQueueFullError, WorkQueueCancelledError } from './work-queue.ts';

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
  /** Enable admission of signed off-chain receipts, batch preparation, and unified projections. Disabled by default. */
  enableOffchainReceipts?: boolean;
  /** Anchor extension address for receipt admission. Defaults to extensions.addresses.offchainAnchor. */
  offchainAnchorAddress?: Address;
  /** Receives unexpected internal and RPC errors. HTTP clients receive a generic 503 response. */
  onError?: (error: unknown, context: { method: string; url: string }) => void;
}

const LOCAL_HOST_RE = /^(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
const LOCAL_ORIGIN_RE = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
const ALLOWED_SEC_FETCH_SITES = new Set(['same-origin', 'same-site', 'none']);

const checkLocalBrowserRequest = (
  headers: FastifyRequest['headers'],
): 'local_host_required' | 'cross_origin_forbidden' | undefined => {
  if (typeof headers.host !== 'string' || !LOCAL_HOST_RE.test(headers.host)) {
    return 'local_host_required';
  }
  const origin = headers.origin;
  if (origin !== undefined && (typeof origin !== 'string' || !LOCAL_ORIGIN_RE.test(origin))) {
    return 'cross_origin_forbidden';
  }
  const secFetchSite = headers['sec-fetch-site'];
  if (secFetchSite !== undefined) {
    const raw = Array.isArray(secFetchSite)
      ? (secFetchSite.length === 1 ? secFetchSite[0] : undefined)
      : secFetchSite;
    if (typeof raw !== 'string' || !ALLOWED_SEC_FETCH_SITES.has(raw.trim().toLowerCase())) {
      return 'cross_origin_forbidden';
    }
  }
  return undefined;
};
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const decimal = { type: 'string', pattern: '^(0|[1-9][0-9]{0,18})$' } as const;
const positiveDecimal = { type: 'string', pattern: '^[1-9][0-9]{0,18}$' } as const;
const bytes32Schema = { type: 'string', pattern: '^0x[0-9a-fA-F]{64}$' } as const;
const addressSchema = { type: 'string', pattern: '^0x[0-9a-fA-F]{40}$' } as const;
const afterSchema = { type: 'string', minLength: 1, maxLength: 2000 } as const;
const limitSchema = { type: 'integer', minimum: 1, maximum: 100, default: 50 } as const;
const safeIdSchema = { type: 'string', pattern: '^[A-Za-z0-9._:-]{1,128}$', not: { enum: ['.', '..'] } } as const;
const txKeySchema = safeIdSchema;
const rawTxSchema = { type: 'string', pattern: '^0x[0-9a-fA-F]+$', maxLength: 262_146 } as const;
const listSchema = {
  type: 'object',
  additionalProperties: false,
  properties: { appId: bytes32Schema, after: afterSchema, limit: limitSchema },
};
const positiveIdParamsSchema = {
  params: { type: 'object', required: ['id'], properties: { id: positiveDecimal } },
};
const txKeyParams = { type: 'object', required: ['key'], properties: { key: txKeySchema } };
const txKeyParamsSchema = { params: txKeyParams };
const keyedRawTxSchema = {
  params: txKeyParams,
  body: {
    type: 'object',
    required: ['serializedTransaction'],
    additionalProperties: false,
    properties: { serializedTransaction: rawTxSchema },
  },
};
const batchIdParamsSchema = {
  params: { type: 'object', required: ['batchId'], properties: { batchId: safeIdSchema } },
};
const offchainListQuerySchema = (statuses: readonly string[]) => ({
  querystring: {
    type: 'object',
    additionalProperties: false,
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

const applySecurityHeaders = (reply: { header(name: string, value: string): unknown }): void => {
  reply.header('cache-control', 'no-store');
  reply.header('x-content-type-options', 'nosniff');
  reply.header('cross-origin-resource-policy', 'same-origin');
};

function* prependEvent(first: QueryEvent, rest: IterableIterator<QueryEvent>): IterableIterator<QueryEvent> {
  try {
    yield first;
    yield* rest;
  } finally {
    rest.return?.();
  }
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

/** Local HTTP service combining indexed chain queries, optional transaction relay, and optional off-chain receipt storage. */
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
  const recordQueryWork = new WorkQueue(
    recordQueryConcurrency,
    options.recordQueryQueueLimit ?? options.queryQueueLimit ?? 64,
  );
  const projections = new WorkQueue(projectionConcurrency, recordQueryConcurrency * projectionConcurrency);
  if (typeof options.token !== 'string' || !TOKEN_RE.test(options.token)) throw new Error('A random local bearer token is required');
  const readFreshness = options.readFreshness ?? 'sync';
  if (readFreshness !== 'sync' && readFreshness !== 'cached') {
    throw new Error('readFreshness must be sync or cached');
  }
  assertValidDatabasePath(options.databasePath);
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
    const verifyPromise = options.extensions
      ? options.extensions.verify(options.client, pinned)
      : options.sdk.verify(options.client, pinned);
    const anchorPromise = (options.enableOffchainReceipts === true && offchainAnchorAddress && !options.extensions?.addresses.offchainAnchor)
      ? (async () => {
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
        })()
      : Promise.resolve();
    const helpersPromise = readPair(
      options.sdk.corrections(options.client, pinned),
      options.sdk.execution(options.client, pinned),
    );
    const [verifyRes, anchorRes, helpersRes] = await Promise.allSettled([
      verifyPromise,
      anchorPromise,
      helpersPromise,
    ]);
    if (verifyRes.status === 'rejected') throw verifyRes.reason;
    if (anchorRes.status === 'rejected') throw anchorRes.reason;
    if (helpersRes.status === 'rejected') throw helpersRes.reason;
    const [corrections, execution] = helpersRes.value;
    return { corrections, execution };
  });
  if (options.databasePath !== ':memory:') {
    await mkdir(dirname(options.databasePath), { recursive: true, mode: 0o700 });
  }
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
  if (options.additionalSources !== undefined) {
    if (!isPlainObject(options.additionalSources)) {
      throw new Error('additionalSources must be a plain object');
    }
    for (const [name, entry] of Object.entries(options.additionalSources)) {
      if (isReservedObjectKey(name)) {
        throw new Error('Additional source cannot use a reserved property name');
      }
      if (Object.hasOwn(avaExtensionAbis, name)) {
        throw new Error('Additional source cannot replace a reserved optional AVA contract');
      }
      if (Object.hasOwn(sources, name)) {
        throw new Error('Additional source cannot replace a Core contract');
      }
      if (!isPlainObject(entry)) {
        throw new Error('additionalSources entries must be plain objects');
      }
      sources[name] = entry;
    }
  }

  let transactions: AvaTransactions | undefined;
  let query: AvaQuery | undefined;
  let offchainStore: AvaOffchainStore | undefined;
  let onQueryCommitted: ((health: ReturnType<AvaQuery['health']>, meta?: { readonly backfilled?: boolean }) => void) | undefined;
  let applyPostSubmitOffchainEvents: ((events: readonly QueryEvent[]) => void) | undefined;
  let markOffchainReconcileDirty: (() => void) | undefined;
  let closing = false;
  let storesClosed = false;
  const closeStores = () => {
    if (storesClosed) return;
    storesClosed = true;
    try { offchainStore?.close(); } finally {
      try { transactions?.close(); } finally {
        if (query) {
          query.checkpointWalTruncate();
          query.close();
        }
      }
    }
  };

  let app: FastifyInstance;
  let sync: () => ReturnType<AvaQuery['sync']>;
  let syncing: ReturnType<AvaQuery['sync']> | undefined;
  let liveQuery: AvaQuery;
  try {
    transactions = mode === 'relay'
      ? new AvaTransactions({
          client: options.client, databasePath: options.databasePath,
          allowedTargets: Object.values(sources).map(source => source.address), confirmations: options.confirmations,
          concurrency: options.transactionConcurrency, maxPending: options.transactionQueueLimit,
          allowSourceExpansion: options.allowSourceExpansion, chainId: expectedChainId, expectedGenesisHash, chainAnchorBlock,
          minReplacementBumpPercent: options.minReplacementBumpPercent,
        })
      : undefined;
    query = new AvaQuery({
      client: options.client, databasePath: options.databasePath, sources,
      confirmations: options.confirmations, startBlock: options.startBlock, syncBatchSize: options.syncBatchSize,
      logFetchMode: options.logFetchMode, allowSourceExpansion: options.allowSourceExpansion,
      expectedChainId, expectedGenesisHash, chainAnchorBlock, finalityTag,
      rpcMaxRetries: options.rpcMaxRetries, rpcRetryBaseDelayMs: options.rpcRetryBaseDelayMs,
      onCommitted: (health, meta) => onQueryCommitted?.(health, meta),
    });
    liveQuery = query;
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
    await chmodDbFiles(options.databasePath);
    app = Fastify({
      logger: false,
      bodyLimit: 150_000,
      requestTimeout: 30_000,
      keepAliveTimeout: 5_000,
      serverFactory: handler => createServer({
        headersTimeout: 10_000,
        requestTimeout: 30_000,
        keepAliveTimeout: 5_000,
        connectionsCheckingInterval: 5_000,
      }, handler),
      routerOptions: { maxParamLength: 128 },
      frameworkErrors(error, request, reply) {
        const res = reply as unknown as FastifyReply;
        applySecurityHeaders(res);
        const browserGuardError = checkLocalBrowserRequest(request.headers);
        if (browserGuardError) {
          res.code(403).send({ error: browserGuardError });
          return;
        }
        if (error instanceof Fastify.errorCodes.FST_ERR_BAD_URL
          || error instanceof Fastify.errorCodes.FST_ERR_MAX_PARAM_LENGTH) {
          res.code(400).send({ error: 'invalid_request' });
          return;
        }
        res.code(500).send({ error: 'internal_error' });
      },
    });
    app.addHook('onSend', (_request, reply, payload, done) => {
      applySecurityHeaders(reply);
      done(null, payload);
    });
    app.setReplySerializer(payload =>
      typeof payload === 'string' ? payload : JSON.stringify(payload, stringifyBigInt));
    const persistedCheckpoint = offchainStore?.getReconcileCheckpoint();
    let lastOffchainAnchorBlock: bigint | undefined = persistedCheckpoint?.block;
    let lastOffchainAnchorHash: Hex | undefined = persistedCheckpoint?.hash;
    let lastScannedBlock: bigint | undefined = persistedCheckpoint?.block;
    let lastScannedHash: Hex | undefined = persistedCheckpoint?.hash;
    let needsEmptyReset = true;
    let needsFullReset = false;
    const reconcileOffchainEvents = (
      health: ReturnType<AvaQuery['health']>,
      isFinal = false,
      forceFullReset = false,
    ): void => {
      if (!offchainStore) return;
      if (forceFullReset) {
        needsFullReset = true;
        needsEmptyReset = true;
      }
      const currentBlock = health.indexedBlock !== undefined ? BigInt(health.indexedBlock) : undefined;
      if (currentBlock === undefined || !health.indexedBlockHash) {
        if (!needsEmptyReset) return;
        try {
          offchainStore.reconcileEvents([], { fullReset: true, checkpoint: null });
        } catch (error) {
          if (needsFullReset) markOffchainReconcileDirty?.();
          throw error;
        }
        lastOffchainAnchorBlock = undefined;
        lastOffchainAnchorHash = undefined;
        lastScannedBlock = undefined;
        lastScannedHash = undefined;
        needsEmptyReset = false;
        needsFullReset = false;
        return;
      }
      if (!forceFullReset && !needsFullReset
        && currentBlock === lastOffchainAnchorBlock
        && sameBlockHash(lastOffchainAnchorHash, health.indexedBlockHash)) return;
      const canonicalParentIntact = !forceFullReset
        && !needsFullReset
        && lastOffchainAnchorBlock !== undefined
        && lastOffchainAnchorHash !== undefined
        && currentBlock > lastOffchainAnchorBlock
        && liveQuery.hasCanonicalBlock(lastOffchainAnchorBlock, lastOffchainAnchorHash);
      const nextCheckpoint = { block: currentBlock, hash: health.indexedBlockHash };
      const store = offchainStore;
      const withSourceEvents = <T>(
        fromBlock: bigint | undefined,
        run: (iter: ReturnType<AvaQuery['iterateSourceEvents']>) => T,
      ): T => {
        const iter = liveQuery.iterateSourceEvents('offchainAnchor', fromBlock);
        let threw = false;
        try {
          return run(iter);
        } catch (error) {
          threw = true;
          throw error;
        } finally {
          if (threw) {
            try { iter.return?.(); } catch { /* preserve original error per ES IteratorClose */ }
          } else {
            iter.return?.();
          }
        }
      };
      if (canonicalParentIntact) {
        const scannedCursorIntact = lastScannedBlock !== undefined
          && lastScannedHash !== undefined
          && lastScannedBlock >= lastOffchainAnchorBlock!
          && currentBlock >= lastScannedBlock
          && liveQuery.hasCanonicalBlock(lastScannedBlock, lastScannedHash);
        if (scannedCursorIntact && currentBlock === lastScannedBlock) {
          if (!isFinal) return;
          store.reconcileEvents([], { fullReset: false, checkpoint: nextCheckpoint });
        } else {
          const fromBlock = (scannedCursorIntact ? lastScannedBlock! : lastOffchainAnchorBlock!) + 1n;
          const empty = withSourceEvents(fromBlock, iter => {
            if (!isFinal) {
              const first = iter.next();
              if (first.done) {
                lastScannedBlock = currentBlock;
                lastScannedHash = health.indexedBlockHash;
                return true;
              }
              store.reconcileEvents(prependEvent(first.value, iter), { fullReset: false, checkpoint: nextCheckpoint });
            } else {
              store.reconcileEvents(iter, { fullReset: false, checkpoint: nextCheckpoint });
            }
            return false;
          });
          if (empty) return;
        }
      } else {
        try {
          withSourceEvents(undefined, iter => {
            store.reconcileEvents(iter, { fullReset: true, checkpoint: nextCheckpoint });
          });
        } catch (error) {
          if (needsFullReset) markOffchainReconcileDirty?.();
          throw error;
        }
      }
      lastOffchainAnchorBlock = currentBlock;
      lastOffchainAnchorHash = health.indexedBlockHash;
      lastScannedBlock = currentBlock;
      lastScannedHash = health.indexedBlockHash;
      needsEmptyReset = true;
      if (!canonicalParentIntact) needsFullReset = false;
    };
    onQueryCommitted = (health, meta) => reconcileOffchainEvents(health, false, meta?.backfilled === true);
    applyPostSubmitOffchainEvents = (events: readonly QueryEvent[]) => {
      if (!offchainStore || events.length === 0) return;
      const maxAppliedBlock = BigInt(events[events.length - 1]!.blockNumber);
      const unanchored = needsFullReset
        || lastOffchainAnchorBlock === undefined
        || lastOffchainAnchorHash === undefined
        || maxAppliedBlock > lastOffchainAnchorBlock
        || !liveQuery.hasCanonicalBlock(lastOffchainAnchorBlock, lastOffchainAnchorHash);
      // If these events lie outside a canonical anchor (for example after an earlier
      // onQueryCommitted failure or reorg), clear the persisted checkpoint atomically so
      // both in-process recovery and restarts force a full reset.
      offchainStore.reconcileEvents(events, unanchored ? { fullReset: false, checkpoint: null } : { fullReset: false });
      if (unanchored) {
        needsFullReset = true;
        needsEmptyReset = true;
      }
    };
    markOffchainReconcileDirty = () => {
      needsFullReset = true;
      needsEmptyReset = true;
      try {
        offchainStore?.setReconcileCheckpoint(undefined);
      } catch { /* best-effort; in-memory needsFullReset still forces full reset */ }
    };
    sync = () => {
      if (closing) return Promise.reject(new WorkQueueCancelledError());
      // Share one sync across callers. The commit hook reconciles off-chain receipts after each index commit.
      if (!syncing) {
        syncing = liveQuery.sync().then(health => {
          reconcileOffchainEvents(health, true);
          return health;
        }).finally(() => { syncing = undefined; });
      }
      return syncing;
    };
    const initial = await sync();
    if (initial.chainId === undefined || !initial.genesisHash) throw new Error('Missing verified chain identity');
    transactions?.bindChain(initial.chainId, initial.genesisHash);
    await chmodDbFiles(options.databasePath);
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
  function projectPage<T, U>(values: T[], read: (value: T) => Promise<U>, signal: AbortSignal): Promise<U[]> {
    return mapBounded(values, projectionConcurrency, value => projections.run(() => read(value), { signal }), signal);
  }

  const expectedBearerHash = createHash('sha256').update(`Bearer ${options.token}`).digest();
  const coreContracts = options.sdk.contracts(options.client);

  async function readAtIndexedSnapshot<T>(
    indexedBlock: string,
    indexedBlockHash: Hex,
    read: (point: CanonicalBlockPoint) => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T> {
    if (signal?.aborted) throw new WorkQueueCancelledError();
    const point: CanonicalBlockPoint = { blockHash: indexedBlockHash, requireCanonical: true };
    const blockNumber = BigInt(indexedBlock);
    let result: { value: T } | { error: unknown };
    try {
      result = { value: await read(point) };
    } catch (error) {
      if (error instanceof WorkQueueFullError || error instanceof WorkQueueCancelledError) throw error;
      result = { error };
    }
    if (signal?.aborted) throw new WorkQueueCancelledError();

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
    projectBatch?: (items: T[], pinned: CanonicalBlockPoint, signal: AbortSignal) => Promise<U[]>,
  ) {
    const { health, page } = await readSnapshot(async () => ({ health: liveQuery.health(), page: readPage() }), signal);
    if (health.indexedBlock === undefined) return { asOf: health, items: [] };
    if (!health.indexedBlockHash) throw new Error('No indexed block hash');
    if (page.items.length === 0) return { asOf: health, items: [], ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}) };
    // Use the page's recorded asOf checkpoint for live reads outside the index queue.
    const items = await readAtIndexedSnapshot(health.indexedBlock, health.indexedBlockHash, point =>
      options.sdk.withPinnedHelpers(point, pinned => (
        projectBatch
          ? projections.run(async () => {
              const results = await projectBatch(page.items, pinned, signal);
              if (signal.aborted) throw new WorkQueueCancelledError();
              return results;
            }, { signal })
          : projectPage(page.items, item => projectItem(item, pinned), signal)
      )), signal);
    return { asOf: health, items, ...(page.nextCursor ? { nextCursor: page.nextCursor } : {}) };
  }

  app.addHook('onRequest', (request, reply, done) => {
    const browserGuardError = checkLocalBrowserRequest(request.headers);
    if (browserGuardError) {
      reply.code(403).send({ error: browserGuardError });
      return;
    }
    const routeUrl = request.routeOptions.url;
    const isReadMethod = request.method === 'GET' || request.method === 'HEAD';
    const requiresBearer = !isReadMethod
      || (options.requireAuthOnReads === true && routeUrl !== '/health' && routeUrl !== '/metrics');
    if (requiresBearer) {
      const actualHash = createHash('sha256').update(request.headers.authorization ?? '').digest();
      if (!timingSafeEqual(actualHash, expectedBearerHash)) {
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

  app.get('/health', async () => liveQuery.health());
  if (options.enableMetricsEndpoint === true) {
    app.get('/metrics', async (_request, reply) => {
      const h = liveQuery.health();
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
      return { asOf: liveQuery.health(), ...liveQuery.events({ source: q.source, expectedSourceAddress: q.expectedSourceAddress,
        event: q.event, appId: q.appId, after: q.after, limit: q.limit, order: q.order,
        fromBlock: q.fromBlock === undefined ? undefined : BigInt(q.fromBlock),
        arg: q.argName === undefined ? undefined : { name: q.argName, value: q.argValue! },
        before: q.beforeBlock === undefined ? undefined : { blockNumber: BigInt(q.beforeBlock), logIndex: q.beforeLogIndex! },
        at: q.atBlock === undefined ? undefined : { blockNumber: BigInt(q.atBlock), blockHash: q.atHash! } }) };
    }));

  const canBatchReads = options.sdk.batchOptions?.multicallAddress !== undefined
    || options.sdk.batchOptions?.deployless === true
    || options.client.chain?.contracts?.multicall3?.address !== undefined;
  const { batchCorrections, batchObjects, batchRecognitions, batchRequests } = createBatchReaders({
    client: options.client,
    sdk: options.sdk,
    extensions: options.extensions,
    correctionsAddress: corrections.address,
    executionAddress: execution.address,
  });

  app.get<{ Querystring: { appId: Hex; after?: string; limit?: number } }>(
    '/v1/corrections',
    { schema: { querystring: { type: 'object', required: ['appId'], additionalProperties: false,
      properties: { appId: bytes32Schema, after: afterSchema, limit: limitSchema },
    } } }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, signal =>
      projectCanonicalPage<string, CorrectionCaseItem>(
        () => liveQuery.correctionCaseIdsPage(request.query),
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
          ? (caseIds, pinned, batchSignal) => batchCorrections(caseIds, request.query.appId, pinned, batchSignal)
          : undefined,
      )));

  type PageItem =
    | Awaited<ReturnType<typeof batchObjects>>[number]
    | Awaited<ReturnType<typeof batchRecognitions>>[number]
    | Awaited<ReturnType<typeof batchRequests>>[number];
  for (const kind of ['objects', 'recognitions', 'requests'] as const) {
    app.get<{ Querystring: { appId?: Hex; after?: string; limit?: number } }>(`/v1/${kind}`,
      { schema: { querystring: listSchema } }, async (request, reply) => admittedQuery(request, reply, recordQueryWork, signal =>
        projectCanonicalPage<string, PageItem>(
          () => liveQuery.idsPage(kind, request.query),
          async (id, pinned) => {
            if (kind === 'objects') return coreContracts.kernel.read.getGovernedObject([BigInt(id)], pinned);
            if (kind === 'recognitions') return options.sdk.recognition(options.client, BigInt(id), pinned);
            const [record, support] = await readPair(
              options.sdk.request(options.client, BigInt(id), pinned),
              readRequestSupport(options.client, options.sdk.deployment.addresses.requests, BigInt(id), pinned),
            );
            return { ...record, support };
          },
          signal,
          canBatchReads
            ? async (ids, pinned, batchSignal): Promise<PageItem[]> => {
                if (kind === 'objects') return batchObjects(ids, pinned, batchSignal);
                if (kind === 'recognitions') return batchRecognitions(ids, pinned, batchSignal);
                return batchRequests(ids, pinned, batchSignal);
              }
            : undefined,
        )));
  }

  const routeRuntime: ServiceRouteRuntime = {
    app,
    client: options.client,
    sdk: options.sdk,
    query: liveQuery,
    recordQueryWork,
    positiveIdParamsSchema,
    admittedQuery,
    readSnapshot,
  };

  registerExplainRoute({
    ...routeRuntime,
    extensions: options.extensions,
    hasDecisionsSource: Boolean(sources.decisions),
  });

  registerImpactRoute({
    ...routeRuntime,
    coreContracts,
    canBatchReads,
    readAtIndexedSnapshot,
  });

  function relayWork<T>(
    request: FastifyRequest,
    reply: FastifyReply,
    operation: (relay: AvaTransactions, signal: AbortSignal) => Promise<T>,
  ) {
    if (!transactions) return reply.code(403).send({ error: 'relay_disabled_read_only' });
    return requestWork(request, reply, signal => operation(transactions!, signal));
  }
  app.post<{ Body: { key: string; serializedTransaction: Hex } }>('/v1/transactions', { bodyLimit: 270_000, schema: { body: {
    type: 'object', required: ['key', 'serializedTransaction'], additionalProperties: false, properties: {
      key: txKeySchema,
      serializedTransaction: rawTxSchema,
    },
  } } }, async (request, reply) => relayWork(request, reply, (relay, signal) =>
    relay.submit(request.body.key, request.body.serializedTransaction, { signal })));
  app.post<{ Params: { key: string }; Body: { serializedTransaction: Hex } }>('/v1/transactions/:key/recover', {
    bodyLimit: 270_000,
    schema: keyedRawTxSchema,
  }, async (request, reply) => relayWork(request, reply, (relay, signal) =>
    relay.recover(request.params.key, request.body.serializedTransaction, { signal })));
  app.post<{ Params: { key: string }; Body: { serializedTransaction: Hex } }>('/v1/transactions/:key/replace', {
    bodyLimit: 270_000,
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
      async (request, reply) => admittedQuery(request, reply, recordQueryWork, async signal => {
        let verifiedAt: { blockNumber: bigint; blockHash: Hex } | undefined;
        const stored = await store.submit(request.body.receipt, {
          allowCounterfactualErc6492: request.body.allowCounterfactualErc6492,
          onVerified: snapshot => { verifiedAt = snapshot; },
        });
        // A verified receipt already passed canonical on-chain revocation and materialization
        // checks at verifiedAt. Filter events strictly after verifiedAt.blockNumber only when
        // verifiedAt is canonical in liveQuery. When verifiedAt is not canonical, check indexed
        // events before returning (a lower-height revocation/materialization proves a fork even
        // when indexedBlock < verifiedAt.blockNumber) and sync via waitForSync(signal) when
        // liveQuery has reached verifiedAt.blockNumber or holds candidate events.
        if (verifiedAt === undefined) return stored;
        const initialHealth = liveQuery.health();
        if (initialHealth.indexedBlock === undefined) return stored;
        let verifiedIsCanonical = liveQuery.hasCanonicalBlock(verifiedAt.blockNumber, verifiedAt.blockHash);
        let events = liveQuery.eventsByReceiptDigest('offchainAnchor', stored.digest);
        let staleSnapshotUpdate: { blockNumber: bigint; blockHash: Hex } | null | undefined;
        let synced = false;
        if (!verifiedIsCanonical && (BigInt(initialHealth.indexedBlock) >= verifiedAt.blockNumber || events.length > 0)) {
          try {
            await waitForSync(signal);
            synced = true;
          } catch (error) {
            // store.submit has already committed the receipt with an unverified/orphaned snapshot.
            // Apply any already-indexed events now and force a full off-chain reconciliation on the
            // next sync/restart so lower-height revocations or materializations cannot be skipped.
            if (events.length > 0) {
              try { applyPostSubmitOffchainEvents?.(events); } catch { /* fall through to dirty mark */ }
            }
            markOffchainReconcileDirty?.();
            throw error;
          }
          verifiedIsCanonical = liveQuery.hasCanonicalBlock(verifiedAt.blockNumber, verifiedAt.blockHash);
          const postSyncHealth = liveQuery.health();
          events = postSyncHealth.indexedBlock !== undefined
            ? liveQuery.eventsByReceiptDigest('offchainAnchor', stored.digest)
            : [];
          if (!verifiedIsCanonical && (
            postSyncHealth.indexedBlock === undefined
            || BigInt(postSyncHealth.indexedBlock) >= verifiedAt.blockNumber
            || events.length > 0
          )) {
            staleSnapshotUpdate = postSyncHealth.indexedBlock !== undefined && postSyncHealth.indexedBlockHash
              ? { blockNumber: BigInt(postSyncHealth.indexedBlock), blockHash: postSyncHealth.indexedBlockHash }
              : null;
          }
        }
        const matching = verifiedIsCanonical
          ? events.filter(ev => BigInt(ev.blockNumber) > verifiedAt!.blockNumber)
          : events;
        if (matching.length > 0) {
          try {
            applyPostSubmitOffchainEvents?.(matching);
          } catch (error) {
            markOffchainReconcileDirty?.();
            throw error;
          }
        }
        if (staleSnapshotUpdate !== undefined) {
          // Refresh stale orphaned verified_block_* only AFTER post-submit events are applied,
          // so retries cannot skip reconciliation if event application fails.
          store.setVerifiedSnapshot(stored.digest, staleSnapshotUpdate);
        }
        return (matching.length > 0 || synced) ? (store.get(stored.digest) ?? stored) : stored;
      }),
    );
    app.get<{ Querystring: { appId?: Hex; workflowKey?: Hex; status?: string; after?: string; limit?: number } }>(
      '/v1/offchain/receipts',
      { schema: offchainListQuerySchema(['signed', 'batched', 'anchored', 'materialized', 'revoked']) },
      async (request, reply) => admittedSnapshot(request, reply, async () =>
        ({ asOf: liveQuery.health(), ...store.listPage(request.query) })),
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
        ({ asOf: liveQuery.health(), ...store.listBatchesPage(request.query) })),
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
      async (request, reply) => admittedQuery(request, reply, recordQueryWork, signal =>
        readSnapshot(async () => {
          const prepared = store.prepareBatch({
            appId: request.body.appId,
            workflowKey: request.body.workflowKey,
            packageId: BigInt(request.body.packageId),
            roleKey: request.body.roleKey,
            authorityId: request.body.authorityId,
            batchURI: request.body.batchURI,
            maxReceipts: request.body.maxReceipts,
          });
          // Reconcile immediately if this batch root was already indexed before prepareBatch
          // (for example after releasing an unanchored batch or anchoring externally).
          if (liveQuery.health().indexedBlock !== undefined) {
            const matched = liveQuery.latestAnchoredBatchEvent('offchainAnchor', {
              batchRoot: prepared.merkleRoot,
              appId: prepared.appId,
              workflowKey: prepared.workflowKey,
              packageId: prepared.packageId,
              leafCount: prepared.leafCount,
            });
            if (matched) {
              try {
                applyPostSubmitOffchainEvents?.([matched]);
              } catch (error) {
                markOffchainReconcileDirty?.();
                throw error;
              }
            }
          }
          return prepared;
        }, signal)),
    );
    app.post<{ Params: { batchId: string } }>(
      '/v1/offchain/batches/:batchId/release',
      { schema: batchIdParamsSchema },
      async (request, reply) => admittedQuery(request, reply, recordQueryWork, signal =>
        readSnapshot(async () => store.releasePreparedBatch(request.params.batchId), signal)),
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
        const chainItems = chainLimit > 0 ? liveQuery.events({ ...scope, limit: chainLimit }).items : [];
        const remaining = limit - offchainItems.length - chainItems.length;
        if (remaining > 0 && offchainItems.length === halfOffchain && offchainFirst.nextCursor) {
          offchainItems.push(...store.listPage({ ...scope, after: offchainFirst.nextCursor, limit: remaining }).items);
        }
        const items: unknown[] = [];
        for (const item of offchainItems) {
          const decoded = decodeDelegatedL1Signature(item.signed.signature)
            ?? decodeHierarchicalL1SignatureEnvelope(item.signed.signature);
          const delegation = decoded
            ? {
                mandateId: decoded.mandateId.toString(),
                verifyingContract: decoded.verifyingContract,
                kind: decoded.kind,
              }
            : undefined;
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
        return { asOf: liveQuery.health(), items };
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
        asOf: liveQuery.health(),
        events: liveQuery.events({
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
      type MandateLoadResult =
        | { readonly notFound: true }
        | {
            readonly notFound: false;
            readonly mandate: Awaited<ReturnType<AvaExtensions['mandate']>>;
            readonly active: boolean;
            readonly currentPrincipalEpoch: bigint;
          };
      const readAtPoint = async (point: CanonicalBlockPoint): Promise<MandateLoadResult> => {
        if (signal.aborted) throw new WorkQueueCancelledError();
        const initialCalls: CanonicalReadCall[] = [
          { address: delegationAddress, abi: delegationAbi, functionName: 'getMandate', args: [id] },
          { address: delegationAddress, abi: delegationAbi, functionName: 'isMandateActive', args: [id] },
        ];
        if (principalHint) {
          initialCalls.push({ address: delegationAddress, abi: delegationAbi, functionName: 'principalEpoch', args: [principalHint] });
        }
        const initialResults = await readContractsCanonicalSettled(options.client, initialCalls, point, options.sdk.batchOptions);
        if (signal.aborted) throw new WorkQueueCancelledError();
        const mandateResolved = await resolveSettledRead<Awaited<ReturnType<AvaExtensions['mandate']>>>(
          initialResults[0]!,
          directReadCall(options.client, initialCalls[0]!, point),
        );
        if (signal.aborted) throw new WorkQueueCancelledError();
        if (!mandateResolved.ok) return { notFound: true };
        const mandate = mandateResolved.value;
        const activeResolved = await resolveSettledRead<boolean>(
          initialResults[1]!,
          directReadCall(options.client, initialCalls[1]!, point),
        );
        if (signal.aborted) throw new WorkQueueCancelledError();
        if (!activeResolved.ok) return { notFound: true };
        const active = activeResolved.value;
        const epochRes = initialResults[2];
        let currentPrincipalEpoch: bigint;
        if (
          principalHint
          && epochRes
          && mandate.principalAccount.toLowerCase() === principalHint.toLowerCase()
        ) {
          const epochResolved = await resolveSettledRead<bigint>(
            epochRes,
            directReadCall(options.client, initialCalls[2]!, point),
          );
          if (signal.aborted) throw new WorkQueueCancelledError();
          if (!epochResolved.ok) return { notFound: true };
          currentPrincipalEpoch = epochResolved.value;
        } else {
          try {
            currentPrincipalEpoch = await directReadCall<bigint>(
              options.client,
              { address: delegationAddress, abi: delegationAbi, functionName: 'principalEpoch', args: [mandate.principalAccount] },
              point,
            )();
          } catch (error) {
            if (readRejection(error)) return { notFound: true };
            throw error;
          }
        }
        if (signal.aborted) throw new WorkQueueCancelledError();
        return { notFound: false, mandate, active, currentPrincipalEpoch };
      };
      let loaded: Awaited<ReturnType<typeof readAtPoint>>;
      if (asOf.indexedBlock !== undefined && asOf.indexedBlockHash) {
        loaded = await readAtIndexedSnapshot(asOf.indexedBlock, asOf.indexedBlockHash, readAtPoint, signal);
      } else {
        try {
          loaded = await withCanonicalSnapshot(options.client, snap => readAtPoint(snap.point));
        } catch (error) {
          if (signal.aborted) throw new WorkQueueCancelledError();
          throw error;
        }
      }
      if (signal.aborted) throw new WorkQueueCancelledError();
      if (loaded.notFound) return reply.code(404).send({ error: 'mandate_not_found' });
      return { asOf, mandate: loaded.mandate, active: loaded.active, currentPrincipalEpoch: loaded.currentPrincipalEpoch, events };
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
          const page = liveQuery.events({
            source: 'delegation',
            event: 'DelegatedActionExecuted',
            appId: request.query.appId,
            arg,
            after: request.query.after,
            limit: request.query.limit,
            order: 'desc',
          });
          return { asOf: liveQuery.health(), ...page };
        });
      },
    );
  }

  app.addHook('onClose', async () => {
    closing = true;
    await Promise.all([queryWork.idle(), recordQueryWork.idle(), ...(transactions ? [transactions.drain()] : [])]);
    await syncing?.catch(() => {});
    closeStores();
  });
  return { app, sync, query: liveQuery, transactions, ...(offchainStore ? { offchainStore } : {}), mode, chainId: expectedChainId };
}
