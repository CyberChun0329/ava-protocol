import { keccak256, type Hex } from 'viem';
import type { QueryHealth, QueryEvent, TransactionRecord, ServicePage, ServicePageOptions, ServiceEventQuery,
  GovernedObjectWire, RecognitionWire, RequestWire, CorrectionCaseWire,
  OffchainReceiptWire, OffchainBatchWire, PreparedOffchainBatchWire, ReleasedOffchainBatchWire,
  UnifiedProjectionItemWire, OffchainReceiptFilter, OffchainBatchFilter,
  PrepareOffchainBatchInput, UnifiedProjectionFilter, OffchainReceiptEnvelopeWire,
  DelegationMandateProjectionWire, DelegationExecutionFilter,
  RequestExplanation, CorrectionImpactReport } from './service-types.js';
import {
  hasUrlCredentials,
  isAddressHex,
  isAllowedHttpUrl,
  isBytes32Hex as hash,
  isNonEmptyHexBytes,
  isNonNegativeDecimal as decimal,
  isRecord as record,
  isSafeBatchId,
  isSafeTxKey,
  matchesTransaction,
  sleepUntilAborted,
  snapshotAcceptedHashes,
  validObservation,
} from './validation.js';

export type AvaServiceErrorKind = 'http' | 'transport' | 'malformed_response' | 'cancelled';
export interface AvaServiceClientOptions {
  /** Opt-in to allow cleartext HTTP for non-loopback service URLs (loopback http:// is always allowed). */
  readonly allowInsecureHttp?: boolean;
}
export interface ServiceRequestOptions {
  signal?: AbortSignal;
  /** Optional per-request timeout in milliseconds (1..2_147_483_647). */
  timeoutMs?: number;
  /** Opt-in bounded retries for idempotent GET requests on transient 429/503/network errors (default 0). */
  maxRetries?: number;
  /** Base exponential backoff delay in milliseconds when maxRetries > 0 (default 100). */
  retryBaseDelayMs?: number;
}
export interface TransactionObservationOptions extends ServiceRequestOptions {
  timeoutMs?: number;
  pollIntervalMs?: number;
  /** Other known hashes for the same key, such as an original transaction and its fee replacement. */
  acceptedHashes?: readonly Hex[];
}

/** Safe error metadata; response bodies, signed bytes and credentials are never retained. */
export class AvaServiceError extends Error {
  declare readonly kind: AvaServiceErrorKind;
  declare readonly code: string;
  declare readonly status?: number;
  constructor(kind: AvaServiceErrorKind, code: string, status?: number) {
    super(status === undefined ? `AVA service ${kind}: ${code}` : `AVA service ${status}: ${code}`);
    this.name = 'AvaServiceError';
    this.kind = kind;
    this.code = code;
    this.status = status;
  }
}

const arr = Array.isArray;
const safeInt = Number.isSafeInteger;
const enc = encodeURIComponent;
const MAX_I32 = 2_147_483_647;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const UTF8 = /*#__PURE__*/ new TextEncoder();
const TX_PATH = '/v1/transactions';
const OFFCHAIN = '/v1/offchain/';
const str = (v: unknown): v is string => typeof v === 'string';
const nonEmpty = (v: unknown): v is string => str(v) && v.length > 0;
const low = (s: string) => s.toLowerCase();
const eqi = (a: string, b: string) => low(a) === low(b);
const opt = (v: unknown, fn: (x: unknown) => boolean): boolean => v === undefined || fn(v);
const intRange = (v: unknown, min: number, max?: number): v is number =>
  safeInt(v) && (v as number) >= min && (max === undefined || (v as number) <= max);
const optBig = (v: string | bigint | undefined): bigint | undefined => (v === undefined ? undefined : BigInt(v));
function malformed(status?: number): never { throw new AvaServiceError('malformed_response', 'malformed_response', status); }
function assertWire(ok: unknown, status?: number): asserts ok { if (!ok) malformed(status); }
function requireTransactionIdentity(value: unknown, key: string, expectedHash?: Hex, acceptedHashes?: readonly Hex[]): TransactionRecord {
  const matches = expectedHash === undefined
    ? record(value) && value.key === key && str(value.hash) && hash(low(value.hash))
    : matchesTransaction(value, key, expectedHash, acceptedHashes);
  if (!matches) {
    throw new AvaServiceError('malformed_response', 'transaction_identity_mismatch');
  }
  return value as TransactionRecord;
}

const split = (s: string) => s.split(' ');
const offchainSubstrates = /*#__PURE__*/ new Set(/*#__PURE__*/ split('signed-receipt batched-receipt anchored-receipt materialized revoked'));
const offchainBatchStatuses = /*#__PURE__*/ new Set(/*#__PURE__*/ split('prepared anchored'));
function requireTxKey(key: string): void {
  if (!isSafeTxKey(key)) throw new TypeError('Invalid transaction key');
}
function requireBatchId(batchId: string): void {
  if (!isSafeBatchId(batchId)) throw new TypeError('Invalid offchain batchId');
}
function positiveId(value: string | bigint, label = 'mandateId'): string {
  const id = typeof value === 'bigint' ? value.toString() : value;
  if (!decimal(id) || id === '0') throw new TypeError(`Invalid ${label}`);
  return id;
}

function validChallengesBag(v: unknown): boolean {
  return record(v) && arr(v.requestChallenges) && arr(v.coreChallenges) && arr(v.correctionCases);
}
function checkReadBlockRoot(v: unknown, rootKey: string, idKey: string, id: string): Record<string, unknown> {
  assertWire(record(v) && record(v.readBlock) && decimal(v.readBlock.blockNumber) && hash(v.readBlock.blockHash)
    && record(v[rootKey]) && (v[rootKey] as Record<string, unknown>)[idKey] === id
    && typeof v.truncated === 'boolean' && arr(v.limitations) && v.limitations.every(str));
  return v;
}
const offchainFilterKeys = /*#__PURE__*/ split('appId workflowKey status after limit');
const pageKeys = /*#__PURE__*/ split('appId limit after');
const unifiedKeys = /*#__PURE__*/ split('appId workflowKey limit');
const executionKeys = /*#__PURE__*/ split('appId mandateId delegate after limit');
const eventQueryKeys = /*#__PURE__*/ split('source expectedSourceAddress event appId fromBlock after limit order argName argValue beforeBlock beforeLogIndex atBlock atHash');
const impactSummaryKeys = /*#__PURE__*/ split('downstreamStateCount invalidatedDownstreamStateCount downstreamRequestCount completedEffectCount openRequestCount');
function getFiltered<T>(client: AvaServiceClient, path: string, filter: Readonly<Record<string, unknown>>, keys: readonly string[], options?: ServiceRequestOptions): Promise<T> {
  const q = new URLSearchParams();
  for (const key of keys) if (filter[key] !== undefined) q.set(key, String(filter[key]));
  const qs = q.toString();
  return client.call(qs ? `${path}?${qs}` : path, undefined, options) as Promise<T>;
}
async function submitTx(client: AvaServiceClient, path: string, body: Record<string, unknown>, key: string, raw: Hex, options?: ServiceRequestOptions): Promise<TransactionRecord> {
  requireTxKey(key);
  return requireTransactionIdentity(await client.call(path, body, options), key, keccak256(raw));
}
function getPage<T>(client: AvaServiceClient, kind: string, appId: Hex, options?: ServicePageOptions & ServiceRequestOptions): Promise<ServicePage<T>> {
  return getFiltered<ServicePage<T>>(client, `/v1/${kind}`, { ...options, appId }, pageKeys, options);
}

const serviceErrorCodes = /*#__PURE__*/ new Set(/*#__PURE__*/ split(
  'local_host_required bearer_token_required relay_disabled_read_only'
  + ' invalid_request invalid_cursor invalid_transaction transaction_conflict transaction_not_found'
  + ' invalid_offchain_receipt offchain_receipt_conflict offchain_receipts_disabled'
  + ' offchain_receipt_not_found offchain_batch_not_found mandate_not_found'
  + ' request_not_found recognition_not_found index_not_synced'
  + ' work_queue_full request_cancelled chain_or_query_unavailable',
));

/** Validate the typed discovery response against the caller's query bounds. */
function eventPage(value: unknown, query: ServiceEventQuery): ServicePage<QueryEvent> {
  assertWire(record(value) && record(value.asOf) && arr(value.items));
  const h = value.asOf;
  assertWire((h.status === 'not_synced' || h.status === 'synced')
    && intRange(h.confirmations, 1)
    && opt(h.chainId, v => intRange(v, 1))
    && opt(h.genesisHash, hash)
    && opt(h.indexedBlock, decimal)
    && opt(h.headBlock, decimal)
    && opt(h.confirmationTarget, decimal)
    && opt(h.startBlock, decimal)
    && (h.indexedBlock !== undefined) === (h.indexedBlockHash !== undefined)
    && opt(h.indexedBlockHash, hash)
    && opt(h.lastSyncAt, str)
    && opt(h.error, str)
    && opt(value.nextCursor, v => nonEmpty(v) && v.length <= 4096)
    && value.items.length <= Math.min(query.limit ?? 50, 100));
  const indexed = optBig(h.indexedBlock as string | undefined);
  const indexedHashLower = (h.indexedBlockHash as string | undefined)?.toLowerCase();
  const startBlock = optBig(h.startBlock as string | undefined);
  const expectedAddrLower = query.expectedSourceAddress?.toLowerCase();
  const appIdLower = query.appId?.toLowerCase();
  const fromBlock = optBig(query.fromBlock);
  const beforeBlock = optBig(query.before?.blockNumber);
  const beforeLogIndex = query.before?.logIndex;
  const atBlock = optBig(query.at?.blockNumber);
  const atHashLower = query.at?.blockHash.toLowerCase();
  const argName = query.arg?.name;
  const argValue = query.arg?.value;
  if (atBlock !== undefined) {
    assertWire(h.status === 'synced' && indexed !== undefined && indexed >= atBlock
      && (indexed !== atBlock || indexedHashLower === atHashLower));
  }
  let prevBlock: bigint | undefined;
  let prevLogIndex = -1;
  let prevHashLower: string | undefined;
  const desc = query.order === 'desc';
  for (const item of value.items) {
    assertWire(record(item) && nonEmpty(item.source) && nonEmpty(item.event)
      && isAddressHex(item.address)
      && record(item.args) && decimal(item.blockNumber) && hash(item.blockHash) && hash(item.parentHash)
      && hash(item.transactionHash) && intRange(item.logIndex, 0));
    const block = BigInt(item.blockNumber), logIndex = item.logIndex;
    const itemBlockHashLower = low(item.blockHash);
    assertWire(indexed !== undefined && block <= indexed
      && (block !== indexed || itemBlockHashLower === indexedHashLower)
      && (startBlock === undefined || block >= startBlock)
      && (query.source === undefined || item.source === query.source)
      && (expectedAddrLower === undefined || low(item.address) === expectedAddrLower)
      && (query.event === undefined || item.event === query.event)
      && (appIdLower === undefined || (str(item.args.appId) && low(item.args.appId) === appIdLower))
      && (fromBlock === undefined || block >= fromBlock)
      && (beforeBlock === undefined || block < beforeBlock || (block === beforeBlock && logIndex < beforeLogIndex!))
      && (atBlock === undefined || block < atBlock || (block === atBlock && itemBlockHashLower === atHashLower)));
    if (argName !== undefined) {
      const argVal = item.args[argName];
      const argType = typeof argVal;
      assertWire((argType === 'string' || argType === 'number' || argType === 'boolean') && String(argVal) === argValue);
    }
    if (prevBlock !== undefined) {
      const cmp = block === prevBlock ? logIndex - prevLogIndex : block < prevBlock ? -1 : 1;
      assertWire((desc ? cmp < 0 : cmp > 0) && (block !== prevBlock || itemBlockHashLower === prevHashLower));
    }
    prevBlock = block;
    prevLogIndex = logIndex;
    prevHashLower = itemBlockHashLower;
  }
  return value as unknown as ServicePage<QueryEvent>;
}

function parseServiceBaseUrl(rawUrl: string, allowInsecureHttp?: boolean): URL {
  let parsed: URL;
  try { parsed = new URL(rawUrl); } catch { throw new TypeError('Invalid service URL'); }
  if (hasUrlCredentials(parsed)) throw new Error('Service URL credentials are not permitted');
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('HTTP or HTTPS service URL required');
  if (!isAllowedHttpUrl(parsed, allowInsecureHttp === true)) {
    throw new Error('HTTPS required for remote service URL');
  }
  return parsed;
}

function isAbortTimeout(signal: AbortSignal | undefined): boolean {
  return signal?.reason instanceof DOMException && signal.reason.name === 'TimeoutError';
}
const cancelErr = (signal: AbortSignal | undefined, status?: number) =>
  new AvaServiceError('cancelled', isAbortTimeout(signal) ? 'request_timeout' : 'request_cancelled', status);

async function readBoundedText(response: Response): Promise<string> {
  const cl = response.headers?.get('content-length')?.trim();
  if (cl && /^\d+$/.test(cl) && Number(cl) > MAX_RESPONSE_BYTES) {
    try { response.body?.cancel().catch(() => {}); } catch {}
    malformed(response.status);
  }
  const body = response.body;
  if (body) {
    const reader = body.getReader();
    const dec = new TextDecoder();
    let out = '', n = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return out + dec.decode();
        if (value) {
          if ((n += value.byteLength) > MAX_RESPONSE_BYTES) {
            reader.cancel().catch(() => {});
            malformed(response.status);
          }
          out += dec.decode(value, { stream: true });
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
  }
  const text = await response.text();
  if (text.length * 3 > MAX_RESPONSE_BYTES) {
    assertWire(UTF8.encode(text).byteLength <= MAX_RESPONSE_BYTES, response.status);
  }
  return text;
}

export class AvaServiceClient {
  private declare readonly baseUrl: URL;
  declare readonly url: string;
  private declare readonly token?: string;
  constructor(url: string, token?: string, options: AvaServiceClientOptions = {}) {
    this.url = url;
    this.token = token;
    this.baseUrl = parseServiceBaseUrl(url, options.allowInsecureHttp);
  }
  async call(path: string, body?: unknown, options: ServiceRequestOptions = {}): Promise<unknown> {
    if (!str(path) || !path.startsWith('/') || path.startsWith('//')) {
      throw new TypeError('Invalid service request path');
    }
    const isGet = body === undefined;
    const { timeoutMs, maxRetries = 0, retryBaseDelayMs = 100 } = options;
    if (!opt(timeoutMs, v => intRange(v, 1, MAX_I32))) throw new RangeError('Invalid request timeoutMs');
    if (!intRange(maxRetries, 0, 5)) throw new RangeError('Invalid maxRetries');
    if (!intRange(retryBaseDelayMs, 1, 30_000)) throw new RangeError('Invalid retryBaseDelayMs');
    const attempts = isGet ? maxRetries + 1 : 1;
    const url = new URL(path, this.baseUrl);
    if (url.origin !== this.baseUrl.origin || url.username || url.password) {
      throw new TypeError('Service request path must stay on configured origin');
    }
    const headers: Record<string, string> = {};
    if (!isGet) headers['content-type'] = 'application/json';
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    const payload = isGet ? undefined : JSON.stringify(body);

    for (let attempt = 0; ; attempt++) {
      const timeoutSignal = timeoutMs === undefined ? undefined : AbortSignal.timeout(timeoutMs);
      const effectiveSignal = options.signal && timeoutSignal
        ? AbortSignal.any([options.signal, timeoutSignal])
        : (options.signal ?? timeoutSignal);
      const canRetry = attempt + 1 < attempts;
      const failTransport = (status?: number) => effectiveSignal?.aborted
        ? cancelErr(effectiveSignal, status)
        : new AvaServiceError('transport', 'transport_error', status);
      if (effectiveSignal?.aborted) throw failTransport();
      let response: Response | undefined;
      try {
        response = await fetch(url, {
          method: isGet ? 'GET' : 'POST',
          redirect: 'error',
          signal: effectiveSignal,
          headers,
          body: payload,
        });
        if (!response.ok && (response.status === 429 || response.status === 503) && canRetry) {
          try { response.body?.cancel().catch(() => {}); } catch {}
        } else {
          const text = await readBoundedText(response);
          let result: unknown;
          let parsedOk = true;
          try { result = JSON.parse(text); } catch { parsedOk = false; }
          if (response.ok && parsedOk) return result;
          const code = !response.ok && parsedOk && record(result) && str(result.error) && serviceErrorCodes.has(result.error)
            ? result.error : (response.ok ? 'malformed_response' : 'http_error');
          throw new AvaServiceError(response.ok ? 'malformed_response' : 'http', code, response.status);
        }
      } catch (err) {
        if (err instanceof AvaServiceError) throw err;
        const mapped = failTransport(response?.status);
        if (mapped.kind !== 'transport' || !canRetry) throw mapped;
      }
      await sleepUntilAborted(Math.min(retryBaseDelayMs * (2 ** attempt), 30_000), options.signal);
      if (options.signal?.aborted) throw cancelErr(options.signal);
    }
  }
  submit(key: string, serializedTransaction: Hex, options?: ServiceRequestOptions): Promise<TransactionRecord> {
    return submitTx(this, TX_PATH, { key, serializedTransaction }, key, serializedTransaction, options);
  }
  /** Explicit recovery of an existing key using its original signed bytes. */
  recoverSubmit(key: string, serializedTransaction: Hex, options?: ServiceRequestOptions): Promise<TransactionRecord> {
    return submitTx(this, `${TX_PATH}/${enc(key)}/recover`, { serializedTransaction }, key, serializedTransaction, options);
  }
  /** Explicit caller-signed same-nonce fee replacement for an unconfirmed relayed transaction. */
  replaceTransaction(key: string, serializedTransaction: Hex, options?: ServiceRequestOptions): Promise<TransactionRecord> {
    return submitTx(this, `${TX_PATH}/${enc(key)}/replace`, { serializedTransaction }, key, serializedTransaction, options);
  }
  async transaction(key: string, options?: ServiceRequestOptions): Promise<TransactionRecord> {
    requireTxKey(key);
    const value = await this.call(`${TX_PATH}/${enc(key)}`, undefined, options);
    const tx = requireTransactionIdentity(value, key);
    assertWire(validObservation(tx));
    return tx;
  }
  /** Poll the service until it reports the transaction as confirmed or reverted. */
  async observeTransaction(identity: Pick<TransactionRecord, 'key' | 'hash'>,
    options: TransactionObservationOptions = {}): Promise<TransactionRecord> {
    const { key, hash: txHash } = identity, { pollIntervalMs = 500, timeoutMs = 30_000, signal, acceptedHashes } = options;
    if (!isSafeTxKey(key) || !hash(txHash)) throw new TypeError('Invalid transaction observation identity');
    const allowedHashes = snapshotAcceptedHashes(acceptedHashes);
    if (!intRange(timeoutMs, 0, MAX_I32) || !intRange(pollIntervalMs, 1, MAX_I32)) {
      throw new RangeError('Invalid transaction observation timing');
    }
    const controller = new AbortController();
    let stopped: 'observation_cancelled' | 'observation_timeout' | undefined;
    const stop = (code: NonNullable<typeof stopped>) => {
      if (!stopped) { stopped = code; controller.abort(); }
    };
    const cancel = () => stop(isAbortTimeout(signal) ? 'observation_timeout' : 'observation_cancelled');
    if (signal?.aborted) cancel();
    else signal?.addEventListener('abort', cancel, { once: true });
    if (timeoutMs === 0) stop('observation_timeout');
    const deadline = timeoutMs === 0 ? undefined : setTimeout(() => stop('observation_timeout'), timeoutMs);
    try {
      for (;;) {
        if (stopped) throw new AvaServiceError('cancelled', stopped);
        const result = await this.transaction(key, {
          signal: controller.signal,
          maxRetries: options.maxRetries,
          retryBaseDelayMs: options.retryBaseDelayMs,
        });
        if (stopped) throw new AvaServiceError('cancelled', stopped);
        const rec = requireTransactionIdentity(result, key, txHash, allowedHashes);
        assertWire(validObservation(rec));
        if (rec.status === 'confirmed' || rec.status === 'reverted') return rec;
        await sleepUntilAborted(pollIntervalMs, controller.signal);
      }
    } catch (error) {
      if (stopped) throw new AvaServiceError('cancelled', stopped);
      throw error;
    } finally { clearTimeout(deadline); signal?.removeEventListener('abort', cancel); }
  }
  sync(options?: ServiceRequestOptions): Promise<QueryHealth> { return this.call('/v1/sync', {}, options) as Promise<QueryHealth>; }
  health(options?: ServiceRequestOptions): Promise<QueryHealth> { return this.call('/health', undefined, options) as Promise<QueryHealth>; }
  async events(query: string | ServiceEventQuery = '', options?: ServiceRequestOptions): Promise<ServicePage<QueryEvent>> {
    if (str(query)) {
      return this.call(`/v1/events${query ? `?${query}` : ''}`, undefined, options) as Promise<ServicePage<QueryEvent>>;
    }
    const { arg, before, at } = query;
    const captured: ServiceEventQuery = { ...query, arg: arg && { ...arg }, before: before && { ...before }, at: at && { ...at } };
    return eventPage(await getFiltered(this, '/v1/events', {
      ...captured,
      argName: captured.arg?.name,
      argValue: captured.arg?.value,
      beforeBlock: captured.before?.blockNumber,
      beforeLogIndex: captured.before?.logIndex,
      atBlock: captured.at?.blockNumber,
      atHash: captured.at?.blockHash,
    }, eventQueryKeys, options), captured);
  }
  objects(appId: Hex, options?: ServicePageOptions & ServiceRequestOptions): Promise<ServicePage<GovernedObjectWire>> {
    return getPage(this, 'objects', appId, options);
  }
  recognitions(appId: Hex, options?: ServicePageOptions & ServiceRequestOptions): Promise<ServicePage<RecognitionWire>> {
    return getPage(this, 'recognitions', appId, options);
  }
  requests(appId: Hex, options?: ServicePageOptions & ServiceRequestOptions): Promise<ServicePage<RequestWire>> {
    return getPage(this, 'requests', appId, options);
  }
  corrections(appId: Hex, options?: ServicePageOptions & ServiceRequestOptions): Promise<ServicePage<CorrectionCaseWire>> {
    return getPage(this, 'corrections', appId, options);
  }
  submitOffchainReceipt(
    receipt: string | OffchainReceiptEnvelopeWire,
    options?: ServiceRequestOptions & { allowCounterfactualErc6492?: boolean },
  ): Promise<OffchainReceiptWire> {
    const body = options?.allowCounterfactualErc6492 === undefined
      ? { receipt }
      : { receipt, allowCounterfactualErc6492: options.allowCounterfactualErc6492 };
    return this.call(`${OFFCHAIN}receipts`, body, options) as Promise<OffchainReceiptWire>;
  }
  async offchainReceipt(digest: Hex, options?: ServiceRequestOptions): Promise<OffchainReceiptWire> {
    if (!hash(digest)) throw new TypeError('Invalid offchain receipt digest');
    const value = await this.call(`${OFFCHAIN}receipts/${enc(digest)}`, undefined, options);
    assertWire(record(value) && str(value.digest) && eqi(value.digest, digest)
      && str(value.substrate) && offchainSubstrates.has(value.substrate)
      && hash(value.appId) && hash(value.workflowKey));
    return value as unknown as OffchainReceiptWire;
  }
  offchainReceipts(filter: OffchainReceiptFilter = {}, options?: ServiceRequestOptions): Promise<ServicePage<OffchainReceiptWire>> {
    return getFiltered(this, `${OFFCHAIN}receipts`, filter as Record<string, unknown>, offchainFilterKeys, options);
  }
  async offchainBatch(batchId: string, options?: ServiceRequestOptions): Promise<OffchainBatchWire> {
    requireBatchId(batchId);
    const value = await this.call(`${OFFCHAIN}batches/${enc(batchId)}`, undefined, options);
    assertWire(record(value) && value.batchId === batchId && hash(value.appId)
      && hash(value.workflowKey) && hash(value.merkleRoot)
      && str(value.status) && offchainBatchStatuses.has(value.status)
      && intRange(value.leafCount, 1));
    return value as unknown as OffchainBatchWire;
  }
  offchainBatches(filter: OffchainBatchFilter = {}, options?: ServiceRequestOptions): Promise<ServicePage<OffchainBatchWire>> {
    return getFiltered(this, `${OFFCHAIN}batches`, filter as Record<string, unknown>, offchainFilterKeys, options);
  }
  async prepareOffchainBatch(input: PrepareOffchainBatchInput, options?: ServiceRequestOptions): Promise<PreparedOffchainBatchWire> {
    const body = {
      appId: input.appId,
      workflowKey: input.workflowKey,
      packageId: String(input.packageId),
      roleKey: input.roleKey,
      authorityId: input.authorityId,
      ...(input.batchURI !== undefined ? { batchURI: input.batchURI } : {}),
      ...(input.maxReceipts !== undefined ? { maxReceipts: input.maxReceipts } : {}),
    };
    const expectedPackageId = typeof input.packageId === 'bigint'
      ? input.packageId
      : decimal(input.packageId) ? BigInt(input.packageId) : undefined;
    const value = await this.call(`${OFFCHAIN}batches/prepare`, body, options);
    assertWire(record(value)
      && isSafeBatchId(value.batchId)
      && hash(value.appId) && eqi(value.appId, input.appId)
      && hash(value.workflowKey) && eqi(value.workflowKey, input.workflowKey)
      && decimal(value.packageId) && value.packageId !== '0'
      && expectedPackageId !== undefined && BigInt(value.packageId) === expectedPackageId
      && hash(value.merkleRoot)
      && intRange(value.leafCount, 1)
      && decimal(value.windowStart) && decimal(value.windowEnd) && BigInt(value.windowEnd) >= BigInt(value.windowStart)
      && arr(value.digests) && value.digests.length === value.leafCount && value.digests.every(hash)
      && record(value.call) && isAddressHex(value.call.to)
      && isNonEmptyHexBytes(value.call.data));
    return value as unknown as PreparedOffchainBatchWire;
  }
  async releaseOffchainBatch(batchId: string, options?: ServiceRequestOptions): Promise<ReleasedOffchainBatchWire> {
    requireBatchId(batchId);
    return this.call(`${OFFCHAIN}batches/${enc(batchId)}/release`, {}, options) as Promise<ReleasedOffchainBatchWire>;
  }
  /**
   * List signed receipts and on-chain events together. A `workflowKey` filter matches receipts in that
   * workflow and events that include the same `workflowKey` in their arguments.
   */
  unifiedProjection(filter: UnifiedProjectionFilter, options?: ServiceRequestOptions): Promise<ServicePage<UnifiedProjectionItemWire>> {
    return getFiltered(this, '/v1/projections/unified', filter as unknown as Record<string, unknown>, unifiedKeys, options);
  }
  async delegationMandate(mandateId: string | bigint, options?: ServiceRequestOptions): Promise<DelegationMandateProjectionWire> {
    const id = positiveId(mandateId);
    const value = await this.call(`/v1/delegation/mandates/${id}`, undefined, options);
    assertWire(record(value) && record(value.mandate) && value.mandate.id === id
      && typeof value.active === 'boolean' && decimal(value.currentPrincipalEpoch));
    eventPage({ asOf: value.asOf, items: value.events }, {
      source: 'delegation',
      arg: { name: 'mandateId', value: id },
      order: 'asc',
      limit: 100,
    });
    return value as unknown as DelegationMandateProjectionWire;
  }
  async delegationExecutions(filter: DelegationExecutionFilter = {}, options?: ServiceRequestOptions): Promise<ServicePage<QueryEvent>> {
    if (filter.mandateId !== undefined && filter.delegate !== undefined) {
      throw new TypeError('Filter by mandateId or delegate, not both');
    }
    if (!opt(filter.appId, hash)) throw new TypeError('Invalid appId');
    if (!opt(filter.delegate, isAddressHex)) throw new TypeError('Invalid delegate address');
    const mandateId = filter.mandateId !== undefined ? positiveId(filter.mandateId) : undefined;
    const normalized = mandateId !== undefined ? { ...filter, mandateId } : filter;
    const result = await getFiltered<unknown>(this, '/v1/delegation/executions', normalized as Record<string, unknown>, executionKeys, options);
    const page = eventPage(result, {
      source: 'delegation',
      event: 'DelegatedActionExecuted',
      appId: filter.appId,
      ...(mandateId !== undefined ? { arg: { name: 'mandateId', value: mandateId } } : {}),
      order: 'desc',
      limit: filter.limit,
    });
    assertWire(filter.delegate === undefined || page.items.every(item =>
      str(item.args.delegate) && eqi(item.args.delegate, filter.delegate!)));
    return page;
  }
  async explainRequest(requestId: string | bigint, options?: ServiceRequestOptions): Promise<RequestExplanation> {
    const id = positiveId(requestId, 'requestId');
    const v = checkReadBlockRoot(await this.call(`/v1/requests/${id}/explain`, undefined, options), 'request', 'id', id);
    assertWire((v.decision === null || record(v.decision))
      && arr(v.authorityChain) && arr(v.recognisedStates) && arr(v.upstreamDependencies)
      && validChallengesBag(v.challengesAndCorrections) && arr(v.rulePackages));
    return v as unknown as RequestExplanation;
  }
  async impactOfCorrection(stateId: string | bigint, options?: ServiceRequestOptions): Promise<CorrectionImpactReport> {
    const id = positiveId(stateId, 'stateId');
    const v = checkReadBlockRoot(await this.call(`/v1/recognitions/${id}/impact`, undefined, options), 'rootState', 'stateId', id);
    assertWire(validChallengesBag(v.corrections) && arr(v.downstreamStates) && arr(v.downstreamRequests)
      && record(v.summary) && impactSummaryKeys.every(k => intRange((v.summary as Record<string, unknown>)[k], 0)));
    return v as unknown as CorrectionImpactReport;
  }
}
