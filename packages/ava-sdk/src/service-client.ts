import { keccak256, type Hex } from 'viem';
import type { QueryHealth, QueryEvent, TransactionRecord, ServicePage, ServicePageOptions, ServiceEventQuery,
  GovernedObjectWire, RecognitionWire, RequestWire, CorrectionCaseWire,
  OffchainReceiptWire, OffchainBatchWire, PreparedOffchainBatchWire, ReleasedOffchainBatchWire,
  UnifiedProjectionItemWire, OffchainReceiptFilter, OffchainBatchFilter,
  PrepareOffchainBatchInput, UnifiedProjectionFilter, OffchainReceiptEnvelopeWire,
  DelegationMandateProjectionWire, DelegationExecutionFilter,
  RequestExplanation, CorrectionImpactReport } from './service-types.js';
import { AvaServiceError, type AvaServiceErrorKind } from './service-error.js';
import {
  hasUrlCredentials,
  isAddressHex,
  isAllowedHttpUrl,
  isBytes32Hex as hash,
  isIntInRange as intRange,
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

export { AvaServiceError, type AvaServiceErrorKind } from './service-error.js';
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

const arr = Array.isArray;
const enc = encodeURIComponent;
const MAX_I32 = 2_147_483_647;
const MAX_RESPONSE_BYTES = 8_388_608;
const V1 = '/v1/';
const TX_PATH = `${V1}transactions`;
const OFFCHAIN = `${V1}offchain/`;
const RECEIPTS = `${OFFCHAIN}receipts`;
const BATCHES = `${OFFCHAIN}batches`;
const DELEGATION = `${V1}delegation/`;
const EVENTS_PATH = `${V1}events`;
const OBS_TIMEOUT = 'observation_timeout' as const;
const MALFORMED = 'malformed_response' as const;
const EVENT_QUERY = 'event query';
const str = (v: unknown): v is string => typeof v === 'string';
const nonEmpty = (v: unknown): v is string => str(v) && v.length > 0;
const low = (s: string) => s.toLowerCase();
const eqi = (a: string, b: string) => low(a) === low(b);
const opt = (v: unknown, fn: (x: unknown) => boolean): boolean => v === undefined || fn(v);
const isBlockNum = (v: unknown): boolean => (typeof v === 'bigint' && v >= 0n) || decimal(v);
const optBig = (v: string | bigint | undefined): bigint | undefined => (v === undefined ? undefined : BigInt(v));
const cancelBody = (target?: { cancel(): Promise<unknown> } | null) => {
  try { target?.cancel().catch(() => {}); } catch {}
};
function failType(what: string): never { throw new TypeError(`Invalid ${what}`); }
function failRange(what: string): never { throw new RangeError(`Invalid ${what}`); }
function malformed(status?: number): never { throw new AvaServiceError(MALFORMED, MALFORMED, status); }
function assertWire(ok: unknown, status?: number): asserts ok { if (!ok) malformed(status); }
function requireTransactionIdentity(value: unknown, key: string, expectedHash?: Hex, acceptedHashes?: readonly Hex[]): TransactionRecord {
  const matches = expectedHash === undefined
    ? record(value) && value.key === key && str(value.hash) && hash(low(value.hash))
    : matchesTransaction(value, key, expectedHash, acceptedHashes);
  if (!matches) throw new AvaServiceError(MALFORMED, 'transaction_identity_mismatch');
  assertWire(validObservation(value as TransactionRecord));
  return value as TransactionRecord;
}

const split = (s: string) => s.split(' ');
const offchainSubstrates = /*#__PURE__*/ new Set(/*#__PURE__*/ split('signed-receipt batched-receipt anchored-receipt materialized revoked'));
const healthBlockKeys = /*#__PURE__*/ split('indexedBlock headBlock confirmationTarget startBlock');
function requireTxKey(key: string): void {
  if (!isSafeTxKey(key)) failType('transaction key');
}
function requireBatchId(batchId: string): void {
  if (!isSafeBatchId(batchId)) failType('offchain batchId');
}
function positiveId(value: string | bigint, label = 'mandateId'): string {
  const id = typeof value === 'bigint' ? value.toString() : value;
  if (!decimal(id) || id === '0') failType(label);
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
const DEL = 'delegation';
const OFFCHAIN_BATCH = 'offchain batch';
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
async function submitTx(
  client: AvaServiceClient,
  key: string,
  serializedTransaction: Hex,
  options?: ServiceRequestOptions & { acceptedHashes?: readonly Hex[] },
  action?: 'recover' | 'replace',
): Promise<TransactionRecord> {
  requireTxKey(key);
  if (!isNonEmptyHexBytes(serializedTransaction)) failType('serialized transaction');
  const allowedHashes = action ? snapshotAcceptedHashes(options?.acceptedHashes) : undefined;
  const path = action ? `${TX_PATH}/${enc(key)}/${action}` : TX_PATH;
  const body = action ? { serializedTransaction } : { key, serializedTransaction };
  return requireTransactionIdentity(await client.call(path, body, options), key, keccak256(serializedTransaction), allowedHashes);
}
function getPage<T>(client: AvaServiceClient, kind: string, appId: Hex, options?: ServicePageOptions & ServiceRequestOptions): Promise<ServicePage<T>> {
  return getFiltered<ServicePage<T>>(client, `${V1}${kind}`, { ...options, appId }, pageKeys, options);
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
  const { asOf: h, items, nextCursor } = value;
  assertWire((h.status === 'not_synced' || h.status === 'synced' || h.status === 'unavailable')
    && intRange(h.confirmations, 1)
    && opt(h.chainId, v => intRange(v, 1))
    && opt(h.genesisHash, hash)
    && healthBlockKeys.every(k => opt(h[k], decimal))
    && (h.indexedBlock !== undefined) === (h.indexedBlockHash !== undefined)
    && opt(h.indexedBlockHash, hash)
    && opt(h.lastSyncAt, str)
    && opt(h.error, str)
    && opt(nextCursor, v => nonEmpty(v) && v.length <= 4096)
    && items.length <= Math.min(query.limit ?? 50, 100));
  const indexed = optBig(h.indexedBlock as string | undefined);
  const indexedHash = h.indexedBlockHash as string | undefined;
  const startBlock = optBig(h.startBlock as string | undefined);
  const { source, expectedSourceAddress, event, appId, arg, before, at } = query;
  const fromBlock = optBig(query.fromBlock);
  const beforeBlock = optBig(before?.blockNumber);
  const atBlock = optBig(at?.blockNumber);
  if (atBlock !== undefined) {
    assertWire(h.status === 'synced' && indexed !== undefined && indexed >= atBlock
      && (indexed !== atBlock || eqi(indexedHash!, at!.blockHash)));
  }
  let prevBlock: bigint | undefined;
  let prevLogIndex = -1;
  let prevHash: string | undefined;
  const desc = query.order === 'desc';
  for (const item of items) {
    assertWire(record(item));
    const { source: iSrc, event: iEv, address, args, blockNumber, blockHash, parentHash, transactionHash, logIndex } = item;
    assertWire(nonEmpty(iSrc) && nonEmpty(iEv) && isAddressHex(address) && record(args) && decimal(blockNumber)
      && [blockHash, parentHash, transactionHash].every(hash) && intRange(logIndex, 0));
    const block = BigInt(blockNumber), itemHash = blockHash as string;
    assertWire(indexed !== undefined && block <= indexed
      && (block !== indexed || eqi(itemHash, indexedHash!))
      && (startBlock === undefined || block >= startBlock)
      && (source === undefined || iSrc === source)
      && (expectedSourceAddress === undefined || eqi(address, expectedSourceAddress))
      && (event === undefined || iEv === event)
      && (appId === undefined || (str(args.appId) && eqi(args.appId, appId)))
      && (fromBlock === undefined || block >= fromBlock)
      && (beforeBlock === undefined || block < beforeBlock || (block === beforeBlock && logIndex < before!.logIndex))
      && (atBlock === undefined || block < atBlock || (block === atBlock && eqi(itemHash, at!.blockHash))));
    if (arg !== undefined) {
      const argVal = Object.hasOwn(args, arg.name) ? args[arg.name] : undefined, t = typeof argVal;
      assertWire((t === 'string' || t === 'number' || t === 'boolean') && String(argVal) === arg.value);
    }
    if (prevBlock !== undefined) {
      const cmp = block === prevBlock ? logIndex - prevLogIndex : block < prevBlock ? -1 : 1;
      assertWire((desc ? cmp < 0 : cmp > 0) && (block !== prevBlock || eqi(itemHash, prevHash!)));
    }
    prevBlock = block;
    prevLogIndex = logIndex;
    prevHash = itemHash;
  }
  return value as unknown as ServicePage<QueryEvent>;
}

function isAbortTimeout(signal: AbortSignal | undefined): boolean {
  return signal?.reason instanceof DOMException && signal.reason.name === 'TimeoutError';
}
const cancelErr = (signal: AbortSignal | undefined, status?: number) =>
  new AvaServiceError('cancelled', isAbortTimeout(signal) ? 'request_timeout' : 'request_cancelled', status);

const onAbort = (signal: AbortSignal | undefined, fn: () => void) => {
  if (!signal) return;
  if (signal.aborted) fn();
  else signal.addEventListener('abort', fn, { once: true });
};

async function readBoundedText(response: Response, signal?: AbortSignal): Promise<string> {
  const tooBig = (target?: { cancel(): Promise<unknown> } | null): never => {
    cancelBody(target);
    malformed(response.status);
  };
  const cl = response.headers?.get('content-length')?.trim();
  if (cl && /^\d+$/.test(cl) && Number(cl) > MAX_RESPONSE_BYTES) tooBig(response.body);
  const body = response.body;
  if (body?.getReader) {
    const reader = body.getReader();
    const dec = new TextDecoder();
    let out = '', n = 0;
    const cancel = () => cancelBody(reader);
    try {
      onAbort(signal, cancel);
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return out + dec.decode();
        if (value) {
          if ((n += value.byteLength) > MAX_RESPONSE_BYTES) tooBig(reader);
          out += dec.decode(value, { stream: true });
        }
      }
    } finally {
      signal?.removeEventListener('abort', cancel);
      try { reader.releaseLock(); } catch {}
    }
  }
  const text = await response.text();
  if (text.length * 3 > MAX_RESPONSE_BYTES) {
    assertWire(new TextEncoder().encode(text).byteLength <= MAX_RESPONSE_BYTES, response.status);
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
    let parsed: URL;
    try { parsed = new URL(url); } catch { failType('service URL'); }
    if (hasUrlCredentials(parsed)) throw new Error('Service URL credentials are not permitted');
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('HTTP or HTTPS service URL required');
    if (!isAllowedHttpUrl(parsed, options.allowInsecureHttp === true)) throw new Error('HTTPS required for remote service URL');
    this.baseUrl = parsed;
  }
  async call(path: string, body?: unknown, options: ServiceRequestOptions = {}): Promise<unknown> {
    if (!str(path) || !path.startsWith('/') || path.startsWith('//')) failType('service request path');
    const isGet = body === undefined;
    const { signal, timeoutMs, maxRetries = 0, retryBaseDelayMs = 100 } = options;
    if (!opt(timeoutMs, v => intRange(v, 1, MAX_I32))) failRange('request timeoutMs');
    if (!intRange(maxRetries, 0, 5)) failRange('maxRetries');
    if (!intRange(retryBaseDelayMs, 1, 30_000)) failRange('retryBaseDelayMs');
    const attempts = isGet ? maxRetries + 1 : 1;
    const url = new URL(path, this.baseUrl);
    if (url.origin !== this.baseUrl.origin || hasUrlCredentials(url)) {
      throw new TypeError('Service request path must stay on configured origin');
    }
    const headers: Record<string, string> = {};
    if (!isGet) headers['content-type'] = 'application/json';
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    const payload = isGet ? undefined : JSON.stringify(body);

    for (let attempt = 0; ; attempt++) {
      const timeoutSignal = timeoutMs === undefined ? undefined : AbortSignal.timeout(timeoutMs);
      const effectiveSignal = signal && timeoutSignal ? AbortSignal.any([signal, timeoutSignal]) : (signal ?? timeoutSignal);
      const canRetry = attempt + 1 < attempts;
      const checkAborted = (status?: number, b?: ReadableStream | null) => {
        if (effectiveSignal?.aborted) { cancelBody(b); throw cancelErr(effectiveSignal, status); }
      };
      checkAborted();
      let response: Response | undefined;
      try {
        response = await fetch(url, {
          method: isGet ? 'GET' : 'POST',
          redirect: 'error',
          signal: effectiveSignal,
          headers,
          body: payload,
        });
        checkAborted(response.status, response.body);
        if (!response.ok && (response.status === 429 || response.status === 503) && canRetry) {
          cancelBody(response.body);
        } else {
          const text = await readBoundedText(response, effectiveSignal);
          checkAborted(response.status);
          let result: unknown;
          try {
            result = JSON.parse(text);
            if (response.ok) return result;
          } catch {
            if (response.ok) malformed(response.status);
          }
          const code = record(result) && str(result.error) && serviceErrorCodes.has(result.error)
            ? result.error : 'http_error';
          throw new AvaServiceError('http', code, response.status);
        }
      } catch (err) {
        if (err instanceof AvaServiceError) throw err;
        checkAborted(response?.status);
        if (!canRetry) throw new AvaServiceError('transport', 'transport_error', response?.status);
      }
      await sleepUntilAborted(Math.min(retryBaseDelayMs * (2 ** attempt), 30_000), signal);
      if (signal?.aborted) throw cancelErr(signal);
    }
  }
  submit(key: string, serializedTransaction: Hex, options?: ServiceRequestOptions): Promise<TransactionRecord> {
    return submitTx(this, key, serializedTransaction, options);
  }
  /** Explicit recovery of an existing key using its original signed bytes. */
  recoverSubmit(
    key: string,
    serializedTransaction: Hex,
    options?: ServiceRequestOptions & { acceptedHashes?: readonly Hex[] },
  ): Promise<TransactionRecord> {
    return submitTx(this, key, serializedTransaction, options, 'recover');
  }
  /** Explicit caller-signed same-nonce fee replacement for an unconfirmed relayed transaction. */
  replaceTransaction(
    key: string,
    serializedTransaction: Hex,
    options?: ServiceRequestOptions & { acceptedHashes?: readonly Hex[] },
  ): Promise<TransactionRecord> {
    return submitTx(this, key, serializedTransaction, options, 'replace');
  }
  async transaction(key: string, options?: ServiceRequestOptions): Promise<TransactionRecord> {
    requireTxKey(key);
    return requireTransactionIdentity(await this.call(`${TX_PATH}/${enc(key)}`, undefined, options), key);
  }
  /** Poll the service until it reports the transaction as confirmed or reverted. */
  async observeTransaction(identity: Pick<TransactionRecord, 'key' | 'hash'>,
    options: TransactionObservationOptions = {}): Promise<TransactionRecord> {
    const { key, hash: txHash } = identity;
    const { pollIntervalMs = 500, timeoutMs = 30_000, signal, acceptedHashes, maxRetries, retryBaseDelayMs } = options;
    if (!isSafeTxKey(key) || !hash(txHash)) failType('transaction observation identity');
    const allowedHashes = snapshotAcceptedHashes(acceptedHashes);
    if (!intRange(timeoutMs, 0, MAX_I32) || !intRange(pollIntervalMs, 1, MAX_I32)) {
      failRange('transaction observation timing');
    }
    const controller = new AbortController();
    let stopped: 'observation_cancelled' | typeof OBS_TIMEOUT | undefined;
    const stop = (code: NonNullable<typeof stopped>) => {
      if (!stopped) { stopped = code; controller.abort(); }
    };
    const throwIfStopped = () => { if (stopped) throw new AvaServiceError('cancelled', stopped); };
    const cancel = () => stop(isAbortTimeout(signal) ? OBS_TIMEOUT : 'observation_cancelled');
    onAbort(signal, cancel);
    if (timeoutMs === 0) stop(OBS_TIMEOUT);
    const deadline = timeoutMs === 0 ? undefined : setTimeout(() => stop(OBS_TIMEOUT), timeoutMs);
    try {
      for (;;) {
        throwIfStopped();
        const result = await this.transaction(key, { signal: controller.signal, maxRetries, retryBaseDelayMs });
        throwIfStopped();
        const rec = requireTransactionIdentity(result, key, txHash, allowedHashes);
        if (rec.status === 'confirmed' || rec.status === 'reverted') return rec;
        await sleepUntilAborted(pollIntervalMs, controller.signal);
      }
    } catch (error) {
      throwIfStopped();
      throw error;
    } finally { clearTimeout(deadline); signal?.removeEventListener('abort', cancel); }
  }
  sync(options?: ServiceRequestOptions): Promise<QueryHealth> { return this.call(`${V1}sync`, {}, options) as Promise<QueryHealth>; }
  health(options?: ServiceRequestOptions): Promise<QueryHealth> { return this.call('/health', undefined, options) as Promise<QueryHealth>; }
  async events(query: string | ServiceEventQuery = '', options?: ServiceRequestOptions): Promise<ServicePage<QueryEvent>> {
    const isStr = str(query);
    const qs = isStr ? (query.startsWith('?') ? query.slice(1) : query) : '';
    const qPath = qs ? `${EVENTS_PATH}?${qs}` : EVENTS_PATH;
    let captured: ServiceEventQuery;
    if (isStr) {
      if (qs.startsWith('?') || /[#\t\r\n]/.test(qs)) failType(EVENT_QUERY);
      const p = new URL(qPath, this.baseUrl).searchParams;
      for (const k of p.keys()) if (!eventQueryKeys.includes(k)) failType(EVENT_QUERY);
      const vals = eventQueryKeys.map(k => {
        const all = p.getAll(k);
        if (all.length > 1) failType(EVENT_QUERY);
        return all[0];
      });
      const [, , , , , , lim, ord, aN, aV, bB, bI, aB, aH] = vals;
      const num = (v?: string) => {
        if (v === undefined) return undefined;
        if (!decimal(v)) return -1;
        const n = Number(v);
        return Number.isSafeInteger(n) && String(n) === v ? n : -1;
      };
      const pair = (a: unknown, b: unknown) => { if ((a === undefined) !== (b === undefined)) failType(EVENT_QUERY); return a !== undefined; };
      captured = {
        limit: num(lim),
        order: ord as 'asc' | 'desc' | undefined,
        arg: pair(aN, aV) ? { name: aN!, value: aV! } : undefined,
        before: pair(bB, bI) ? { blockNumber: bB!, logIndex: num(bI)! } : undefined,
        at: pair(aB, aH) ? { blockNumber: aB!, blockHash: aH as Hex } : undefined,
      };
      for (let i = 0; i < 5; i++) if (vals[i] !== undefined) (captured as Record<string, unknown>)[eventQueryKeys[i]!] = vals[i];
    } else {
      const { arg, before, at } = query;
      captured = { ...query, arg: arg && { ...arg }, before: before && { ...before }, at: at && { ...at } };
    }
    const { arg: cArg, before: cBefore, at: cAt, order } = captured;
    if (!opt(captured.limit, v => intRange(v, 1, 100))) failRange('limit');
    if (!opt(order, v => v === 'asc' || v === 'desc')
      || !opt(captured.fromBlock, isBlockNum)
      || (cBefore && (!isBlockNum(cBefore.blockNumber) || !intRange(cBefore.logIndex, 0)))
      || (cAt && (!isBlockNum(cAt.blockNumber) || !hash(cAt.blockHash)))) {
      failType(EVENT_QUERY);
    }
    return eventPage(
      await (isStr
        ? this.call(qPath, undefined, options)
        : getFiltered(this, EVENTS_PATH, {
          ...captured,
          argName: cArg?.name,
          argValue: cArg?.value,
          beforeBlock: cBefore?.blockNumber,
          beforeLogIndex: cBefore?.logIndex,
          atBlock: cAt?.blockNumber,
          atHash: cAt?.blockHash,
        }, eventQueryKeys, options)),
      captured,
    );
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
    return this.call(RECEIPTS, { receipt, allowCounterfactualErc6492: options?.allowCounterfactualErc6492 }, options) as Promise<OffchainReceiptWire>;
  }
  async offchainReceipt(digest: Hex, options?: ServiceRequestOptions): Promise<OffchainReceiptWire> {
    if (!hash(digest)) failType('offchain receipt digest');
    const value = await this.call(`${RECEIPTS}/${enc(digest)}`, undefined, options);
    assertWire(record(value) && str(value.digest) && eqi(value.digest, digest)
      && str(value.substrate) && offchainSubstrates.has(value.substrate)
      && hash(value.appId) && hash(value.workflowKey));
    return value as unknown as OffchainReceiptWire;
  }
  offchainReceipts(filter: OffchainReceiptFilter = {}, options?: ServiceRequestOptions): Promise<ServicePage<OffchainReceiptWire>> {
    return getFiltered(this, RECEIPTS, filter as Record<string, unknown>, offchainFilterKeys, options);
  }
  async offchainBatch(batchId: string, options?: ServiceRequestOptions): Promise<OffchainBatchWire> {
    requireBatchId(batchId);
    const value = await this.call(`${BATCHES}/${enc(batchId)}`, undefined, options);
    assertWire(record(value) && value.batchId === batchId && hash(value.appId)
      && hash(value.workflowKey) && hash(value.merkleRoot)
      && (value.status === 'prepared' || value.status === 'anchored')
      && intRange(value.leafCount, 1));
    return value as unknown as OffchainBatchWire;
  }
  offchainBatches(filter: OffchainBatchFilter = {}, options?: ServiceRequestOptions): Promise<ServicePage<OffchainBatchWire>> {
    return getFiltered(this, BATCHES, filter as Record<string, unknown>, offchainFilterKeys, options);
  }
  async prepareOffchainBatch(input: PrepareOffchainBatchInput, options?: ServiceRequestOptions): Promise<PreparedOffchainBatchWire> {
    if (!record(input)) failType(OFFCHAIN_BATCH);
    const { appId, workflowKey, roleKey, authorityId, batchURI, maxReceipts } = input;
    if (![appId, workflowKey, roleKey, authorityId].every(hash)
      || !opt(batchURI, str) || !opt(maxReceipts, v => intRange(v, 1))) {
      failType(OFFCHAIN_BATCH);
    }
    const packageId = positiveId(input.packageId, 'packageId');
    const value = await this.call(`${BATCHES}/prepare`, {
      appId, workflowKey, packageId, roleKey, authorityId, batchURI, maxReceipts,
    }, options);
    assertWire(record(value));
    const { batchId, appId: rApp, workflowKey: rWf, packageId: rPkg, merkleRoot, leafCount, windowStart, windowEnd, digests, call } = value;
    assertWire(isSafeBatchId(batchId)
      && hash(rApp) && eqi(rApp, appId)
      && hash(rWf) && eqi(rWf, workflowKey)
      && rPkg === packageId
      && hash(merkleRoot)
      && intRange(leafCount, 1)
      && decimal(windowStart) && decimal(windowEnd) && BigInt(windowEnd) >= BigInt(windowStart)
      && arr(digests) && digests.length === leafCount && digests.every(hash)
      && record(call) && isAddressHex(call.to)
      && isNonEmptyHexBytes(call.data));
    return value as unknown as PreparedOffchainBatchWire;
  }
  async releaseOffchainBatch(batchId: string, options?: ServiceRequestOptions): Promise<ReleasedOffchainBatchWire> {
    requireBatchId(batchId);
    return this.call(`${BATCHES}/${enc(batchId)}/release`, {}, options) as Promise<ReleasedOffchainBatchWire>;
  }
  /**
   * List signed receipts and on-chain events together. A `workflowKey` filter matches receipts in that
   * workflow and events that include the same `workflowKey` in their arguments.
   */
  unifiedProjection(filter: UnifiedProjectionFilter, options?: ServiceRequestOptions): Promise<ServicePage<UnifiedProjectionItemWire>> {
    return getFiltered(this, `${V1}projections/unified`, filter as unknown as Record<string, unknown>, unifiedKeys, options);
  }
  async delegationMandate(mandateId: string | bigint, options?: ServiceRequestOptions): Promise<DelegationMandateProjectionWire> {
    const id = positiveId(mandateId);
    const value = await this.call(`${DELEGATION}mandates/${id}`, undefined, options);
    assertWire(record(value) && record(value.mandate) && value.mandate.id === id
      && typeof value.active === 'boolean' && decimal(value.currentPrincipalEpoch));
    eventPage({ asOf: value.asOf, items: value.events }, {
      source: DEL,
      arg: { name: 'mandateId', value: id },
      order: 'asc',
      limit: 100,
    });
    return value as unknown as DelegationMandateProjectionWire;
  }
  async delegationExecutions(filter: DelegationExecutionFilter = {}, options?: ServiceRequestOptions): Promise<ServicePage<QueryEvent>> {
    const { appId, delegate, limit, mandateId: rawMandateId } = filter;
    if (rawMandateId !== undefined && delegate !== undefined) {
      throw new TypeError('Filter by mandateId or delegate, not both');
    }
    if (!opt(appId, hash)) failType('appId');
    if (!opt(delegate, isAddressHex)) failType('delegate address');
    if (!opt(limit, v => intRange(v, 1, 100))) failRange('limit');
    const mandateId = rawMandateId !== undefined ? positiveId(rawMandateId) : undefined;
    const normalized = mandateId !== undefined ? { ...filter, mandateId } : filter;
    const result = await getFiltered<unknown>(this, `${DELEGATION}executions`, normalized as Record<string, unknown>, executionKeys, options);
    const page = eventPage(result, {
      source: DEL,
      event: 'DelegatedActionExecuted',
      appId,
      ...(mandateId !== undefined ? { arg: { name: 'mandateId', value: mandateId } } : {}),
      order: 'desc',
      limit,
    });
    assertWire(delegate === undefined || page.items.every(item =>
      str(item.args.delegate) && eqi(item.args.delegate, delegate)));
    return page;
  }
  async explainRequest(requestId: string | bigint, options?: ServiceRequestOptions): Promise<RequestExplanation> {
    const id = positiveId(requestId, 'requestId');
    const v = checkReadBlockRoot(await this.call(`${V1}requests/${id}/explain`, undefined, options), 'request', 'id', id);
    assertWire((v.decision === null || record(v.decision))
      && arr(v.authorityChain) && arr(v.recognisedStates) && arr(v.upstreamDependencies)
      && validChallengesBag(v.challengesAndCorrections) && arr(v.rulePackages));
    return v as unknown as RequestExplanation;
  }
  async impactOfCorrection(stateId: string | bigint, options?: ServiceRequestOptions): Promise<CorrectionImpactReport> {
    const id = positiveId(stateId, 'stateId');
    const v = checkReadBlockRoot(await this.call(`${V1}recognitions/${id}/impact`, undefined, options), 'rootState', 'stateId', id);
    assertWire(validChallengesBag(v.corrections) && arr(v.downstreamStates) && arr(v.downstreamRequests)
      && record(v.summary) && impactSummaryKeys.every(k => intRange((v.summary as Record<string, unknown>)[k], 0)));
    return v as unknown as CorrectionImpactReport;
  }
}
