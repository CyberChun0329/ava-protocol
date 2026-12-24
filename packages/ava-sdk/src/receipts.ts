import { BaseError, TransactionNotFoundError, TransactionReceiptNotFoundError, decodeEventLog, isAddress, toEventSelector, zeroHash,
  type Abi, type AbiEvent, type Address, type Hex, type PublicClient, type TransactionReceipt } from 'viem';
import type { AvaCall } from './index.js';
import type { CanonicalSnapshot } from './read-point.js';
import { matchesCall } from './signed-intent.js';
import { classifyReceiptPlacement, readReceiptPlacement, receiptMatchesTransaction } from './receipt-placement.js';
import { unwrapSettled } from './helper-scope.js';
import { copyFields, isBytes32Hex, isHexString, isIntInRange, isNonZeroAddress, isRecord } from './validation.js';

export type ReceiptErrorCode = 'invalid_request' | 'chain_mismatch' | 'not_mined' | 'not_confirmed'
  | 'reverted' | 'orphaned' | 'invalid_receipt' | 'receipt_mismatch' | 'helper_mismatch'
  | 'event_missing' | 'event_ambiguous' | 'invalid_id' | 'rpc_unavailable';
export class AvaReceiptError extends Error {
  readonly name = 'AvaReceiptError';
  constructor(readonly code: ReceiptErrorCode) { super(`AVA receipt ${code}`); }
}
const ERR_INVALID_REQUEST = 'invalid_request';
const ERR_RECEIPT_MISMATCH = 'receipt_mismatch';
const ERR_INVALID_RECEIPT = 'invalid_receipt';
const ERR_INVALID_ID = 'invalid_id';
const ERR_RPC_UNAVAILABLE = 'rpc_unavailable';
const ERR_ORPHANED = 'orphaned';
const ERR_EVENT_AMBIGUOUS = 'event_ambiguous';
function failReceipt(code: ReceiptErrorCode): never { throw new AvaReceiptError(code); }
const low = (s: string) => s.toLowerCase();
const isPosInt = (v: unknown): v is number => isIntInRange(v, 1);
const isNonNegInt = (v: unknown): v is number => isIntInRange(v, 0);
const isReceiptNotFound = (err: unknown): boolean => err instanceof TransactionReceiptNotFoundError;
export interface CanonicalEventInput {
  chainId: number;
  emitter: Address;
  abi: Abi;
  eventName: string;
  confirmations?: number;
  logIndex?: number;
}
export interface CanonicalEventReceipt {
  chainId: number;
  emitter: Address;
  eventName: string;
  transactionHash: Hex;
  blockHash: Hex;
  blockNumber: bigint;
  logIndex: number;
  confirmations: number;
  args: unknown;
}
export interface CreatedIdEvent { eventName: string; idField: string }
export interface CreatedIdOptions extends CreatedIdEvent {
  chainId: number;
  emitter: Address;
  abi: Abi;
  confirmations?: number;
  /** Only for application event schemas whose identifiers legitimately start at zero. */
  allowZeroId?: boolean;
}
export interface CreatedIdInput extends CreatedIdOptions { idType?: 'uint' }
export interface CreatedBytes32IdInput extends CreatedIdOptions { idType: 'bytes32' }
export interface CreatedIdReceipt<T extends bigint | Hex = bigint> {
  id: T;
  transactionHash: Hex;
  blockHash: Hex;
  blockNumber: bigint;
  emitter: Address;
  eventName: string;
  logIndex: number;
  confirmations: number;
}

function selectEvent(abi: Abi, name: string): AbiEvent {
  if (!Array.isArray(abi) || !name) failReceipt(ERR_INVALID_REQUEST);
  const events = abi.filter((item): item is AbiEvent => item?.type === 'event' && item.name === name);
  const event = events[0];
  if (events.length !== 1 || event.anonymous || !Array.isArray(event.inputs)) failReceipt(ERR_INVALID_REQUEST);
  return event;
}

function validateIdField(event: AbiEvent, name: string, type: 'uint' | 'bytes32' = 'uint', preflight = false) {
  if (!name || (type !== 'uint' && type !== 'bytes32')) failReceipt(ERR_INVALID_REQUEST);
  if (!preflight && type === 'uint') return;
  const fields = event.inputs.filter(field => field?.name === name);
  if (fields.length !== 1 || (type === 'bytes32' ? fields[0].type !== type : !/^u?int\d*$/.test(fields[0].type))) {
    failReceipt(ERR_INVALID_REQUEST);
  }
}

export function assertValidCreatedIdEvent(
  abi: Abi,
  eventName: string,
  idField: string,
  idType: 'uint' | 'bytes32' = 'uint',
  requireFieldPresence = false,
): AbiEvent {
  const event = selectEvent(abi, eventName);
  validateIdField(event, idField, idType, requireFieldPresence);
  return event;
}

type EventRequest = CanonicalEventInput & Partial<CreatedIdInput | CreatedBytes32IdInput>;
const EVENT_REQUEST_FIELDS = /*#__PURE__*/ 'chainId emitter eventName confirmations logIndex idField idType allowZeroId'.split(' ') as readonly (keyof EventRequest)[];

function validateEventRequest<T extends EventRequest>(hash: Hex, input: T) {
  try {
    const meta = copyFields(input, EVENT_REQUEST_FIELDS) as T;
    // Copy the selected event and its nested parameters without cloning unrelated ABI entries.
    const request = structuredClone({ ...meta, abi: [selectEvent(input.abi, meta.eventName)] });
    const required = request.confirmations ?? 1;
    if (!isPosInt(request.chainId) || !isBytes32Hex(hash)
        || !isNonZeroAddress(request.emitter) || !isPosInt(required)
        || (request.logIndex !== undefined && !isNonNegInt(request.logIndex))) {
      failReceipt(ERR_INVALID_REQUEST);
    }
    const definition = request.abi[0];
    return { request, required, definition, topic: toEventSelector(definition) };
  } catch {
    failReceipt(ERR_INVALID_REQUEST);
  }
}

function validateCreatedIdRequest(hash: Hex, input: CreatedIdInput | CreatedBytes32IdInput) {
  const validated = validateEventRequest(hash, input);
  const { request, definition } = validated;
  validateIdField(definition, request.idField, request.idType);
  return { ...validated, idType: request.idType ?? 'uint' };
}

function decodeCreatedId(args: unknown, request: CreatedIdInput | CreatedBytes32IdInput,
  idType: 'uint' | 'bytes32'): bigint | Hex {
  if (!isRecord(args)) failReceipt(ERR_INVALID_ID);
  const value = args[request.idField];
  if (idType === 'bytes32') {
    if (!isBytes32Hex(value)) failReceipt(ERR_INVALID_ID);
    const id = low(value) as Hex;
    if (id === zeroHash && request.allowZeroId !== true) failReceipt(ERR_INVALID_ID);
    return id;
  }

  const integer = isNonNegInt(value) ? BigInt(value) : value;
  if (typeof integer !== 'bigint' || integer < 0n || (integer === 0n && request.allowZeroId !== true)) {
    failReceipt(ERR_INVALID_ID);
  }
  return integer;
}

/** Reads a single created ID event from a confirmed canonical transaction receipt. */
export function readCreatedId(client: PublicClient, hash: Hex, input: CreatedBytes32IdInput): Promise<CreatedIdReceipt<Hex>>;
export function readCreatedId(client: PublicClient, hash: Hex, input: CreatedIdInput): Promise<CreatedIdReceipt<bigint>>;
export function readCreatedId(client: PublicClient, hash: Hex,
  input: CreatedIdInput | CreatedBytes32IdInput): Promise<CreatedIdReceipt<bigint | Hex>>;
export async function readCreatedId(client: PublicClient, hash: Hex,
  input: CreatedIdInput | CreatedBytes32IdInput): Promise<CreatedIdReceipt<bigint | Hex>> {
  const [created] = await readCreatedIdRange(client, hash, input, 1, 1);
  return created;
}

/** Use after verifying that the RPC client serves the expected chain. */
export function readCreatedIdVerifiedChain(client: PublicClient, hash: Hex, input: CreatedBytes32IdInput): Promise<CreatedIdReceipt<Hex>>;
export function readCreatedIdVerifiedChain(client: PublicClient, hash: Hex, input: CreatedIdInput): Promise<CreatedIdReceipt<bigint>>;
export function readCreatedIdVerifiedChain(client: PublicClient, hash: Hex,
  input: CreatedIdInput | CreatedBytes32IdInput): Promise<CreatedIdReceipt<bigint | Hex>>;
export async function readCreatedIdVerifiedChain(client: PublicClient, hash: Hex,
  input: CreatedIdInput | CreatedBytes32IdInput): Promise<CreatedIdReceipt<bigint | Hex>> {
  const [created] = await readCreatedIdRange(client, hash, input, 1, 1, true);
  return created;
}

/** Read exactly two distinct numeric IDs in receipt log order. */
export async function readCreatedIdPair(client: PublicClient, hash: Hex,
  input: CreatedIdInput): Promise<[CreatedIdReceipt<bigint>, CreatedIdReceipt<bigint>]> {
  if (input?.idType !== undefined && input.idType !== 'uint') failReceipt(ERR_INVALID_REQUEST);
  const [first, second] = await readCreatedIdRange(client, hash, input, 2, 2);
  return [first as CreatedIdReceipt<bigint>, second as CreatedIdReceipt<bigint>];
}

export interface MultiEventCountOptions {
  readonly minCount?: number;
  readonly maxCount?: number;
}

/** Read distinct created IDs in receipt log order. */
export function readCreatedIds(client: PublicClient, hash: Hex,
  input: CreatedBytes32IdInput & MultiEventCountOptions): Promise<CreatedIdReceipt<Hex>[]>;
export function readCreatedIds(client: PublicClient, hash: Hex,
  input: CreatedIdInput & MultiEventCountOptions): Promise<CreatedIdReceipt<bigint>[]>;
export function readCreatedIds(client: PublicClient, hash: Hex,
  input: (CreatedIdInput | CreatedBytes32IdInput) & MultiEventCountOptions): Promise<CreatedIdReceipt<bigint | Hex>[]>;
export async function readCreatedIds(client: PublicClient, hash: Hex,
  input: (CreatedIdInput | CreatedBytes32IdInput) & MultiEventCountOptions): Promise<CreatedIdReceipt<bigint | Hex>[]> {
  const minCount = input?.minCount ?? 1;
  const maxCount = input?.maxCount;
  if (!isPosInt(minCount) || (maxCount !== undefined && !isIntInRange(maxCount, minCount))) {
    failReceipt(ERR_INVALID_REQUEST);
  }
  return readCreatedIdRange(client, hash, input, minCount, maxCount);
}

function normalizeBoundedMatches<T>(
  found: { value: T; logIndex: number }[],
  minCount: number,
  maxCount: number | undefined,
  requireDistinctValues: boolean,
): void {
  if (found.length < minCount) failReceipt('event_missing');
  if (maxCount !== undefined && found.length > maxCount) failReceipt(ERR_EVENT_AMBIGUOUS);
  if (found.some(log => !isNonNegInt(log.logIndex))) {
    failReceipt(ERR_RECEIPT_MISMATCH);
  }
  if (found.length > 1) {
    found.sort((a, b) => a.logIndex - b.logIndex);
    const seenValues = requireDistinctValues ? new Set<T>() : undefined;
    for (let i = 0; i < found.length; i++) {
      const item = found[i]!;
      if ((i > 0 && item.logIndex === found[i - 1]!.logIndex) || seenValues?.has(item.value)) failReceipt(ERR_EVENT_AMBIGUOUS);
      seenValues?.add(item.value);
    }
  }
}

async function readCreatedIdRange(
  client: PublicClient,
  hash: Hex,
  input: CreatedIdInput | CreatedBytes32IdInput,
  minCount: number,
  maxCount?: number,
  skipChainIdCheck = false,
): Promise<CreatedIdReceipt<bigint | Hex>[]> {
  const validated = validateCreatedIdRequest(hash, input);
  const { request, idType } = validated;
  const { found, receipt, confirmations } = await readEvents(client, hash, validated,
    args => decodeCreatedId(args, request, idType), undefined, skipChainIdCheck);
  normalizeBoundedMatches(found, minCount, maxCount, true);
  return found.map(({ value: id, logIndex }) => ({ id, transactionHash: receipt.transactionHash,
    blockHash: receipt.blockHash, blockNumber: receipt.blockNumber,
    emitter: request.emitter, eventName: request.eventName, logIndex, confirmations }));
}

/** Read one canonical event. With a log index, decode and check only that log. */
export async function readCanonicalEvent(client: PublicClient, hash: Hex,
  input: CanonicalEventInput): Promise<CanonicalEventReceipt> {
  const validated = validateEventRequest(hash, input);
  const { request } = validated;
  const { found, receipt, confirmations } = await readEvents(client, hash, validated, args => args, request.logIndex);
  return singleEvent({ found, receipt, confirmations }, request);
}

/** Read all matching canonical events from one receipt in ascending logIndex order. */
export async function readCanonicalEvents(
  client: PublicClient,
  hash: Hex,
  input: Omit<CanonicalEventInput, 'logIndex'> & MultiEventCountOptions,
): Promise<CanonicalEventReceipt[]> {
  const minCount = input?.minCount ?? 1;
  const maxCount = input?.maxCount;
  if (!isNonNegInt(minCount) || (maxCount !== undefined && !isIntInRange(maxCount, minCount))) {
    failReceipt(ERR_INVALID_REQUEST);
  }
  if (input && 'logIndex' in input && (input as { logIndex?: unknown }).logIndex !== undefined) {
    failReceipt(ERR_INVALID_REQUEST);
  }
  const validated = validateEventRequest(hash, input);
  const { request } = validated;
  const { found, receipt, confirmations } = await readEvents(client, hash, validated, args => args);
  normalizeBoundedMatches(found, minCount, maxCount, false);
  return found.map(({ value: args, logIndex }) =>
    toCanonicalEventReceipt(request, receipt, confirmations, logIndex, args));
}

function toCanonicalEventReceipt(
  request: CanonicalEventInput,
  receipt: TransactionReceipt,
  confirmations: number,
  logIndex: number,
  args: unknown,
): CanonicalEventReceipt {
  return {
    chainId: request.chainId,
    emitter: request.emitter,
    eventName: request.eventName,
    transactionHash: receipt.transactionHash,
    blockHash: receipt.blockHash,
    blockNumber: receipt.blockNumber,
    logIndex,
    confirmations,
    args,
  };
}

function singleEvent({ found, receipt, confirmations }: {
  found: { value: unknown; logIndex: number }[]; receipt: TransactionReceipt; confirmations: number;
}, request: CanonicalEventInput): CanonicalEventReceipt {
  normalizeBoundedMatches(found, 1, 1, false);
  const { value: args, logIndex } = found[0]!;
  return toCanonicalEventReceipt(request, receipt, confirmations, logIndex, args);
}

async function readEvents<T>(client: PublicClient, hash: Hex,
  validated: ReturnType<typeof validateEventRequest>,
  transform: (args: unknown) => T, requestedLogIndex?: number, skipChainIdCheck = false) {
  const { request, required } = validated;
  try {
    let receipt: TransactionReceipt;
    if (skipChainIdCheck) {
      receipt = await client.getTransactionReceipt({ hash });
    } else {
      const [chainIdRes, receiptRes] = await Promise.allSettled([
        client.getChainId(),
        client.getTransactionReceipt({ hash }),
      ]);
      if (unwrapSettled(chainIdRes) !== request.chainId) failReceipt('chain_mismatch');
      receipt = unwrapSettled(receiptRes);
    }
    if (!receipt || typeof receipt !== 'object' || typeof receipt.transactionHash !== 'string') {
      failReceipt(ERR_INVALID_RECEIPT);
    }
    if (low(receipt.transactionHash) !== low(hash)) failReceipt(ERR_RECEIPT_MISMATCH);
    if (!isBytes32Hex(receipt.blockHash)
      || typeof receipt.blockNumber !== 'bigint' || receipt.blockNumber < 0n
      || !isNonNegInt(receipt.transactionIndex)
      || !Array.isArray(receipt.logs)) {
      failReceipt(ERR_INVALID_RECEIPT);
    }
    const [headRes, canonicalRes] = await Promise.allSettled([
      client.getBlock({ blockTag: 'latest' }),
      client.getBlock({ blockNumber: receipt.blockNumber }),
    ]);
    const head = unwrapSettled(headRes);
    if (!isBytes32Hex(head?.hash) || typeof head.number !== 'bigint' || head.number < 0n) {
      failReceipt(ERR_RPC_UNAVAILABLE);
    }
    const depth = head.number - receipt.blockNumber + 1n;
    if (depth < BigInt(required)) failReceipt('not_confirmed');
    const canonical = unwrapSettled(canonicalRes);
    const placement = classifyReceiptPlacement(canonical, receipt);
    if (placement !== 'canonical') {
      failReceipt(placement === 'block_hash_unavailable' ? ERR_RPC_UNAVAILABLE
        : placement === ERR_ORPHANED ? ERR_ORPHANED : ERR_RECEIPT_MISMATCH);
    }
    const confirmedHead = head.number === receipt.blockNumber ? canonical : await client.getBlock({ blockNumber: head.number });
    if (!isBytes32Hex(confirmedHead?.hash)) failReceipt(ERR_RPC_UNAVAILABLE);
    if (low(confirmedHead.hash) !== low(head.hash)) failReceipt(ERR_ORPHANED);
    if (receipt.status === 'reverted') failReceipt('reverted');
    if (receipt.status !== 'success') failReceipt(ERR_INVALID_RECEIPT);
    return { found: scanReceiptEvents(receipt, validated, transform, requestedLogIndex), receipt, confirmations: Number(depth) };
  } catch (error) {
    if (error instanceof AvaReceiptError) throw error;
    if (isReceiptNotFound(error) || (error instanceof BaseError && isReceiptNotFound(error.walk(isReceiptNotFound)))) {
      failReceipt('not_mined');
    }
    failReceipt(ERR_RPC_UNAVAILABLE);
  }
}

function scanReceiptEvents<T>(receipt: TransactionReceipt,
  { request, topic }: ReturnType<typeof validateEventRequest>,
  transform: (args: unknown) => T, requestedLogIndex?: number) {
  if (!Array.isArray(receipt.logs)) failReceipt(ERR_INVALID_RECEIPT);
  const txHash = low(receipt.transactionHash), bHash = low(receipt.blockHash), emitter = low(request.emitter);
  const abi: Abi = request.abi;
  const found: { value: T; logIndex: number }[] = [];
  for (const log of receipt.logs) {
    if (!log || typeof log.address !== 'string' || !Array.isArray(log.topics)
      || (log.topics.length > 0 && typeof log.topics[0] !== 'string')) {
      failReceipt(ERR_INVALID_RECEIPT);
    }
    if (requestedLogIndex !== undefined && log.logIndex !== requestedLogIndex) continue;
    if (low(log.address) !== emitter || !log.topics[0] || low(log.topics[0]) !== topic) continue;
    let decoded;
    try { decoded = decodeEventLog({ abi, data: log.data, topics: log.topics, strict: true }); }
    catch { failReceipt(ERR_INVALID_RECEIPT); }
    if (log.removed || typeof log.blockHash !== 'string' || low(log.blockHash) !== bHash || log.blockNumber !== receipt.blockNumber
        || typeof log.transactionHash !== 'string' || low(log.transactionHash) !== txHash || log.logIndex === null) {
      failReceipt(ERR_RECEIPT_MISMATCH);
    }
    found.push({ value: transform(decoded.args), logIndex: log.logIndex });
  }
  return found;
}

export interface BroadcastIntentInput {
  chainId: number;
  account: Address;
  call: AvaCall;
  confirmations?: number;
  event?: Pick<CanonicalEventInput, 'emitter' | 'abi' | 'eventName' | 'logIndex'>;
}

export type BroadcastIntentObservation = { hash: Hex } & (
  | { status: 'confirmed' | 'reverted'; receipt: TransactionReceipt; point: CanonicalSnapshot['point'];
      confirmations: number; event?: CanonicalEventReceipt }
  | { status: 'pending'; code: 'not_mined' | 'not_confirmed' }
  | { status: 'unavailable'; code: 'transaction_missing' | 'receipt_missing' | 'rpc_unavailable' }
  | { status: 'orphaned'; code: 'orphaned' }
  | { status: 'mismatch'; code: 'intent_mismatch' | 'chain_mismatch' | 'invalid_request' | 'invalid_receipt'
      | 'receipt_mismatch' | 'event_missing' | 'event_ambiguous' }
);

/**
 * Check the transaction's chain, sender, destination, calldata and value before accepting its receipt.
 * Provide an emitter and event definition when a successful call is expected to emit a specific event.
 */
export async function observeBroadcastIntent(client: PublicClient, hash: Hex,
  input: BroadcastIntentInput): Promise<BroadcastIntentObservation> {
  let expected: BroadcastIntentInput;
  let event: ReturnType<typeof validateEventRequest> | undefined;
  let depth: number;
  try {
    if (!input || typeof input !== 'object') return { hash, status: 'mismatch', code: 'invalid_request' };
    const rawCall = input.call;
    if (!rawCall || typeof rawCall !== 'object') return { hash, status: 'mismatch', code: 'invalid_request' };
    const callValue = rawCall.value;
    const confirmations = input.confirmations;
    expected = {
      chainId: input.chainId,
      account: input.account,
      call: {
        to: rawCall.to,
        data: rawCall.data,
        ...(callValue !== undefined ? { value: callValue } : {}),
      },
      ...(confirmations !== undefined ? { confirmations } : {}),
    };
    depth = expected.confirmations ?? 1;
    if (!isBytes32Hex(hash) || !Number.isSafeInteger(expected.chainId) || expected.chainId < 1
      || !isAddress(expected.account) || !isAddress(expected.call.to)
      || !isHexString(expected.call.data)
      || (expected.call.value !== undefined && (typeof expected.call.value !== 'bigint' || expected.call.value < 0n))
      || !Number.isSafeInteger(depth) || depth < 1) {
      return { hash, status: 'mismatch', code: 'invalid_request' };
    }
    if (input.event !== undefined) {
      event = validateEventRequest(hash, { ...input.event, chainId: expected.chainId, confirmations: depth });
    }
  } catch {
    return { hash, status: 'mismatch', code: 'invalid_request' };
  }

  try {
    const [chainIdRes, txRes, receiptRes, headRes] = await Promise.allSettled([
      Promise.resolve().then(() => client.getChainId()),
      Promise.resolve().then(() => client.getTransaction({ hash })),
      Promise.resolve().then(() => client.getTransactionReceipt({ hash })),
      Promise.resolve().then(() => client.getBlock({ blockTag: 'latest' })),
    ]);
    if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
    if (chainIdRes.value !== expected.chainId) return { hash, status: 'mismatch', code: 'chain_mismatch' };
    if (txRes.status === 'rejected') throw txRes.reason;
    const transaction = txRes.value;
    const comparableHash = hash.toLowerCase();
    if (!transaction || typeof transaction.hash !== 'string' || typeof transaction.from !== 'string'
      || transaction.hash.toLowerCase() !== comparableHash || transaction.from.toLowerCase() !== expected.account.toLowerCase()
      || (transaction.to !== undefined && transaction.to !== null && typeof transaction.to !== 'string')
      || typeof transaction.input !== 'string' || typeof transaction.value !== 'bigint'
      || (transaction.chainId !== undefined && transaction.chainId !== expected.chainId)
      || !matchesCall({ to: transaction.to, data: transaction.input, value: transaction.value }, expected.call)) {
      return { hash, status: 'mismatch', code: 'intent_mismatch' };
    }
    if (transaction.blockNumber === null && transaction.blockHash === null && transaction.transactionIndex === null) {
      return { hash, status: 'pending', code: 'not_mined' };
    }
    if (headRes.status === 'rejected') return { hash, status: 'unavailable', code: 'rpc_unavailable' };
    const isValidHead = (b: { hash?: unknown; number?: unknown; timestamp?: unknown } | null | undefined): b is { hash: Hex; number: bigint; timestamp: bigint } =>
      isBytes32Hex(b?.hash) && typeof b.number === 'bigint' && b.number >= 0n && typeof b.timestamp === 'bigint';
    let head = headRes.value;
    if (!isValidHead(head)) {
      return { hash, status: 'unavailable', code: 'rpc_unavailable' };
    }
    if (receiptRes.status === 'rejected') throw receiptRes.reason;
    const receipt = receiptRes.value;
    const verifyHead = async (outcome: BroadcastIntentObservation): Promise<BroadcastIntentObservation> => {
      let currentBlock: Awaited<ReturnType<PublicClient['getBlock']>>;
      try {
        currentBlock = await client.getBlock({ blockNumber: head.number });
      } catch {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      }
      if (!isBytes32Hex(currentBlock?.hash) || currentBlock.number !== head.number) {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      }
      if (currentBlock.hash.toLowerCase() !== head.hash.toLowerCase()) return { hash, status: 'orphaned', code: 'orphaned' };
      return outcome;
    };
    if (!receipt || !Number.isSafeInteger(receipt.transactionIndex) || receipt.transactionIndex < 0
      || !receiptMatchesTransaction(transaction, receipt, hash)) {
      return await verifyHead({ hash, status: 'mismatch', code: 'receipt_mismatch' });
    }
    if (!isBytes32Hex(receipt.blockHash) || typeof receipt.blockNumber !== 'bigint' || receipt.blockNumber < 0n) {
      return await verifyHead({ hash, status: 'mismatch', code: 'invalid_receipt' });
    }
    if (head.number < receipt.blockNumber) {
      try {
        head = await client.getBlock({ blockTag: 'latest' });
      } catch {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      }
      if (!isValidHead(head)) {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      }
      if (head.number < receipt.blockNumber) {
        return await verifyHead({ hash, status: 'pending', code: 'not_confirmed' });
      }
    }
    const sameBlock = receipt.blockNumber === head.number;
    let placement: ReturnType<typeof classifyReceiptPlacement>;
    if (sameBlock) {
      let block: Awaited<ReturnType<PublicClient['getBlock']>>;
      try {
        block = await client.getBlock({ blockNumber: receipt.blockNumber });
      } catch {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      }
      if (!isBytes32Hex(block?.hash)) return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      if (block.hash.toLowerCase() !== head.hash.toLowerCase()) return { hash, status: 'orphaned', code: 'orphaned' };
      placement = classifyReceiptPlacement(block, receipt);
    } else {
      placement = await readReceiptPlacement(client, receipt);
    }
    let outcome: BroadcastIntentObservation;
    if (placement === 'block_hash_unavailable') {
      outcome = { hash, status: 'unavailable', code: 'rpc_unavailable' };
    } else if (placement === 'orphaned') {
      outcome = { hash, status: 'orphaned', code: 'orphaned' };
    } else if (placement !== 'canonical') {
      outcome = { hash, status: 'mismatch', code: 'receipt_mismatch' };
    } else {
      const confirmations = head.number - receipt.blockNumber + 1n;
      if (confirmations < BigInt(depth)) {
        outcome = { hash, status: 'pending', code: 'not_confirmed' };
      } else {
        const point = { blockHash: receipt.blockHash, requireCanonical: true as const };
        const result = { hash, receipt, point, confirmations: Number(confirmations) };
        if (receipt.status === 'reverted') {
          outcome = { ...result, status: 'reverted' };
        } else if (receipt.status !== 'success') {
          outcome = { hash, status: 'mismatch', code: 'invalid_receipt' };
        } else if (!event) {
          outcome = { ...result, status: 'confirmed' };
        } else {
          try {
            const found = scanReceiptEvents(receipt, event, args => args, event.request.logIndex);
            outcome = { ...result, status: 'confirmed',
              event: singleEvent({ found, receipt, confirmations: result.confirmations }, event.request) };
          } catch (error) {
            if (error instanceof AvaReceiptError && (error.code === 'event_missing' || error.code === 'event_ambiguous'
              || error.code === 'receipt_mismatch' || error.code === 'invalid_receipt')) {
              outcome = { hash, status: 'mismatch', code: error.code };
            } else {
              throw error;
            }
          }
        }
      }
    }
    return sameBlock ? outcome : await verifyHead(outcome);
  } catch (error) {
    const cause = error instanceof BaseError
      ? error.walk(item => item instanceof TransactionNotFoundError || item instanceof TransactionReceiptNotFoundError)
      : error;
    if (cause instanceof TransactionNotFoundError) return { hash, status: 'unavailable', code: 'transaction_missing' };
    if (cause instanceof TransactionReceiptNotFoundError) return { hash, status: 'unavailable', code: 'receipt_missing' };
    return { hash, status: 'unavailable', code: 'rpc_unavailable' };
  }
}
