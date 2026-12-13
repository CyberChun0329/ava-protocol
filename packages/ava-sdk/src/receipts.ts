import { BaseError, TransactionNotFoundError, TransactionReceiptNotFoundError, decodeEventLog, isAddress, toEventSelector, zeroHash,
  type Abi, type AbiEvent, type Address, type Hex, type PublicClient, type TransactionReceipt } from 'viem';
import type { AvaCall } from './index.js';
import type { CanonicalSnapshot } from './read-point.js';
import { matchesCall } from './signed-intent.js';
import { classifyReceiptPlacement, readReceiptPlacement, receiptMatchesTransaction } from './receipt-placement.js';
import { copyFields, isBytes32Hex, isHexString, isNonZeroAddress } from './validation.js';

export type ReceiptErrorCode = 'invalid_request' | 'chain_mismatch' | 'not_mined' | 'not_confirmed'
  | 'reverted' | 'orphaned' | 'invalid_receipt' | 'receipt_mismatch' | 'helper_mismatch'
  | 'event_missing' | 'event_ambiguous' | 'invalid_id' | 'rpc_unavailable';
export class AvaReceiptError extends Error {
  readonly name = 'AvaReceiptError';
  constructor(readonly code: ReceiptErrorCode) { super(`AVA receipt ${code}`); }
}
function failReceipt(code: ReceiptErrorCode): never { throw new AvaReceiptError(code); }
const isPosInt = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 1;
const isNonNegInt = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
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
  if (!Array.isArray(abi) || !name) failReceipt('invalid_request');
  const events = abi.filter((item): item is AbiEvent => item?.type === 'event' && item.name === name);
  const event = events[0];
  if (events.length !== 1 || event.anonymous || !Array.isArray(event.inputs)) failReceipt('invalid_request');
  return event;
}

function validateIdField(event: AbiEvent, name: string, type: 'uint' | 'bytes32' = 'uint', preflight = false) {
  if (!name || (type !== 'uint' && type !== 'bytes32')) failReceipt('invalid_request');
  if (!preflight && type === 'uint') return;
  const fields = event.inputs.filter(field => field?.name === name);
  if (fields.length !== 1 || (type === 'bytes32' ? fields[0].type !== type : !/^u?int\d*$/.test(fields[0].type))) {
    failReceipt('invalid_request');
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

function validateEventRequest<T extends EventRequest>(hash: Hex, input: T) {
  try {
    const { abi, ...meta } = input;
    copyFields(input, [
      'chainId', 'emitter', 'eventName', 'confirmations', 'logIndex', 'idField', 'idType', 'allowZeroId',
    ], meta);
    // Copy the selected event and its nested parameters without cloning unrelated ABI entries.
    const request = structuredClone({ ...meta, abi: [selectEvent(abi, meta.eventName)] });
    const required = request.confirmations ?? 1;
    if (!isPosInt(request.chainId) || !isBytes32Hex(hash)
        || !isNonZeroAddress(request.emitter) || !isPosInt(required)
        || (request.logIndex !== undefined && !isNonNegInt(request.logIndex))) {
      failReceipt('invalid_request');
    }
    const definition = request.abi[0];
    return { request, required, definition, topic: toEventSelector(definition) };
  } catch {
    failReceipt('invalid_request');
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
  if (!args || typeof args !== 'object' || Array.isArray(args)) failReceipt('invalid_id');
  const value = (args as Record<string, unknown>)[request.idField];
  if (idType === 'bytes32') {
    if (!isBytes32Hex(value)) failReceipt('invalid_id');
    const id = value.toLowerCase() as Hex;
    if (id === zeroHash && request.allowZeroId !== true) failReceipt('invalid_id');
    return id;
  }

  const integer = isNonNegInt(value) ? BigInt(value) : value;
  if (typeof integer !== 'bigint' || integer < 0n || (integer === 0n && request.allowZeroId !== true)) {
    failReceipt('invalid_id');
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
  if (input?.idType !== undefined && input.idType !== 'uint') failReceipt('invalid_request');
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
  if (!isPosInt(minCount)
    || (maxCount !== undefined && (!Number.isSafeInteger(maxCount) || maxCount < minCount))) {
    failReceipt('invalid_request');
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
  if (maxCount !== undefined && found.length > maxCount) failReceipt('event_ambiguous');
  if (found.some(log => !isNonNegInt(log.logIndex))) {
    failReceipt('receipt_mismatch');
  }
  if (found.length > 1) {
    found.sort((a, b) => a.logIndex - b.logIndex);
    const seenValues = requireDistinctValues ? new Set<T>() : undefined;
    for (let i = 0; i < found.length; i++) {
      const item = found[i]!;
      if (i > 0 && item.logIndex === found[i - 1]!.logIndex) failReceipt('event_ambiguous');
      if (seenValues) {
        if (seenValues.has(item.value)) failReceipt('event_ambiguous');
        seenValues.add(item.value);
      }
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
  if (!isNonNegInt(minCount)
    || (maxCount !== undefined && (!Number.isSafeInteger(maxCount) || maxCount < minCount))) {
    failReceipt('invalid_request');
  }
  if (input && 'logIndex' in input && (input as { logIndex?: unknown }).logIndex !== undefined) {
    failReceipt('invalid_request');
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
      if (chainIdRes.status === 'rejected') throw chainIdRes.reason;
      if (chainIdRes.value !== request.chainId) failReceipt('chain_mismatch');
      if (receiptRes.status === 'rejected') throw receiptRes.reason;
      receipt = receiptRes.value;
    }
    const transactionHash = hash.toLowerCase();
    if (receipt.transactionHash.toLowerCase() !== transactionHash) failReceipt('receipt_mismatch');
    if (!isBytes32Hex(receipt.blockHash) || !isNonNegInt(receipt.transactionIndex)) {
      failReceipt('invalid_receipt');
    }
    const [headRes, canonicalRes] = await Promise.allSettled([
      client.getBlockNumber({ cacheTime: 0 }),
      client.getBlock({ blockNumber: receipt.blockNumber }),
    ]);
    if (headRes.status === 'rejected') throw headRes.reason;
    const head = headRes.value;
    if (head < receipt.blockNumber || head - receipt.blockNumber + 1n < BigInt(required)) {
      failReceipt('not_confirmed');
    }
    if (canonicalRes.status === 'rejected') throw canonicalRes.reason;
    const canonical = canonicalRes.value;
    const placement = classifyReceiptPlacement(canonical, receipt);
    if (placement !== 'canonical') {
      failReceipt(placement === 'block_hash_unavailable' ? 'rpc_unavailable'
        : placement === 'orphaned' ? 'orphaned' : 'receipt_mismatch');
    }
    if (receipt.status === 'reverted') failReceipt('reverted');
    if (receipt.status !== 'success') failReceipt('invalid_receipt');
    const found = scanReceiptEvents(receipt, validated, transform, requestedLogIndex);
    const confirmations = Number(head - receipt.blockNumber + 1n);
    return { found, receipt, confirmations };
  } catch (error) {
    if (error instanceof AvaReceiptError) throw error;
    if (error instanceof TransactionReceiptNotFoundError || (error instanceof BaseError
      && error.walk(item => item instanceof TransactionReceiptNotFoundError) instanceof TransactionReceiptNotFoundError)) {
      failReceipt('not_mined');
    }
    failReceipt('rpc_unavailable');
  }
}

function scanReceiptEvents<T>(receipt: TransactionReceipt,
  { request, topic }: ReturnType<typeof validateEventRequest>,
  transform: (args: unknown) => T, requestedLogIndex?: number) {
  const transactionHash = receipt.transactionHash.toLowerCase();
  const blockHash = receipt.blockHash.toLowerCase();
  const emitter = request.emitter.toLowerCase();
  const abi: Abi = request.abi;
  const found: { value: T; logIndex: number }[] = [];
  for (const log of receipt.logs) {
    if (requestedLogIndex !== undefined && log.logIndex !== requestedLogIndex) continue;
    if (log.address.toLowerCase() !== emitter) continue;
    if (log.topics[0]?.toLowerCase() !== topic) continue;
    let decoded;
    try { decoded = decodeEventLog({ abi, data: log.data, topics: log.topics, strict: true }); }
    catch { failReceipt('invalid_receipt'); }
    if (log.removed || log.blockHash?.toLowerCase() !== blockHash || log.blockNumber !== receipt.blockNumber
        || log.transactionHash?.toLowerCase() !== transactionHash || log.logIndex === null) {
      failReceipt('receipt_mismatch');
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
    if (transaction.hash.toLowerCase() !== comparableHash || transaction.from.toLowerCase() !== expected.account.toLowerCase()
      || typeof transaction.input !== 'string' || typeof transaction.value !== 'bigint'
      || (transaction.chainId !== undefined && transaction.chainId !== expected.chainId)
      || !matchesCall({ to: transaction.to, data: transaction.input, value: transaction.value }, expected.call)) {
      return { hash, status: 'mismatch', code: 'intent_mismatch' };
    }
    if (transaction.blockNumber === null && transaction.blockHash === null && transaction.transactionIndex === null) {
      return { hash, status: 'pending', code: 'not_mined' };
    }
    if (headRes.status === 'rejected') return { hash, status: 'unavailable', code: 'rpc_unavailable' };
    let head = headRes.value;
    if (!head?.hash || head.number === null || typeof head.timestamp !== 'bigint') {
      return { hash, status: 'unavailable', code: 'rpc_unavailable' };
    }
    if (receiptRes.status === 'rejected') throw receiptRes.reason;
    const receipt = receiptRes.value;
    const verifyHead = async (outcome: BroadcastIntentObservation): Promise<BroadcastIntentObservation> => {
      let currentHash: Hex | null | undefined;
      try {
        currentHash = (await client.getBlock({ blockNumber: head.number! }))?.hash;
      } catch {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      }
      if (!currentHash) return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      if (currentHash.toLowerCase() !== head.hash!.toLowerCase()) return { hash, status: 'orphaned', code: 'orphaned' };
      return outcome;
    };
    if (!Number.isSafeInteger(receipt.transactionIndex) || receipt.transactionIndex < 0
      || !receiptMatchesTransaction(transaction, receipt, hash)) {
      return await verifyHead({ hash, status: 'mismatch', code: 'receipt_mismatch' });
    }
    if (typeof receipt.blockNumber === 'bigint' && head.number < receipt.blockNumber) {
      try {
        head = await client.getBlock({ blockTag: 'latest' });
      } catch {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
      }
      if (!head?.hash || head.number === null || typeof head.timestamp !== 'bigint') {
        return { hash, status: 'unavailable', code: 'rpc_unavailable' };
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
      if (!block?.hash) return { hash, status: 'unavailable', code: 'rpc_unavailable' };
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
