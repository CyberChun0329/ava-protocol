import { toHex, type Abi, type Address, type Hex, type PublicClient } from 'viem';
import type { AvaCall, AvaSdk } from './index.js';
import { observeBroadcastIntent } from './receipts.js';
import {
  hasUrlCredentials,
  isAllowedHttpUrl,
  isBytes32Hex,
  isHexString,
  isIntInRange,
  isNonZeroAddress,
  isRecord as isPlainRecord,
  MAX_TIMER_MS,
  nowMs,
  raceWithAbort,
  sleepUntilAborted,
} from './validation.js';

export interface Eip5792WalletProvider {
  request(args: { method: string; params?: readonly unknown[] }): Promise<unknown>;
}
export type Eip1193WalletProvider = Eip5792WalletProvider;

export interface WalletChainCapabilities {
  readonly atomic?: { readonly status?: 'supported' | 'ready' | 'unsupported' };
  readonly paymasterService?: { readonly supported?: boolean };
  readonly [capability: string]: unknown;
}

export interface PaymasterCapabilityInput {
  /** ERC-7677 paymaster service URL (HTTPS required; loopback HTTP permitted for local testing). */
  readonly url: string;
  /** Optional provider-specific policy/context object forwarded inside capabilities.paymasterService.context. */
  readonly context?: Record<string, unknown>;
}

export interface BrowserTransactionOptions {
  readonly chainId: number;
  readonly account: Address;
  readonly call: AvaCall;
  /** Supply an AvaSdk to require successful simulation before asking the wallet to send. */
  readonly sdk?: AvaSdk;
  /** Optional application ABI for simulation error decoding. */
  readonly applicationAbi?: Abi;
  /** Minimum confirmations verified by observeBroadcastIntent (default 1). */
  readonly confirmations?: number;
}

export interface WalletBatchCallOptions {
  /** Expected chain ID encoded as EIP-5792 hex chainId. */
  chainId: number;
  /** Optional sender account address for wallet_sendCalls. */
  from?: Address;
  /** Require atomic execution in wallet_sendCalls v2 (default false). */
  atomicRequired?: boolean;
  /** Optional EIP-5792 wallet capabilities payload (e.g. paymasterService). */
  capabilities?: Record<string, unknown>;
}

export interface WalletBatchReceipt {
  readonly transactionHash: Hex;
  readonly blockHash: Hex;
  readonly blockNumber: Hex;
  readonly status: Hex;
}

export type WalletBatchFailureKind = 'offchain' | 'reverted' | 'partial_revert';

export interface WalletBatchStatus {
  readonly id: string;
  readonly status: 'pending' | 'confirmed' | 'failed';
  readonly rawStatus: string | number;
  readonly failureKind?: WalletBatchFailureKind;
  readonly atomic?: boolean;
  readonly receipts: readonly WalletBatchReceipt[];
}

export interface GetWalletBatchStatusOptions {
  /** Optional expected chain ID verified when the wallet returns a chainId field. */
  expectedChainId?: number;
}

export interface WaitForWalletBatchOptions extends GetWalletBatchStatusOptions {
  /** Polling interval in milliseconds (default 1_000). */
  pollIntervalMs?: number;
  /** Maximum wait duration in milliseconds (default 60_000). */
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface WalletBatchSendResult {
  readonly id: string;
  readonly capabilities?: Record<string, unknown>;
}

const HEX_QUANTITY_RE = /^0x[0-9a-fA-F]{1,64}$/;
const isHexQuantity = (value: unknown): value is Hex => typeof value === 'string' && HEX_QUANTITY_RE.test(value);

function assertPositiveInt(value: unknown, message: string, max?: number): void {
  if (!isIntInRange(value, 1, max)) throw new (max !== undefined ? RangeError : Error)(message);
}

function assertValidWalletCall(call: AvaCall, prefix: string): void {
  if (!call || !isNonZeroAddress(call.to) || !isHexString(call.data)) {
    throw new Error(`Invalid ${prefix} target or calldata`);
  }
  if (call.value !== undefined && (typeof call.value !== 'bigint' || call.value < 0n)) {
    throw new Error(`Invalid ${prefix} value`);
  }
}

function validateBatchCalls(calls: readonly AvaCall[]): readonly { to: Address; data: Hex; value?: Hex }[] {
  if (!Array.isArray(calls) || calls.length === 0) throw new Error('At least one call is required');
  const encoded = new Array<{ to: Address; data: Hex; value?: Hex }>(calls.length);
  for (let i = 0; i < calls.length; i += 1) {
    if (!Object.hasOwn(calls, i)) throw new Error('Invalid batch call target or calldata');
    const call = calls[i]!;
    assertValidWalletCall(call, 'batch call');
    encoded[i] = {
      to: call.to,
      data: call.data,
      ...(call.value !== undefined ? { value: toHex(call.value) } : {}),
    };
  }
  return encoded;
}

function copySafeOwnProperties(target: Record<string, unknown>, source: Record<string, unknown>): void {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    target[key] = source[key];
  }
}

function isJsonRpcInvalidParamsError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const rec = error as { code?: unknown; cause?: unknown };
  if (rec.code !== undefined) return rec.code === -32602;
  return Boolean(rec.cause && typeof rec.cause === 'object' && (rec.cause as { code?: unknown }).code === -32602);
}

const FAILURE_KINDS: Record<number, WalletBatchFailureKind> = {
  4: 'offchain',
  5: 'reverted',
  6: 'partial_revert',
};

function normalizeBatchStatus(raw: unknown, id: string, expectedChainId?: number): WalletBatchStatus {
  if (!isPlainRecord(raw)) throw new Error('Invalid wallet_getCallsStatus response');
  if (raw.id !== undefined && (typeof raw.id !== 'string' || raw.id !== id)) {
    throw new Error('wallet_getCallsStatus batch ID mismatch');
  }
  if (expectedChainId !== undefined && raw.chainId !== undefined
    && (!isHexQuantity(raw.chainId) || BigInt(raw.chainId) !== BigInt(expectedChainId))) {
    throw new Error('wallet_getCallsStatus chain ID mismatch');
  }

  const rawStatus = raw.status;
  let status: WalletBatchStatus['status'] | undefined;
  let failureKind: WalletBatchFailureKind | undefined;
  if (typeof rawStatus === 'number') {
    if (Number.isInteger(rawStatus)) {
      const cls = Math.floor(rawStatus / 100);
      if (cls === 1) status = 'pending';
      else if (cls === 2) status = 'confirmed';
      else if (FAILURE_KINDS[cls]) { status = 'failed'; failureKind = FAILURE_KINDS[cls]; }
    }
  } else if (rawStatus === 'CONFIRMED') {
    status = 'confirmed';
  } else if (rawStatus === 'PENDING') {
    status = 'pending';
  } else if (typeof rawStatus === 'string' && /(?:FAIL|REVERT|REJECT)/i.test(rawStatus)) {
    status = 'failed';
  }
  if (!status) throw new Error(`Unrecognised wallet_getCallsStatus status: ${String(rawStatus)}`);

  const badReceipt = 'Invalid receipt in wallet_getCallsStatus response';
  if (raw.receipts !== undefined && !Array.isArray(raw.receipts)) throw new Error(badReceipt);
  const receipts: WalletBatchReceipt[] = [];
  if (Array.isArray(raw.receipts)) {
    for (let i = 0; i < raw.receipts.length; i += 1) {
      if (!Object.hasOwn(raw.receipts, i)) throw new Error(badReceipt);
      const item = raw.receipts[i];
      if (!isPlainRecord(item) || !isBytes32Hex(item.transactionHash) || !isBytes32Hex(item.blockHash)
        || !isHexQuantity(item.blockNumber) || !isHexQuantity(item.status)) {
        throw new Error(badReceipt);
      }
      receipts.push({
        transactionHash: item.transactionHash,
        blockHash: item.blockHash,
        blockNumber: item.blockNumber,
        status: item.status,
      });
    }
  }

  if (status === 'confirmed') {
    if (receipts.length === 0) {
      throw new Error('Confirmed wallet_getCallsStatus response requires at least one receipt');
    }
    if (receipts.some(r => BigInt(r.status) !== 1n)) {
      throw new Error('Confirmed wallet_getCallsStatus response contains a reverted receipt');
    }
  }

  return {
    id,
    status,
    rawStatus: rawStatus as string | number,
    ...(failureKind !== undefined ? { failureKind } : {}),
    ...(typeof raw.atomic === 'boolean' ? { atomic: raw.atomic } : {}),
    receipts,
  };
}

/**
 * Read EIP-5792 capabilities for this chain. Chain-specific values override `0x0` defaults.
 * Retry with the legacy `[account]` parameters if the wallet returns JSON-RPC `-32602`.
 */
export async function getWalletCapabilities(
  wallet: Eip5792WalletProvider,
  account: Address,
  chainId: number,
): Promise<WalletChainCapabilities> {
  if (!isNonZeroAddress(account)) throw new Error('Invalid account address');
  assertPositiveInt(chainId, 'Invalid chain ID');
  const chainHex = toHex(chainId).toLowerCase();
  let raw: unknown;
  try {
    raw = await wallet.request({ method: 'wallet_getCapabilities', params: [account, [chainHex]] });
  } catch (error) {
    if (!isJsonRpcInvalidParamsError(error)) throw error;
    raw = await wallet.request({ method: 'wallet_getCapabilities', params: [account] });
  }
  if (!isPlainRecord(raw)) return {};
  const expectedChainBig = BigInt(chainId);
  let globalCaps: Record<string, unknown> | undefined;
  let chainCaps: Record<string, unknown> | undefined;
  for (const key of Object.keys(raw)) {
    if (!isHexQuantity(key)) continue;
    const value = raw[key];
    if (!isPlainRecord(value)) continue;
    const keyBig = BigInt(key);
    if (keyBig === 0n) globalCaps = value;
    else if (keyBig === expectedChainBig) chainCaps = value;
  }
  const merged: Record<string, unknown> = {};
  if (globalCaps) copySafeOwnProperties(merged, globalCaps);
  if (chainCaps) copySafeOwnProperties(merged, chainCaps);
  return merged as WalletChainCapabilities;
}

/** Build a validated ERC-7677 paymasterService capability object for EIP-5792 wallet_sendCalls. */
export function buildPaymasterCapability(input: PaymasterCapabilityInput): {
  readonly paymasterService: { readonly url: string; readonly context?: Record<string, unknown> };
} {
  if (!input || typeof input.url !== 'string' || input.url.length === 0) {
    throw new Error('Paymaster URL is required');
  }
  let parsed: URL;
  try { parsed = new URL(input.url); } catch { throw new Error('Invalid paymaster URL'); }
  if (hasUrlCredentials(parsed)) throw new Error('Paymaster URL must not embed credentials');
  if (!isAllowedHttpUrl(parsed)) {
    throw new Error('Paymaster URL must use HTTPS (or loopback HTTP for local testing)');
  }
  if (input.context !== undefined && !isPlainRecord(input.context)) {
    throw new Error('Invalid paymaster capability context');
  }
  return {
    paymasterService: {
      url: parsed.toString(),
      ...(input.context !== undefined ? { context: input.context } : {}),
    },
  };
}

/**
 * Send through an EIP-1193 browser wallet using `eth_sendTransaction`, then check the returned hash
 * with `observeBroadcastIntent`. Supply an SDK instance to require simulation before broadcast.
 */
export async function sendBrowserTransaction(
  client: PublicClient,
  wallet: Eip1193WalletProvider,
  options: BrowserTransactionOptions,
): Promise<Awaited<ReturnType<typeof observeBroadcastIntent>>> {
  const { chainId, account, call, sdk, applicationAbi, confirmations = 1 } = options;
  assertPositiveInt(chainId, 'Invalid chain ID');
  assertPositiveInt(confirmations, 'Invalid confirmations');
  if (!isNonZeroAddress(account)) throw new Error('Invalid sender account');
  assertValidWalletCall(call, 'call');
  // Use the same call for simulation, broadcast and receipt verification.
  const pinnedCall: AvaCall = {
    to: call.to,
    data: call.data,
    ...(call.value !== undefined ? { value: call.value } : {}),
  };
  if (sdk && sdk.deployment.chainId !== chainId) throw new Error('AVA chain mismatch');
  // Check the RPC client and wallet chain IDs before sending.
  const [rpcChainRes, walletChainRes] = await Promise.allSettled([
    client.getChainId(),
    wallet.request({ method: 'eth_chainId' }),
  ]);
  if (rpcChainRes.status === 'rejected') throw rpcChainRes.reason;
  if (rpcChainRes.value !== chainId) throw new Error('AVA chain mismatch');
  if (walletChainRes.status === 'rejected') throw walletChainRes.reason;
  const walletChainRaw = walletChainRes.value;
  if (!isHexQuantity(walletChainRaw) || BigInt(walletChainRaw) !== BigInt(chainId)) {
    throw new Error('Wallet chain mismatch');
  }
  if (sdk) {
    await sdk.simulate(client, account, pinnedCall, applicationAbi);
  }
  const txHash = await wallet.request({
    method: 'eth_sendTransaction',
    params: [{
      from: account,
      to: pinnedCall.to,
      data: pinnedCall.data,
      ...(pinnedCall.value !== undefined ? { value: toHex(pinnedCall.value) } : {}),
    }],
  });
  if (!isBytes32Hex(txHash)) throw new Error('Invalid eth_sendTransaction hash response');
  return observeBroadcastIntent(client, txHash, { chainId, account, call: pinnedCall, confirmations });
}

/**
 * Ask an EIP-5792 wallet to submit a batch using `wallet_sendCalls`.
 * Use the returned batch ID with `getWalletBatchStatus`.
 */
export async function sendWalletBatchCalls(
  wallet: Eip5792WalletProvider,
  calls: readonly AvaCall[],
  options: WalletBatchCallOptions,
): Promise<WalletBatchSendResult> {
  assertPositiveInt(options.chainId, 'Invalid chain ID');
  if (options.from !== undefined && !isNonZeroAddress(options.from)) {
    throw new Error('Invalid sender address');
  }
  let sanitizedCapabilities: Record<string, unknown> | undefined;
  if (options.capabilities !== undefined) {
    if (!isPlainRecord(options.capabilities)) {
      throw new Error('Invalid wallet batch capabilities');
    }
    sanitizedCapabilities = { ...options.capabilities };
    if (sanitizedCapabilities.paymasterService !== undefined) {
      const rawPm = sanitizedCapabilities.paymasterService;
      if (!isPlainRecord(rawPm)) {
        throw new Error('Invalid paymasterService capability');
      }
      if (rawPm.optional !== undefined && typeof rawPm.optional !== 'boolean') {
        throw new Error('Invalid paymasterService optional flag');
      }
      const validated = buildPaymasterCapability({
        url: rawPm.url as string,
        context: rawPm.context as Record<string, unknown> | undefined,
      }).paymasterService;
      sanitizedCapabilities.paymasterService = rawPm.optional !== undefined
        ? { ...validated, optional: rawPm.optional }
        : validated;
    }
  }
  const encodedCalls = validateBatchCalls(calls);
  const payload = {
    version: '2.0.0',
    chainId: toHex(options.chainId),
    ...(options.from ? { from: options.from } : {}),
    atomicRequired: options.atomicRequired ?? false,
    calls: encodedCalls,
    ...(sanitizedCapabilities ? { capabilities: sanitizedCapabilities } : {}),
  };
  const response = await wallet.request({ method: 'wallet_sendCalls', params: [payload] });
  if (typeof response === 'string' && response.length > 0) return { id: response };
  if (isPlainRecord(response) && typeof response.id === 'string' && response.id.length > 0) {
    if (response.capabilities !== undefined) {
      if (!isPlainRecord(response.capabilities)) {
        throw new Error('Invalid wallet_sendCalls capabilities response');
      }
      const capabilities: Record<string, unknown> = {};
      copySafeOwnProperties(capabilities, response.capabilities);
      return { id: response.id, capabilities };
    }
    return { id: response.id };
  }
  throw new Error('Invalid wallet_sendCalls response');
}

/** Query EIP-5792 wallet_getCallsStatus once and validate v2.0.0 status, batch identity, chainId, and receipts. */
export async function getWalletBatchStatus(
  wallet: Eip5792WalletProvider,
  id: string,
  options: GetWalletBatchStatusOptions = {},
): Promise<WalletBatchStatus> {
  if (typeof id !== 'string' || id.length === 0) throw new Error('Invalid batch call ID');
  const { expectedChainId } = options;
  if (expectedChainId !== undefined) assertPositiveInt(expectedChainId, 'Invalid expected chain ID');
  const raw = await wallet.request({ method: 'wallet_getCallsStatus', params: [id] });
  return normalizeBatchStatus(raw, id, expectedChainId);
}

/** Poll EIP-5792 wallet_getCallsStatus until the batch reaches confirmed or failed status. */
export async function waitForWalletBatchCalls(
  wallet: Eip5792WalletProvider,
  id: string,
  options: WaitForWalletBatchOptions = {},
): Promise<WalletBatchStatus> {
  if (typeof id !== 'string' || id.length === 0) throw new Error('Invalid batch call ID');
  const { signal, expectedChainId } = options;
  const pollIntervalMs = options.pollIntervalMs ?? 1_000;
  const timeoutMs = options.timeoutMs ?? 60_000;
  assertPositiveInt(pollIntervalMs, 'Invalid pollIntervalMs', MAX_TIMER_MS);
  assertPositiveInt(timeoutMs, 'Invalid timeoutMs', MAX_TIMER_MS);
  if (expectedChainId !== undefined) assertPositiveInt(expectedChainId, 'Invalid expected chain ID');

  const deadline = nowMs() + timeoutMs;
  const remainingBudget = () => Math.min(timeoutMs, MAX_TIMER_MS, Math.ceil(deadline - nowMs()));
  while (true) {
    if (signal?.aborted) throw new Error('Batch wait aborted');
    const remainingMs = remainingBudget();
    if (remainingMs <= 0) throw new Error('Timed out waiting for EIP-5792 batch confirmation');
    const result = await raceWithAbort(getWalletBatchStatus(wallet, id, { expectedChainId }), {
      signal,
      timeoutMs: remainingMs,
      onAbort: () => new Error('Batch wait aborted'),
      onTimeout: () => new Error('Timed out waiting for EIP-5792 batch confirmation'),
    });
    if (result.status !== 'pending') return result;
    if (signal?.aborted) throw new Error('Batch wait aborted');
    const afterRemainingMs = remainingBudget();
    if (afterRemainingMs <= 0) throw new Error('Timed out waiting for EIP-5792 batch confirmation');
    await sleepUntilAborted(Math.min(pollIntervalMs, afterRemainingMs), signal);
  }
}
