import { isAddress, keccak256, stringToHex, zeroAddress, zeroHash, type Address, type Hex } from 'viem';
import type { TransactionRecord } from './service-types.js';

const BYTES32_HEX_RE = /^0x[\da-fA-F]{64}$/;
const ADDRESS_HEX_RE = /^0x[\da-fA-F]{40}$/;
const NON_NEGATIVE_DECIMAL_RE = /^(0|[1-9]\d{0,77})$/;
const HEX_STRING_RE = /^0x(?:[\da-fA-F]{2})*$/;
const NON_EMPTY_HEX_BYTES_RE = /^0x(?:[\da-fA-F]{2})+$/;
const SAFE_BATCH_ID_RE = /^[\w.:-]{1,128}$/;
export const MAX_UINT64 = 0xffffffffffffffffn;
export const MAX_UINT256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffn;
export const MAX_TIMER_MS = 2_147_483_647;
export const nowMs = (): number =>
  typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now();
export const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const LOOPBACK_HOSTS: ReadonlySet<string> = /*#__PURE__*/ new Set(['127.0.0.1', 'localhost', '[::1]']);

const testStr = (re: RegExp, value: unknown): boolean => typeof value === 'string' && re.test(value);

export const isIntInRange = (value: unknown, min: number, max?: number): value is number =>
  Number.isSafeInteger(value) && (value as number) >= min && (max === undefined || (value as number) <= max);

export type FieldSpec = { readonly name: string; readonly type: string };
export const BYTES32_PARAM = /*#__PURE__*/ Object.freeze({ type: 'bytes32' as const });
const FIELD_TY: Readonly<Record<string, string>> = /*#__PURE__*/ Object.freeze({
  b: 'bytes32',
  u: 'uint256',
  a: 'address',
  e: 'uint8',
  6: 'uint64',
  s: 'string',
});

export function parseFields(spec: string): readonly FieldSpec[] {
  return spec.split(' ').map(s => ({ name: s.slice(1), type: FIELD_TY[s[0]!]! }));
}

export function isBytes32Hex(value: unknown): value is Hex {
  return testStr(BYTES32_HEX_RE, value);
}

export function isNonZeroBytes32(value: unknown): value is Hex {
  return isBytes32Hex(value) && value !== zeroHash;
}

export function isAddressHex(value: unknown): value is Address {
  return testStr(ADDRESS_HEX_RE, value);
}

export function isNonNegativeDecimal(value: unknown): value is string {
  return testStr(NON_NEGATIVE_DECIMAL_RE, value);
}

export function isHexString(value: unknown): value is Hex {
  return testStr(HEX_STRING_RE, value);
}

export function isNonEmptyHexBytes(value: unknown): value is Hex {
  return testStr(NON_EMPTY_HEX_BYTES_RE, value);
}

export function hasDeployedContractCode(code: Hex | undefined): code is Hex {
  return isNonEmptyHexBytes(code) && !(code.length === 48 && code.toLowerCase().startsWith('0xef0100'));
}

// Keep own values already read by a rest pattern. Adapter fields may also use prototype getters.
export const copyFields = <T extends object, K extends keyof T>(
  source: T, fields: readonly K[], snapshot = {} as Pick<T, K>,
): Pick<T, K> => {
  if (isRecord(source)) {
    for (const key of fields) if (!(key in snapshot) && key in source) snapshot[key] = source[key];
  }
  return snapshot;
};

export function snapshotAcceptedHashes(hashes?: readonly Hex[]): readonly Hex[] | undefined {
  if (hashes === undefined) return;
  const copy = Array.isArray(hashes) && [...hashes];
  if (!copy || !copy.every(isBytes32Hex)) throw new TypeError('Invalid transaction observation identity');
  return Object.freeze(copy);
}

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value);

export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object' || Object.isFrozen(value)) {
    return value;
  }
  Object.freeze(value);
  for (const prop of Object.values(value as Record<string, unknown>)) {
    deepFreeze(prop);
  }
  return value;
}

export const hashStr = (value: string): Hex => keccak256(stringToHex(value));

export function matchesTransaction(value: unknown, key: string, hash: Hex, accepted?: readonly Hex[]): boolean {
  if (!isRecord(value)) return false;
  const tx = value as Partial<TransactionRecord>;
  if (tx.key !== key || typeof tx.hash !== 'string') return false;
  const actual = tx.hash.toLowerCase();
  return actual === hash.toLowerCase() || !!accepted?.some(h => h.toLowerCase() === actual);
}

/** A terminal record needs a block and at least one confirmation, including for a revert. */
export function validObservation(tx: TransactionRecord): boolean {
  const { blockNumber, blockHash, confirmations, status } = tx;
  if (!isAddressHex(tx.from) || !isAddressHex(tx.to) || !isNonNegativeDecimal(tx.nonce)
    || !isIntInRange(confirmations, 0)
    || typeof tx.updatedAt !== 'string' || !tx.updatedAt || (tx.error !== undefined && typeof tx.error !== 'string')) return false;
  const placed = isNonNegativeDecimal(blockNumber) && isBytes32Hex(blockHash);
  if (status === 'confirmed' || status === 'reverted') return placed && confirmations > 0;
  return (status === 'pending' || status === 'unknown')
    && (placed || (blockNumber === undefined && blockHash === undefined && confirmations === 0));
}

export function isSafeBatchId(value: unknown): value is string {
  return testStr(SAFE_BATCH_ID_RE, value) && value !== '.' && value !== '..';
}

export function isSafeTxKey(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value !== '.' && value !== '..';
}

export function isLoopbackUrl(url: URL): boolean {
  return LOOPBACK_HOSTS.has(url.hostname);
}

export function hasUrlCredentials(url: URL): boolean {
  return Boolean(url.username || url.password);
}

export function isAllowedHttpUrl(url: URL, allowRemoteHttp = false): boolean {
  return url.protocol === 'https:' || (url.protocol === 'http:' && (allowRemoteHttp || isLoopbackUrl(url)));
}

/** Reject invalid block numbers and hash-based read points before making an RPC request. */
export function assertValidReadPoint(point: bigint | { blockHash: Hex; requireCanonical: true }): void {
  if (typeof point === 'bigint') {
    if (point < 0n) throw new TypeError('Invalid read block number');
    return;
  }
  if (!isRecord(point) || !isBytes32Hex(point.blockHash) || point.requireCanonical !== true) {
    throw new TypeError('Invalid read point');
  }
}

export function readBlockParams(point: bigint | { blockHash: Hex; requireCanonical: true }): { blockNumber: bigint } | { blockHash: Hex; requireCanonical: true };
export function readBlockParams(point?: bigint | { blockHash: Hex; requireCanonical: true }): { blockNumber: bigint | undefined } | { blockHash: Hex; requireCanonical: true };
export function readBlockParams(point?: bigint | { blockHash: Hex; requireCanonical: true }) {
  if (point === undefined) return { blockNumber: undefined };
  assertValidReadPoint(point);
  return typeof point === 'bigint'
    ? { blockNumber: point }
    : { blockHash: point.blockHash, requireCanonical: true as const };
}

export function parseBigIntField(value: unknown, field: string): bigint {
  if (typeof value === 'bigint' && value >= 0n) return value;
  if (isNonNegativeDecimal(value)) return BigInt(value);
  throw new Error(`Invalid serialized bigint field ${field}`);
}

export const isNonZeroAddress = (value: unknown): value is Address =>
  typeof value === 'string' && isAddress(value) && value !== zeroAddress;

export function assertNonZeroAddress(address: Address, label: string): void {
  if (!isNonZeroAddress(address)) throw new Error(`Invalid ${label} address`);
}

export function assertPositiveBigInt(value: unknown, label: string): asserts value is bigint {
  if (typeof value !== 'bigint' || value < 1n || value > MAX_UINT256) throw new Error(`Invalid ${label}`);
}

export function assertUint64(value: unknown, label: string): asserts value is bigint {
  if (typeof value !== 'bigint' || value < 0n || value > MAX_UINT64) {
    throw new Error(`Invalid uint64 ${label}`);
  }
}

export function assertNonZeroBytes32(value: unknown, label: string): asserts value is Hex {
  if (!isNonZeroBytes32(value)) throw new Error(`Invalid ${label}`);
}

export function normalizeEip712Domain<const TName extends string, const TVersion extends string>(
  domain: { readonly name?: string; readonly version?: string; readonly chainId: number; readonly verifyingContract: Address } | null | undefined,
  name: TName,
  version: TVersion,
  label: string,
): { readonly name: TName; readonly version: TVersion; readonly chainId: number; readonly verifyingContract: Address } {
  if (!domain) throw new Error(`Invalid ${label} domain`);
  if (domain.name !== undefined && domain.name !== name) throw new Error(`Invalid ${label} domain name`);
  if (domain.version !== undefined && domain.version !== version) throw new Error(`Invalid ${label} domain version`);
  if (!isIntInRange(domain.chainId, 1)) throw new Error(`Invalid ${label} chainId`);
  assertNonZeroAddress(domain.verifyingContract, 'verifyingContract');
  return { name, version, chainId: domain.chainId, verifyingContract: domain.verifyingContract };
}

export function randomBytes32(): Hex {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  let out = '0x';
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, '0');
  return out as Hex;
}

export function isAbortTimeout(signal: AbortSignal | undefined): boolean {
  return signal?.reason instanceof DOMException && signal.reason.name === 'TimeoutError';
}

export async function raceWithAbort<T>(
  promise: Promise<T>,
  options: {
    signal?: AbortSignal;
    timeoutMs?: number;
    onAbort: (signal: AbortSignal) => Error;
    onTimeout: () => Error;
  },
): Promise<T> {
  const { signal, timeoutMs, onAbort: makeAbortError, onTimeout: makeTimeoutError } = options;
  if (signal?.aborted) {
    promise.catch(() => {});
    throw makeAbortError(signal);
  }
  if (timeoutMs !== undefined && (!Number.isFinite(timeoutMs) || timeoutMs <= 0)) {
    promise.catch(() => {});
    throw makeTimeoutError();
  }
  if (!signal && timeoutMs === undefined) return promise;
  let onAbort: (() => void) | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<T>((resolve, reject) => {
      if (signal) {
        onAbort = () => {
          promise.catch(() => {});
          reject(makeAbortError(signal));
        };
        signal.addEventListener('abort', onAbort, { once: true });
      }
      if (timeoutMs !== undefined) {
        timer = setTimeout(() => {
          promise.catch(() => {});
          reject(makeTimeoutError());
        }, Math.min(timeoutMs, MAX_TIMER_MS));
      }
      promise.then(resolve, reject);
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
  }
}

export function sleepUntilAborted(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve();
  return new Promise<void>(resolve => {
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener('abort', done, { once: true });
  });
}
