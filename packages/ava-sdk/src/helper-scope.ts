import type { Address, Hex, PublicClient } from 'viem';
import { isBytes32Hex, isNonZeroAddress } from './validation.js';

export type CanonicalBlockPoint = Readonly<{ blockHash: Hex; requireCanonical: true }>;
type FixedHelperName = 'corrections' | 'execution' | 'dependencies';

interface HelperScopeStore {
  readonly blockHash: Hex;
  readonly blockNumber?: bigint;
  readonly clients: WeakMap<PublicClient, Map<string, Promise<Address>>>;
}

const scopes = /*#__PURE__*/ new WeakMap<object, HelperScopeStore>();

function isCanonicalBlockPoint(point: unknown): point is CanonicalBlockPoint {
  return !!point && typeof point === 'object'
    && (point as { requireCanonical?: unknown }).requireCanonical === true
    && isBytes32Hex((point as { blockHash?: unknown }).blockHash);
}

/** Unwrap a settled promise result, preserving deterministic error precedence across concurrent reads. */
export function unwrapSettled<T>(result: PromiseSettledResult<T>): T {
  if (result.status === 'rejected') throw result.reason;
  return result.value;
}

/** Wait for both reads before returning the first failure in call order. */
export async function readPair<A, B>(first: A, second: B) {
  const [a, b] = await Promise.allSettled([first, second]);
  return [unwrapSettled(a), unwrapSettled(b)] as const;
}

/** Deduplicate an in-flight async operation within a single call's cache map, evicting rejections for retry. */
export function memoizeInFlight<T>(
  cache: Map<string, Promise<T>>,
  key: string,
  enabled: boolean,
  factory: () => Promise<T>,
): Promise<T> {
  if (!enabled) return factory();
  const existing = cache.get(key);
  if (existing) return existing;
  const pending = factory().catch(error => {
    if (cache.get(key) === pending) cache.delete(key);
    throw error;
  });
  cache.set(key, pending);
  return pending;
}

/** Return the pinned canonical block number recorded on `point`, if available. */
export function getPinnedBlockNumber(point: unknown): bigint | undefined {
  return getHelperScopeStore(point)?.blockNumber;
}

/** Create a fresh, immutable block-hash ReadPoint carrying a private per-operation helper cache. */
export function createPinnedHelperPoint(point: CanonicalBlockPoint, blockNumber?: bigint): CanonicalBlockPoint {
  if (!isCanonicalBlockPoint(point)) {
    throw new Error('Pinned helper scope requires a canonical blockHash read point');
  }
  const scoped: CanonicalBlockPoint = Object.freeze({
    blockHash: point.blockHash,
    requireCanonical: true as const,
  });
  const resolvedBlockNumber = blockNumber ?? getPinnedBlockNumber(point);
  scopes.set(scoped, {
    blockHash: point.blockHash.toLowerCase() as Hex,
    clients: new WeakMap(),
    ...(typeof resolvedBlockNumber === 'bigint' && resolvedBlockNumber >= 0n
      ? { blockNumber: resolvedBlockNumber }
      : {}),
  });
  return scoped;
}

/** Preserve a pinned helper scope across internal shallow clones of the same block-hash point. */
export function inheritPinnedHelperScope<T extends object>(source: object, clone: T): T {
  const store = scopes.get(source);
  if (store) scopes.set(clone, store);
  return clone;
}

function getHelperScopeStore(point: unknown): HelperScopeStore | undefined {
  if (!point || typeof point !== 'object') return undefined;
  const store = scopes.get(point);
  if (!store) return undefined;
  const currentHash = (point as { blockHash?: unknown }).blockHash;
  if (typeof currentHash !== 'string' || currentHash.toLowerCase() !== store.blockHash) return undefined;
  return store;
}

/** Reuse an existing pinned block-hash scope if present, create a call-local one for a block-hash point, or pass through block numbers unchanged. */
export function ensurePinnedHelperPoint<T extends bigint | CanonicalBlockPoint>(point: T): T {
  if (typeof point === 'bigint') return point;
  return (getHelperScopeStore(point) ? point : createPinnedHelperPoint(point)) as T;
}

function getClientCache(point: unknown, client: PublicClient): Map<string, Promise<Address>> | undefined {
  const store = getHelperScopeStore(point);
  if (!store) return undefined;
  let cache = store.clients.get(client);
  if (!cache) {
    cache = new Map();
    store.clients.set(client, cache);
  }
  return cache;
}

/** Return whether `point` carries an active pinned block-hash helper scope. */
export function hasPinnedHelperScope(point: unknown): boolean {
  return getHelperScopeStore(point) !== undefined;
}

/** Return an already-cached helper promise in an active pinned block-hash scope, if present. */
export function peekScopedHelper(
  point: unknown,
  client: PublicClient,
  helper: FixedHelperName,
  hostAddress: Address,
): Promise<Address> | undefined {
  return getHelperScopeStore(point)?.clients.get(client)?.get(`${helper}:${hostAddress.toLowerCase()}`);
}

/** Resolve and validate a cached non-zero helper address from an active pinned block-hash scope. */
export async function peekValidScopedHelper(
  point: unknown,
  client: PublicClient,
  helper: FixedHelperName,
  hostAddress: Address,
): Promise<Address | undefined> {
  const cached = peekScopedHelper(point, client, helper, hostAddress);
  if (!cached) return undefined;
  try {
    const addr = await cached;
    return isNonZeroAddress(addr) ? addr : undefined;
  } catch {
    return undefined;
  }
}

/** Store a resolved immutable helper address in an active pinned block-hash scope. */
export function storeScopedHelper(
  point: unknown,
  client: PublicClient,
  helper: FixedHelperName,
  hostAddress: Address,
  address: Address,
): void {
  const cache = getClientCache(point, client);
  if (!cache) return;
  const key = `${helper}:${hostAddress.toLowerCase()}`;
  if (!cache.has(key)) cache.set(key, Promise.resolve(address));
}

/** Register an in-flight helper discovery promise in an active pinned block-hash scope, evicting on rejection. */
export function registerScopedHelper(
  point: unknown,
  client: PublicClient,
  helper: FixedHelperName,
  hostAddress: Address,
  derive: () => Promise<Address>,
): void {
  const cache = getClientCache(point, client);
  if (!cache) return;
  const key = `${helper}:${hostAddress.toLowerCase()}`;
  if (cache.has(key)) return;
  const tracked = derive().catch(error => {
    if (cache.get(key) === tracked) cache.delete(key);
    throw error;
  });
  tracked.catch(() => {});
  cache.set(key, tracked);
}

/** Evict a helper entry from an active pinned block-hash scope if it still matches `expected`. */
export function evictScopedHelper(
  point: unknown,
  client: PublicClient,
  helper: FixedHelperName,
  hostAddress: Address,
  expected: Promise<Address>,
): void {
  const cache = getHelperScopeStore(point)?.clients.get(client);
  if (!cache) return;
  const key = `${helper}:${hostAddress.toLowerCase()}`;
  if (cache.get(key) === expected) cache.delete(key);
}

/** Return whether the client or batch options can execute Multicall3 calls. */
export function hasMulticallSupport(
  client: PublicClient,
  options: { readonly multicallAddress?: Address; readonly deployless?: boolean } = {},
): boolean {
  return Boolean(options.multicallAddress ?? client.chain?.contracts?.multicall3?.address ?? options.deployless);
}

/** Resolve an immutable Core helper address, deduplicating only within an explicit pinned block-hash scope. */
export function resolveScopedHelper(
  point: unknown,
  client: PublicClient,
  helper: FixedHelperName,
  hostAddress: Address,
  discover: () => Promise<Address>,
): Promise<Address> {
  const cache = getClientCache(point, client);
  if (!cache) return discover();
  return memoizeInFlight(cache, `${helper}:${hostAddress.toLowerCase()}`, true, discover);
}
