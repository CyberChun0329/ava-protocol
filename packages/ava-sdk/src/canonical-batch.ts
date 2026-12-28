import type { Abi, Address, PublicClient } from 'viem';
import { multicall, readContract } from 'viem/actions';
import type { ReadPoint } from './index.js';
import { readBlockParams } from './validation.js';
import { getPinnedBlockNumber, unwrapSettled } from './helper-scope.js';

export interface CanonicalReadCall {
  readonly address: Address;
  readonly abi: Abi;
  readonly functionName: string;
  readonly args?: readonly unknown[];
}

export interface CanonicalBatchOptions {
  /** Explicit Multicall3 address; when omitted, uses client.chain Multicall3 or deployless simulation if enabled. */
  multicallAddress?: Address;
  /** Enable deployless Multicall3 eth_call simulation when no Multicall3 address is configured (default false). */
  deployless?: boolean;
}

export type CanonicalSettledReadResult =
  | { readonly status: 'success'; readonly result: unknown }
  | { readonly status: 'failure'; readonly error: unknown };

const DEPLOYED_MULTICALL_BATCH_SIZE = 8192;

async function readSingle(
  client: PublicClient,
  item: CanonicalReadCall,
  blockParams: ReturnType<typeof readBlockParams>,
): Promise<unknown> {
  // viem's readContract forwards `...rest` into `call`, where `batch: false` bypasses scheduleMulticall.
  return readContract(client, {
    address: item.address,
    abi: item.abi,
    functionName: item.functionName,
    ...(item.args !== undefined ? { args: item.args } : {}),
    ...blockParams,
    batch: false,
  } as unknown as Parameters<typeof readContract>[1]);
}

async function tryMulticall(
  client: PublicClient,
  calls: readonly CanonicalReadCall[],
  blockParams: ReturnType<typeof readBlockParams>,
  blockNumber: bigint | undefined,
  options: CanonicalBatchOptions,
  allowFailure: boolean,
): Promise<unknown[] | undefined> {
  const chainMulticall = options.multicallAddress ? undefined : client.chain?.contracts?.multicall3;
  const configuredAddress = options.multicallAddress ?? (
    chainMulticall && (
      typeof blockNumber !== 'bigint'
      || typeof chainMulticall.blockCreated !== 'number'
      || !Number.isSafeInteger(chainMulticall.blockCreated)
      || blockNumber >= BigInt(chainMulticall.blockCreated)
    )
      ? chainMulticall.address
      : undefined
  );
  if (calls.length < 2 || (!configuredAddress && !options.deployless)) return undefined;
  const hasExplicitBatchSize = typeof (client.batch?.multicall as { batchSize?: unknown } | undefined)?.batchSize === 'number';
  try {
    return await multicall(client, {
      contracts: calls as readonly { address: Address; abi: Abi; functionName: string; args?: readonly unknown[] }[],
      allowFailure,
      ...blockParams,
      ...(configuredAddress
        ? {
          multicallAddress: configuredAddress,
          ...(hasExplicitBatchSize ? {} : { batchSize: DEPLOYED_MULTICALL_BATCH_SIZE }),
        }
        : { deployless: true }),
    } as Parameters<typeof multicall>[1]) as unknown[];
  } catch {
    return undefined;
  }
}

function toSettledResult(item: PromiseSettledResult<unknown>): CanonicalSettledReadResult {
  return item.status === 'fulfilled'
    ? { status: 'success' as const, result: item.value }
    : { status: 'failure' as const, error: item.reason };
}

function isAggregate3Error(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; cur !== null && typeof cur === 'object' && depth < 8; depth += 1) {
    if ((cur as { functionName?: unknown }).functionName === 'aggregate3') return true;
    cur = (cur as { cause?: unknown }).cause;
  }
  return false;
}

/** Fall back as a unit so a strict result never mixes direct and Multicall3 senders. */
export async function readContractsCanonical(
  client: PublicClient,
  calls: readonly CanonicalReadCall[],
  point: ReadPoint,
  options: CanonicalBatchOptions = {},
): Promise<unknown[]> {
  if (!calls.length) return [];
  const blockParams = readBlockParams(point);
  const blockNumber = typeof point === 'bigint' ? point : getPinnedBlockNumber(point);
  const batch = await tryMulticall(client, calls, blockParams, blockNumber, options, false);
  if (batch) return batch;
  const direct = await Promise.allSettled(calls.map(call => readSingle(client, call, blockParams)));
  return direct.map(unwrapSettled);
}

/** Keep individual reverts as results. Only a failed aggregate needs direct reads. */
export async function readContractsCanonicalSettled(
  client: PublicClient,
  calls: readonly CanonicalReadCall[],
  point: ReadPoint,
  options: CanonicalBatchOptions = {},
): Promise<CanonicalSettledReadResult[]> {
  if (!calls.length) return [];
  const blockParams = readBlockParams(point);
  const blockNumber = typeof point === 'bigint' ? point : getPinnedBlockNumber(point);
  const batch = await tryMulticall(client, calls, blockParams, blockNumber, options, true) as CanonicalSettledReadResult[] | undefined;
  if (!batch) {
    return (await Promise.allSettled(calls.map(call => readSingle(client, call, blockParams)))).map(toSettledResult);
  }
  if (batch.every(entry => entry.status === 'success')) return batch;

  // viem gives every member of a failed chunk the same error object. A singleton can only be
  // identified by the aggregate3 call in its error chain.
  const counts = new Map<unknown, number>();
  for (const entry of batch) {
    if (entry.status === 'failure') counts.set(entry.error, (counts.get(entry.error) ?? 0) + 1);
  }
  const retry: number[] = [];
  for (let i = 0; i < batch.length; i++) {
    const entry = batch[i]!;
    if (entry.status === 'success') continue;
    if (counts.get(entry.error)! > 1 || isAggregate3Error(entry.error)) {
      retry.push(i);
    }
  }
  if (retry.length) {
    const direct = await Promise.allSettled(retry.map(i => readSingle(client, calls[i]!, blockParams)));
    retry.forEach((index, i) => { batch[index] = toSettledResult(direct[i]!); });
  }
  return batch;
}

export function unwrapCanonicalResult<T>(entry: CanonicalSettledReadResult): T {
  if (entry.status === 'failure') throw entry.error;
  return entry.result as T;
}
