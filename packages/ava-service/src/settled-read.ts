import { BaseError, ContractFunctionRevertedError, type PublicClient } from 'viem';
import {
  readRejection,
  type CanonicalBlockPoint,
  type CanonicalReadCall,
  type CanonicalSettledReadResult,
} from '@ava-protocol/sdk';

export type ReadRejection = NonNullable<ReturnType<typeof readRejection>>;

export type ResolvedSettledRead<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly rejection: ReadRejection; readonly error: unknown };

export function isRevertError(error: unknown): boolean {
  return error instanceof BaseError && Boolean(error.walk(err => err instanceof ContractFunctionRevertedError));
}

/**
 * Unwrap a settled Multicall3/canonical read result, distinguishing contract reverts from RPC outages.
 * When a subcall reverts without decoded revert data or RPC code 3, retries directly so the node
 * reports an authoritative EVM revert or a real RPC failure.
 */
export async function resolveSettledRead<T>(
  entry: CanonicalSettledReadResult,
  retryDirect: () => Promise<T>,
): Promise<ResolvedSettledRead<T>> {
  if (entry.status === 'success') {
    return { ok: true, value: entry.result as T };
  }
  const initialRejection = readRejection(entry.error);
  if (initialRejection) {
    return { ok: false, rejection: initialRejection, error: entry.error };
  }
  if (isRevertError(entry.error)) {
    try {
      return { ok: true, value: await retryDirect() };
    } catch (directError) {
      const directRejection = readRejection(directError);
      if (directRejection) {
        return { ok: false, rejection: directRejection, error: directError };
      }
      throw directError;
    }
  }
  throw entry.error;
}

/** Build a direct (non-multicall) single-contract read callback for resolveSettledRead fallback. */
export function directReadCall<T>(
  client: PublicClient,
  call: CanonicalReadCall,
  point: CanonicalBlockPoint,
): () => Promise<T> {
  return () => client.readContract({
    address: call.address,
    abi: call.abi,
    functionName: call.functionName,
    ...(call.args !== undefined ? { args: call.args } : {}),
    ...point,
    batch: false,
  } as unknown as Parameters<PublicClient['readContract']>[0]) as Promise<T>;
}
