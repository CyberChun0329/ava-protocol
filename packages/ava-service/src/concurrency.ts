import { WorkQueueCancelledError } from './work-queue.ts';

/** Wait for both reads to settle and report failures in argument order. */
export async function readPair<A, B>(first: Promise<A>, second: Promise<B>): Promise<[A, B]> {
  const [a, b] = await Promise.allSettled([first, second]);
  if (a.status === 'rejected') throw a.reason;
  if (b.status === 'rejected') throw b.reason;
  return [a.value, b.value];
}

/**
 * Run two abort-linked async legs concurrently, aborting the sibling on first failure.
 * Waits for both legs to settle, removes the abort listener, and prefers the originating
 * failure when the sibling rejects with WorkQueueCancelledError due to linked abort.
 */
export async function runLinkedPair<A, B>(
  first: (legSignal: AbortSignal) => Promise<A>,
  second: (legSignal: AbortSignal) => Promise<B>,
  signal?: AbortSignal,
): Promise<[A, B]> {
  if (signal?.aborted) throw new WorkQueueCancelledError();
  const legController = new AbortController();
  const abortLeg = () => legController.abort();
  signal?.addEventListener('abort', abortLeg, { once: true });
  const legSignal = legController.signal;
  let firstFailure: 'first' | 'second' | undefined;
  const runLeg = <T>(leg: 'first' | 'second', fn: () => Promise<T>): Promise<T> => {
    if (legSignal.aborted) return Promise.reject(new WorkQueueCancelledError());
    try {
      return Promise.resolve(fn()).catch(error => {
        firstFailure ??= leg;
        abortLeg();
        throw error;
      });
    } catch (error) {
      firstFailure ??= leg;
      abortLeg();
      return Promise.reject(error);
    }
  };
  try {
    const [a, b] = await Promise.allSettled([
      runLeg('first', () => first(legSignal)),
      runLeg('second', () => second(legSignal)),
    ]);
    if (a.status === 'rejected' && b.status === 'rejected') {
      if (signal?.aborted) throw new WorkQueueCancelledError();
      if (firstFailure === 'second' && a.reason instanceof WorkQueueCancelledError) {
        throw b.reason;
      }
      throw a.reason;
    }
    if (a.status === 'rejected') throw a.reason;
    if (b.status === 'rejected') throw b.reason;
    return [a.value, b.value];
  } finally {
    signal?.removeEventListener('abort', abortLeg);
  }
}

/**
 * Run indexed async work with bounded concurrency.
 * Stops assigning new items after a failure or abort, drains started work,
 * and reports the lowest-index error (or WorkQueueCancelledError if aborted).
 */
export async function runBounded(
  count: number,
  concurrency: number,
  fn: (index: number) => Promise<void>,
  signal?: AbortSignal,
): Promise<void> {
  if (!Number.isSafeInteger(count) || count < 0) {
    throw new RangeError('count must be a non-negative safe integer');
  }
  if (!Number.isSafeInteger(concurrency) || concurrency < 1) {
    throw new RangeError('concurrency must be a positive safe integer');
  }
  if (signal?.aborted) throw new WorkQueueCancelledError();
  if (count === 0) return;
  let next = 0;
  let failedAt = count;
  let failure: unknown;
  const workers = Math.min(concurrency, count);
  await Promise.all(
    Array.from({ length: workers }, async () => {
      while (failedAt === count && !signal?.aborted && next < count) {
        const index = next++;
        try {
          await fn(index);
        } catch (error) {
          if (index < failedAt) {
            failedAt = index;
            failure = error;
          }
          return;
        }
      }
    }),
  );
  if (failedAt < count) throw failure;
  if (signal?.aborted) throw new WorkQueueCancelledError();
}

/** Map items with bounded concurrency, preserving output order and lowest-index error semantics. */
export async function mapBounded<T, U>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<U>,
  signal?: AbortSignal,
): Promise<U[]> {
  if (!Number.isSafeInteger(concurrency) || concurrency < 1) {
    throw new RangeError('concurrency must be a positive safe integer');
  }
  if (signal?.aborted) throw new WorkQueueCancelledError();
  if (items.length === 0) return [];
  const results = new Array<U>(items.length);
  await runBounded(
    items.length,
    concurrency,
    async index => {
      results[index] = await fn(items[index]!, index);
    },
    signal,
  );
  return results;
}

/** Map chunked slices with bounded concurrency and optional AbortSignal cancellation between chunks. */
export async function mapChunksBounded<T, R>(
  items: readonly T[],
  chunkSize: number,
  concurrency: number,
  fn: (chunk: readonly T[]) => Promise<readonly R[]>,
  signal?: AbortSignal,
): Promise<R[]> {
  if (!Number.isSafeInteger(chunkSize) || chunkSize < 1) {
    throw new RangeError('chunkSize must be a positive safe integer');
  }
  if (!Number.isSafeInteger(concurrency) || concurrency < 1) {
    throw new RangeError('concurrency must be a positive safe integer');
  }
  if (signal?.aborted) throw new WorkQueueCancelledError();
  if (items.length === 0) return [];
  const step = chunkSize;
  if (items.length <= step) {
    const chunk = (await fn(items)) as R[];
    if (signal?.aborted) throw new WorkQueueCancelledError();
    return chunk;
  }
  const chunkCount = Math.ceil(items.length / step);
  const chunks = new Array<readonly R[]>(chunkCount);
  await runBounded(
    chunkCount,
    concurrency,
    async idx => {
      const start = idx * step;
      chunks[idx] = await fn(items.slice(start, start + step));
    },
    signal,
  );
  const out: R[] = [];
  for (const chunk of chunks) {
    for (const item of chunk) out.push(item);
  }
  return out;
}
