export class WorkQueueFullError extends Error { override name = 'WorkQueueFullError'; }
export class WorkQueueCancelledError extends Error {
  override name = 'AbortError';
  constructor() { super('Queued work cancelled'); }
}

interface Work {
  key?: string;
  start: () => void;
  detach: () => void;
  queued: boolean;
  prev?: Work;
  next?: Work;
}

/** Bounded in-process work; keyed operations keep one owner without blocking other keys. */
export class WorkQueue {
  private active = 0;
  private pendingCount = 0;
  private head?: Work;
  private tail?: Work;
  private readonly keys = new Set<string>();
  private readonly idleWaiters = new Set<() => void>();

  constructor(private readonly concurrency: number, private readonly maxPending: number) {
    if (!Number.isSafeInteger(concurrency) || concurrency < 1
        || !Number.isSafeInteger(maxPending) || maxPending < 0) {
      throw new Error('Work concurrency must be positive and pending limit nonnegative integers');
    }
  }

  /**
   * Abort the queued entry with signal. Once started, the operation owns cancellation.
   * Equal keys serialize until settlement. Other keys may pass a blocked waiter.
   */
  run<T>(operation: () => Promise<T>, options: { key?: string; signal?: AbortSignal } = {}): Promise<T> {
    if (options.signal?.aborted) return Promise.reject(new WorkQueueCancelledError());
    const key = options.key;
    if (this.active < this.concurrency && (key === undefined || !this.keys.has(key))) {
      return this.startImmediate(operation, key);
    }
    if (this.pendingCount >= this.maxPending) {
      return Promise.reject(new WorkQueueFullError('Work queue is full'));
    }
    return new Promise<T>((resolve, reject) => {
      const cancel = () => {
        if (!job.queued) return;
        this.unlink(job);
        job.detach();
        reject(new WorkQueueCancelledError());
        this.notifyIdleIfEmpty();
      };
      const job: Work = {
        key,
        queued: false,
        detach: () => options.signal?.removeEventListener('abort', cancel),
        start: () => {
          job.detach();
          this.active++;
          if (key !== undefined) this.keys.add(key);
          void Promise.resolve().then(operation).then(
            value => { this.finish(key); resolve(value); },
            error => { this.finish(key); reject(error); },
          );
        },
      };
      this.enqueue(job);
      options.signal?.addEventListener('abort', cancel, { once: true });
    });
  }

  private startImmediate<T>(operation: () => Promise<T>, key: string | undefined): Promise<T> {
    this.active++;
    if (key !== undefined) this.keys.add(key);
    return Promise.resolve().then(operation).then(
      value => { this.finish(key); return value; },
      error => { this.finish(key); throw error; },
    );
  }

  private finish(key: string | undefined): void {
    this.active--;
    if (key !== undefined) this.keys.delete(key);
    this.pump();
  }

  idle(): Promise<void> {
    return this.active === 0 && this.pendingCount === 0 ? Promise.resolve()
      : new Promise<void>(resolve => { this.idleWaiters.add(resolve); });
  }

  private enqueue(job: Work): void {
    job.queued = true;
    job.prev = this.tail;
    job.next = undefined;
    if (this.tail) this.tail.next = job;
    else this.head = job;
    this.tail = job;
    this.pendingCount++;
  }

  private unlink(job: Work): void {
    if (job.prev) job.prev.next = job.next;
    else this.head = job.next;
    if (job.next) job.next.prev = job.prev;
    else this.tail = job.prev;
    job.prev = undefined;
    job.next = undefined;
    job.queued = false;
    this.pendingCount--;
  }

  private available(job: Work): boolean { return job.key === undefined || !this.keys.has(job.key); }
  private notifyIdleIfEmpty(): void {
    if (this.active === 0 && this.pendingCount === 0) {
      for (const resolve of this.idleWaiters) resolve();
      this.idleWaiters.clear();
    }
  }

  private pump(): void {
    let cursor = this.head;
    while (this.active < this.concurrency && cursor !== undefined) {
      const next = cursor.next;
      if (this.available(cursor)) {
        this.unlink(cursor);
        cursor.start();
      }
      cursor = next;
    }
    this.notifyIdleIfEmpty();
  }
}
