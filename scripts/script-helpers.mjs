import assert from 'node:assert/strict';
import { existsSync, lstatSync, realpathSync } from 'node:fs';
import { lstat } from 'node:fs/promises';
import { isAbsolute, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export function isMainModule(metaUrl) {
  return Boolean(
    process.argv[1]
    && existsSync(process.argv[1])
    && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(metaUrl)),
  );
}

const activeEscalations = new WeakMap();
const MAX_TIMEOUT_MS = 2_147_483_647;

export function signalProcessGroup(child, signal = 'SIGTERM', { processGroup = true } = {}) {
  if (!child?.pid) return false;
  if (processGroup && process.platform !== 'win32') {
    try {
      process.kill(-child.pid, signal);
      return true;
    } catch (error) {
      if (error?.code !== 'ESRCH' && error?.code !== 'EPERM') throw error;
    }
  }
  if (child.exitCode === null && child.signalCode === null) {
    try {
      return Boolean(child.kill?.(signal));
    } catch {
      return false;
    }
  }
  return false;
}

const hasOpenStdio = child => Boolean(
  (child?.stdout && !child.stdout.destroyed && !child.stdout.readableEnded)
  || (child?.stderr && !child.stderr.destroyed && !child.stderr.readableEnded),
);

export const isChildOpen = child => Boolean(
  child && ((child.exitCode === null && child.signalCode === null) || hasOpenStdio(child)),
);

export function classifyEscalationDelay(escalationMs) {
  const isFiniteDelay = typeof escalationMs === 'number' && Number.isFinite(escalationMs);
  return {
    isFiniteDelay,
    immediate: isFiniteDelay && escalationMs <= 0,
    finitePositive: isFiniteDelay && escalationMs > 0,
  };
}

export function stopProcessGroupWithEscalation(
  child,
  signal = 'SIGTERM',
  escalationMs = 3_000,
  { onEscalate, onNoTarget, processGroup = true } = {},
) {
  if (!child?.pid) {
    onNoTarget?.();
    return () => {};
  }
  const { immediate, finitePositive } = classifyEscalationDelay(escalationMs);
  if (activeEscalations.has(child)) {
    const existing = activeEscalations.get(child);
    if (processGroup === false) existing.processGroup = false;
    if (!isChildOpen(child)) {
      existing.finish();
      onNoTarget?.();
      return () => {};
    }
    if (signal === 'SIGKILL' || immediate) {
      const signaled = existing.escalate(signal === 'SIGKILL' ? undefined : onEscalate);
      if (signal === 'SIGKILL' && !signaled && !hasOpenStdio(child)) onNoTarget?.();
      return () => {};
    }
    if (!finitePositive) {
      return () => {};
    }
    return existing.subscribe(onEscalate, performance.now() + escalationMs);
  }
  const signaled = signalProcessGroup(child, signal, { processGroup });
  if (!signaled && !hasOpenStdio(child)) {
    onNoTarget?.();
    return () => {};
  }
  if (signal === 'SIGKILL' || !isChildOpen(child)) {
    return () => {};
  }
  if (immediate) {
    try { signalProcessGroup(child, 'SIGKILL', { processGroup }); } catch {}
    onEscalate?.();
    return () => {};
  }
  if (!finitePositive) {
    return () => {};
  }
  const onClose = () => entry.finish();
  const entry = {
    timer: null,
    deadlineMs: Infinity,
    finished: false,
    processGroup,
    subscribers: new Set(),
    finish() {
      if (entry.finished) return;
      entry.finished = true;
      if (entry.timer !== null) {
        clearTimeout(entry.timer);
        entry.timer = null;
      }
      child.off?.('close', onClose);
      if (activeEscalations.get(child) === entry) activeEscalations.delete(child);
      entry.subscribers.clear();
    },
    escalate(extraOnEscalate) {
      if (entry.finished) return false;
      const listeners = [...entry.subscribers];
      const useGroup = entry.processGroup;
      entry.finish();
      let escalatedSignal = false;
      if (isChildOpen(child)) {
        try { escalatedSignal = signalProcessGroup(child, 'SIGKILL', { processGroup: useGroup }); } catch {}
        for (const listener of listeners) {
          listener.onEscalate?.();
        }
        extraOnEscalate?.();
      }
      return escalatedSignal;
    },
    syncTimer() {
      if (entry.finished) return;
      if (entry.subscribers.size === 0) {
        entry.finish();
        return;
      }
      let nextDeadline = Infinity;
      for (const sub of entry.subscribers) {
        if (sub.deadlineMs < nextDeadline) nextDeadline = sub.deadlineMs;
      }
      if (entry.timer !== null && entry.deadlineMs === nextDeadline) {
        return;
      }
      if (entry.timer !== null) {
        clearTimeout(entry.timer);
        entry.timer = null;
      }
      entry.deadlineMs = nextDeadline;
      const remaining = nextDeadline - performance.now();
      if (remaining <= 0) {
        entry.escalate();
        return;
      }
      entry.timer = setTimeout(() => {
        entry.timer = null;
        if (entry.finished) return;
        if (performance.now() >= entry.deadlineMs) {
          entry.escalate();
        } else {
          entry.syncTimer();
        }
      }, Math.min(Math.ceil(remaining), MAX_TIMEOUT_MS));
      entry.timer.unref?.();
    },
    subscribe(cb, deadlineMs) {
      if (entry.finished) return () => {};
      const sub = { onEscalate: cb, deadlineMs };
      entry.subscribers.add(sub);
      entry.syncTimer();
      return () => {
        if (entry.finished) return;
        entry.subscribers.delete(sub);
        entry.syncTimer();
      };
    },
  };
  activeEscalations.set(child, entry);
  child.once?.('close', onClose);
  return entry.subscribe(onEscalate, performance.now() + escalationMs);
}

export function installSignalAbort(controller, onSignal) {
  let firstSignal = null;
  const handler = (sig) => {
    const isFirst = firstSignal === null;
    if (isFirst) firstSignal = sig;
    onSignal?.(sig, isFirst);
    if (isFirst && !controller.signal.aborted) {
      const err = new Error(`Interrupted (${sig})`);
      err.signal = sig;
      controller.abort(err);
    }
  };
  const onSigint = () => handler('SIGINT');
  const onSigterm = () => handler('SIGTERM');
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);
  return {
    get signal() {
      return firstSignal;
    },
    dispose() {
      process.off('SIGINT', onSigint);
      process.off('SIGTERM', onSigterm);
    },
  };
}

export function assertNotSymlinkSync(path, label = 'Consumer fixture') {
  const entry = lstatSync(path);
  assert(!entry.isSymbolicLink(), `${label} must not contain symlinks: ${path}`);
  return entry;
}

export async function assertNotSymlink(path, label = 'Consumer fixture') {
  const entry = await lstat(path);
  assert(!entry.isSymbolicLink(), `${label} must not contain symlinks: ${path}`);
  return entry;
}

export function isPathWithin(baseDir, candidateDir) {
  if (!baseDir || !candidateDir) return false;
  const rel = relative(baseDir, candidateDir);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

export function sleepAbortable(ms, signal) {
  if (signal?.aborted) return Promise.resolve();
  return new Promise(resolveSleep => {
    const onAbort = () => {
      clearTimeout(timer);
      resolveSleep();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolveSleep();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export function throwIfAborted(signal, fallbackMessage = 'Operation aborted') {
  if (signal?.aborted) {
    throw signal.reason instanceof Error ? signal.reason : new Error(fallbackMessage);
  }
}

export async function runParallelFailFast(taskFactories, { signal } = {}) {
  throwIfAborted(signal, 'Parallel execution aborted');
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort(signal.reason);
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  let firstError;
  const wrapped = taskFactories.map(factory =>
    Promise.resolve()
      .then(() => factory(controller.signal))
      .catch(err => {
        firstError ??= err;
        controller.abort(err);
        throw err;
      }),
  );
  let results;
  try {
    results = await Promise.allSettled(wrapped);
  } finally {
    signal?.removeEventListener('abort', onExternalAbort);
  }
  if (firstError) throw firstError;
  const rejected = results.find(result => result.status === 'rejected');
  if (rejected) throw rejected.reason;
  return results.map(result => result.value);
}

export function createBoundedTextCollector(maxBytes = 16_384) {
  assert(Number.isSafeInteger(maxBytes) && maxBytes >= 0, 'maxBytes must be a nonnegative safe integer');
  const chunks = [];
  let bytes = 0;
  let truncated = false;
  return {
    push(chunk) {
      if (!chunk || chunk.length === 0) return;
      if (bytes >= maxBytes) {
        truncated = true;
        return;
      }
      const remaining = maxBytes - bytes;
      // Pre-slice oversized strings before UTF-8 encoding: remaining + 1 UTF-16 code units always
      // encode to >= remaining + 1 UTF-8 bytes without splitting any surrogate pair inside [0, remaining).
      const buf = typeof chunk === 'string'
        ? Buffer.from(chunk.length > remaining ? chunk.slice(0, remaining + 1) : chunk)
        : Buffer.isBuffer(chunk)
          ? chunk
          : Buffer.from(chunk);
      if (buf.length <= remaining) {
        const detached = buf.buffer.byteLength > buf.byteLength && buf.buffer.byteLength > Math.max(maxBytes, 8_192)
          ? Buffer.from(buf)
          : buf;
        chunks.push(detached);
        bytes += detached.length;
      } else {
        // Copy only the retained prefix so an oversized input ArrayBuffer is never pinned in memory.
        chunks.push(Buffer.from(buf.subarray(0, remaining)));
        bytes = maxBytes;
        truncated = true;
      }
    },
    text() {
      if (chunks.length === 0) return truncated ? '...(truncated)' : '';
      const combined = Buffer.concat(chunks);
      const raw = truncated
        ? new TextDecoder('utf-8').decode(combined, { stream: true })
        : combined.toString('utf8');
      return truncated ? (raw ? `${raw}\n...(truncated)` : '...(truncated)') : raw;
    },
    get bytes() { return bytes; },
    get truncated() { return truncated; },
    clear() {
      chunks.length = 0;
      bytes = 0;
      truncated = false;
    },
  };
}

export function formatTarballName(pkg, label = 'package.json') {
  assert(typeof pkg?.name === 'string' && pkg.name.length > 0, `${label} must declare a name`);
  assert(typeof pkg?.version === 'string' && pkg.version.length > 0, `${label} must declare a version`);
  return `${pkg.name.replace(/^@/, '').replaceAll('/', '-')}-${pkg.version}.tgz`;
}

export function parseGasSnapshot(text) {
  const entries = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = line.match(/^([^:]+:[^(]+\([^)]*\))\s+\(gas:\s+(-?\d+)\)$/);
    if (!match) throw new Error(`Unexpected gas snapshot line: ${line}`);
    if (entries.has(match[1])) {
      throw new Error(`Duplicate gas snapshot entry: ${match[1]}`);
    }
    entries.set(match[1], match[2]);
  }
  return entries;
}

function tokenizeSolidity(source) {
  const tokens = [];
  let i = source.charCodeAt(0) === 0xFEFF ? 1 : 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch <= ' ') {
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      i = end === -1 ? source.length : end + 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i + 1;
      i += 1;
      while (i < source.length) {
        if (source[i] === '\\' && i + 1 < source.length) {
          i += 2;
          continue;
        }
        if (source[i] === quote) break;
        i += 1;
      }
      tokens.push({ type: 'string', value: source.slice(start, i) });
      if (i < source.length) i += 1;
      continue;
    }
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < source.length && /[A-Za-z0-9_$]/.test(source[i])) i += 1;
      tokens.push({ type: 'word', value: source.slice(start, i) });
      continue;
    }
    tokens.push({ type: 'punct', value: ch });
    i += 1;
  }
  return tokens;
}

export function collectSolidityImportSpecifiers(source) {
  const tokens = tokenizeSolidity(source);
  const specifiers = [];
  let atBoundary = true;
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (atBoundary && token.type === 'word' && token.value === 'import') {
      const next = tokens[i + 1];
      if (next?.type === 'string') {
        specifiers.push(next.value);
      } else {
        let j = i + 1;
        while (j < tokens.length && !(tokens[j].type === 'punct' && tokens[j].value === ';')) {
          if (tokens[j].type === 'word' && tokens[j].value === 'from' && tokens[j + 1]?.type === 'string') {
            specifiers.push(tokens[j + 1].value);
            j += 1;
          }
          j += 1;
        }
        i = j;
        atBoundary = true;
        continue;
      }
    }
    atBoundary = token.type === 'punct' && (token.value === ';' || token.value === '{' || token.value === '}');
  }
  return specifiers;
}
