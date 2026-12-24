import assert from 'node:assert/strict';
import { lstatSync } from 'node:fs';
import { lstat } from 'node:fs/promises';
import { isAbsolute, relative, sep } from 'node:path';

export function signalProcessGroup(child, signal = 'SIGTERM') {
  if (!child?.pid) return;
  try { process.kill(-child.pid, signal); } catch (error) { if (error.code !== 'ESRCH') throw error; }
}

const hasOpenStdio = child => Boolean(
  (child.stdout && !child.stdout.destroyed && !child.stdout.readableEnded)
  || (child.stderr && !child.stderr.destroyed && !child.stderr.readableEnded),
);

export function stopProcessGroupWithEscalation(child, signal = 'SIGTERM', escalationMs = 3_000) {
  if (!child?.pid) return () => {};
  signalProcessGroup(child, signal);
  const stillOpen = () => (child.exitCode === null && child.signalCode === null) || hasOpenStdio(child);
  if (signal === 'SIGKILL' || !stillOpen() || !(escalationMs > 0)) {
    return () => {};
  }
  let timer = null;
  const clear = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    child.off?.('close', clear);
  };
  timer = setTimeout(() => {
    timer = null;
    child.off?.('close', clear);
    if (stillOpen()) {
      signalProcessGroup(child, 'SIGKILL');
    }
  }, escalationMs);
  timer.unref?.();
  child.once?.('close', clear);
  return clear;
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

export async function runParallelFailFast(taskFactories, { signal } = {}) {
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort(signal.reason);
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (signal?.aborted) onExternalAbort();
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
    entries.set(match[1], match[2]);
  }
  return entries;
}

function tokenizeSolidity(source) {
  const tokens = [];
  let i = 0;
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
