import { createHash } from 'node:crypto';
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { chmod, copyFile, lstat, mkdir, open, readdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { delimiter, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import {
  installSignalAbort,
  isPathWithin,
  signalProcessGroup,
  sleepAbortable,
  stopProcessGroupWithEscalation,
} from './script-helpers.mjs';

export const WORKSPACE_PACKAGES = ['ava-sdk', 'ava-agent-sdk', 'ava-service'];
const packages = WORKSPACE_PACKAGES;
const rustCustodyDir = 'rust/ava-custody';
const rustCustodyLock = `${rustCustodyDir}/Cargo.lock`;
const rustCustodyBinName = 'ava-custody';
export const rustCustodyManifest = `${rustCustodyDir}/Cargo.toml`;
export const custodyBinaryOutput = 'packages/ava-service/dist/bin/ava-custody';

const LOCK_TIMEOUT_MS = 5 * 60_000;
const STALE_EMPTY_LOCK_MS = 5_000;
const TS_INPUT_SCHEMA = 4;
const RUST_INPUT_SCHEMA = 10;
const INPUT_HASH_SCHEMA = 10;
const ROOT_PACKAGE_HASH_FIELDS = ['type', 'engines', 'workspaces', 'dependencies', 'devDependencies'];
const activeToolChildren = new Set();

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');

async function writeFileAtomic(targetPath, content) {
  await mkdir(dirname(targetPath), { recursive: true });
  const temporary = `${targetPath}.${process.pid}.tmp`;
  try {
    await writeFile(temporary, content);
    await rename(temporary, targetPath);
  } finally {
    await rm(temporary, { force: true });
  }
}

function hashInputBytes(path, bytes) {
  if (path !== 'package.json') return hash(bytes);
  const pkg = JSON.parse(bytes.toString('utf8'));
  const relevant = {};
  for (const field of ROOT_PACKAGE_HASH_FIELDS) {
    if (Object.hasOwn(pkg, field)) relevant[field] = pkg[field];
  }
  return hash(JSON.stringify(relevant));
}

async function filesUnder(root, directory) {
  const files = [];
  const seenDirs = new Set();
  async function visit(dir) {
    let entries;
    try {
      const info = await stat(join(root, dir));
      const key = `${info.dev}:${info.ino}`;
      if (seenDirs.has(key)) return;
      seenDirs.add(key);
      entries = await readdir(join(root, dir), { withFileTypes: true });
    } catch (error) { if (error.code === 'ENOENT') return; throw error; }
    await Promise.all(entries.map(async (entry) => {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        await visit(path);
      } else if (entry.isSymbolicLink()) {
        let isDir = false;
        try {
          isDir = (await stat(join(root, path))).isDirectory();
        } catch (error) {
          if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR' && error.code !== 'ELOOP') throw error;
        }
        if (isDir) await visit(path);
        else files.push(path);
      } else {
        files.push(path);
      }
    }));
  }
  await visit(directory);
  return files.sort();
}

const equalStringLists = (a, b) => Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i]);
const equalTuples = (a, b) => Array.isArray(b) && a.length === b.length && a.every((row, i) => equalStringLists(row, b[i]));
const formatStat = (key, info) => [key, String(info.size), String(info.mtimeNs), String(info.ctimeNs), String(info.ino), String(info.mode)];

async function statRecords(root, filePaths) {
  return Promise.all(filePaths.map(async (path) => formatStat(path, await stat(join(root, path), { bigint: true }))));
}

async function statOptional(absPath) {
  try {
    return formatStat(absPath, await stat(absPath, { bigint: true }));
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'ELOOP') return [absPath, 'missing'];
    throw error;
  }
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    // EPERM means the process exists under another user.
    return true;
  }
}

async function tryClearStaleLock(lockPath) {
  let handle;
  try {
    handle = await open(lockPath, 'r');
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  try {
    const info = await handle.stat();
    let pid;
    try {
      pid = JSON.parse(await handle.readFile('utf8'))?.pid;
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }
    const stale = typeof pid === 'number'
      ? !isProcessAlive(pid)
      : Date.now() - info.mtimeMs > STALE_EMPTY_LOCK_MS;
    if (stale) await releaseLockIfOwned(lockPath, info);
  } finally {
    await handle.close();
  }
}

async function releaseLockIfOwned(lockPath, lockIdentity) {
  try {
    const current = await lstat(lockPath);
    if (current.dev === lockIdentity.dev && current.ino === lockIdentity.ino) {
      await rm(lockPath, { force: true });
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

export async function withBuildLock(root, fn, { signal } = {}) {
  const buildDir = join(root, '.build');
  const lockPath = join(buildDir, 'runtime-build.lock');
  await mkdir(buildDir, { recursive: true });
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let delayMs = 25;
  let handle;
  while (!handle) {
    if (signal?.aborted) throw signal.reason ?? new Error('Runtime build lock wait aborted');
    try {
      handle = await open(lockPath, 'wx');
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      await tryClearStaleLock(lockPath);
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for runtime build lock at ${lockPath}`);
      }
      await sleepAbortable(delayMs, signal);
      delayMs = Math.min(200, delayMs * 2);
    }
  }
  // Keep the inode allocated until cleanup, even if the path is replaced during the build.
  try {
    const identity = await handle.stat();
    try {
      await handle.writeFile(JSON.stringify({ pid: process.pid, startedAt: Date.now() }) + '\n');
      return await fn();
    } finally {
      await releaseLockIfOwned(lockPath, identity);
    }
  } finally {
    await handle.close();
  }
}

async function resolveExecutable(name, pathEnv = process.env.PATH ?? '', { cwd = process.cwd(), fallbackToName = true } = {}) {
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = resolve(cwd, dir, name);
    try {
      const info = await stat(candidate);
      if (info.isFile() && (info.mode & 0o111) !== 0) return candidate;
    } catch (error) {
      if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'EACCES' || error.code === 'ELOOP') continue;
      throw error;
    }
  }
  return fallbackToName ? name : null;
}

async function runTool(command, args, { capture = false, signal, ...options } = {}) {
  if (signal?.aborted) throw signal.reason ?? new Error('Runtime build aborted');
  const child = spawn(command, args, {
    ...options,
    detached: true,
    ...(capture ? { stdio: ['ignore', 'pipe', 'pipe'] } : {}),
  });
  activeToolChildren.add(child);
  const stdout = [];
  const stderr = [];
  if (capture) {
    child.stdout.on('data', (chunk) => stdout.push(chunk));
    child.stderr.on('data', (chunk) => stderr.push(chunk));
  }
  let cancelEscalation = null;
  const onAbort = () => {
    const sig = signal?.reason?.signal === 'SIGINT' ? 'SIGINT' : 'SIGTERM';
    cancelEscalation = stopProcessGroupWithEscalation(child, sig, 3_000);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  if (signal?.aborted) onAbort();
  let status;
  let exitSignal;
  try {
    [status, exitSignal] = await once(child, 'close');
  } catch (error) {
    throw new Error(`Runtime build failed (${command}: ${error.message})`, { cause: error });
  } finally {
    cancelEscalation?.();
    signal?.removeEventListener('abort', onAbort);
    activeToolChildren.delete(child);
  }
  if (signal?.aborted) {
    throw signal.reason ?? new Error('Runtime build aborted');
  }
  if (status !== 0) {
    const reason = exitSignal ? `signal ${exitSignal}` : `exit ${status}`;
    const detail = capture ? Buffer.concat(stderr).toString('utf8').trim() : '';
    throw new Error(`Runtime build failed (${capture ? `${command}: ${reason}${detail ? `: ${detail}` : ''}` : reason})`);
  }
  return capture ? Buffer.concat(stdout).toString('utf8').trim() : undefined;
}

async function hashOptionalFile(absPath) {
  try {
    return hash(await readFile(absPath));
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'EISDIR' || error.code === 'ELOOP') return 'missing';
    throw error;
  }
}

const rustcRemapWrapperPath = fileURLToPath(new URL('./rustc_remap_wrapper.sh', import.meta.url));

function canonicalPathVariants(targetPath, baseDir = process.cwd()) {
  const resolved = resolve(baseDir, targetPath);
  const variants = [resolved];
  try {
    const canonical = realpathSync(resolved);
    if (canonical && canonical !== resolved) variants.push(canonical);
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR' && error?.code !== 'EACCES' && error?.code !== 'ELOOP') {
      throw error;
    }
  }
  return variants;
}

function discoverCargoConfigFiles(root, baseEnv = process.env) {
  const resolvedRoot = resolve(root);
  const paths = [];
  const seen = new Set();
  const addConfigDir = (dir) => {
    // Cargo selects legacy `config` before `config.toml` when both exist in the same directory.
    for (const name of ['config', 'config.toml']) {
      const candidate = join(dir, name);
      if (!seen.has(candidate)) {
        seen.add(candidate);
        paths.push(candidate);
      }
    }
  };
  // Cargo invoked from `cwd = resolvedRoot` with `--manifest-path` walks upward from `cwd`, then `$CARGO_HOME`.
  let cur = resolvedRoot;
  while (true) {
    addConfigDir(join(cur, '.cargo'));
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  const homeDir = resolve(resolvedRoot, baseEnv.HOME?.trim() || homedir());
  const cargoHome = baseEnv.CARGO_HOME?.trim() ? resolve(resolvedRoot, baseEnv.CARGO_HOME.trim()) : join(homeDir, '.cargo');
  addConfigDir(cargoHome);
  return paths;
}

function resolveExecutableSync(name, pathEnv = process.env.PATH ?? '', cwd = process.cwd()) {
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = resolve(cwd, dir, name);
    try {
      const info = statSync(candidate);
      if (info.isFile() && (info.mode & 0o111) !== 0) return candidate;
    } catch (error) {
      if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'EACCES' || error.code === 'ELOOP') continue;
      throw error;
    }
  }
  return name;
}

const BUILD_TRACKED_KEYS = new Set(['rustc', 'rustc-wrapper', 'rustc-workspace-wrapper']);

function parseTomlBasicString(raw) {
  if (!raw.startsWith('"') || !raw.endsWith('"') || raw.length < 2) return { ok: false };
  try {
    // Expand TOML 8-hex \UXXXXXXXX escapes as JSON-safe escaped substrings before JSON.parse.
    const expanded = raw.replace(/\\(?:\\|U([0-9A-Fa-f]{8}))/g, (match, hex) => {
      if (!hex) return match;
      const cp = Number.parseInt(hex, 16);
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) throw new Error('Invalid codepoint');
      return JSON.stringify(String.fromCodePoint(cp)).slice(1, -1);
    });
    const value = JSON.parse(expanded);
    return typeof value === 'string' ? { ok: true, value } : { ok: false };
  } catch {
    return { ok: false };
  }
}

function parseTomlStringValue(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"""') || trimmed.startsWith("'''")) return { ok: false };
  if (trimmed.startsWith("'")) {
    if (trimmed.length >= 2 && trimmed.endsWith("'") && !trimmed.slice(1, -1).includes("'")) {
      return { ok: true, value: trimmed.slice(1, -1) };
    }
    return { ok: false };
  }
  if (trimmed.startsWith('"')) return parseTomlBasicString(trimmed);
  return { ok: false };
}

function parseTomlKeyPath(raw) {
  const s = raw.trim();
  if (!s) return null;
  const segments = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i += 1;
    if (i >= s.length) return null;
    if (s[i] === '"') {
      let j = i + 1;
      while (j < s.length) {
        if (s[j] === '\\') { j += 2; continue; }
        if (s[j] === '"') break;
        j += 1;
      }
      if (j >= s.length) return null;
      const parsed = parseTomlBasicString(s.slice(i, j + 1));
      if (!parsed.ok) return null;
      segments.push(parsed.value);
      i = j + 1;
    } else if (s[i] === "'") {
      const j = s.indexOf("'", i + 1);
      if (j === -1) return null;
      segments.push(s.slice(i + 1, j));
      i = j + 1;
    } else {
      let j = i;
      while (j < s.length && /[A-Za-z0-9_-]/.test(s[j])) j += 1;
      if (j === i) return null;
      segments.push(s.slice(i, j));
      i = j;
    }
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i += 1;
    if (i < s.length) {
      if (s[i] !== '.') return null;
      i += 1;
      if (i >= s.length) return null;
    }
  }
  return segments.length > 0 ? segments : null;
}

function splitTopLevel(text, sepChar, { firstOnly = false } = {}) {
  const parts = [];
  let quote = null;
  let depthBrace = 0;
  let depthBracket = 0;
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote === '"') {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"') quote = null;
    } else if (quote === "'") {
      if (ch === "'") quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '{') {
      depthBrace += 1;
    } else if (ch === '}') {
      depthBrace = Math.max(0, depthBrace - 1);
    } else if (ch === '[') {
      depthBracket += 1;
    } else if (ch === ']') {
      depthBracket = Math.max(0, depthBracket - 1);
    } else if (ch === sepChar && depthBrace === 0 && depthBracket === 0) {
      if (firstOnly) return [text.slice(0, i), text.slice(i + 1)];
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  if (firstOnly) return null;
  parts.push(text.slice(start));
  return parts;
}

function stripTomlCommentTrackingMultiline(rawLine, state) {
  let out = '';
  let i = 0;
  while (i < rawLine.length) {
    if (state.multi) {
      const delim = state.multi;
      const q = delim[0];
      if (delim === '"""' && rawLine[i] === '\\') {
        i += 2;
        continue;
      }
      if (rawLine.startsWith(delim, i)) {
        // TOML allows up to 2 immediately following quote characters at the end of a multiline string (3..5 quotes).
        let end = i + 3;
        while (end < rawLine.length && end < i + 5 && rawLine[end] === q) end += 1;
        out += delim;
        state.multi = null;
        i = end;
        continue;
      }
      i += 1;
      continue;
    }
    const ch = rawLine[i];
    if (rawLine.startsWith('"""', i) || rawLine.startsWith("'''", i)) {
      const delim = rawLine.slice(i, i + 3);
      out += delim;
      state.multi = delim;
      i += 3;
      continue;
    }
    if (ch === '"') {
      let j = i + 1;
      while (j < rawLine.length) {
        if (rawLine[j] === '\\') { j += 2; continue; }
        if (rawLine[j] === '"') break;
        j += 1;
      }
      out += rawLine.slice(i, Math.min(rawLine.length, j + 1));
      i = j + 1;
      continue;
    }
    if (ch === "'") {
      const j = rawLine.indexOf("'", i + 1);
      if (j === -1) {
        out += rawLine.slice(i);
        break;
      }
      out += rawLine.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (ch === '#') break;
    if (ch === '[') {
      state.arrayDepth += 1;
    } else if (ch === ']') {
      state.arrayDepth -= 1;
      if (state.arrayDepth < 0) state.bracketError = true;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function parseCargoIncludeArray(rhs) {
  const trimmed = rhs.trim();
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return { ok: false };
  const inner = trimmed.slice(1, -1).trim();
  if (!inner) return { ok: true, entries: [] };
  const entries = [];
  for (const rawItem of splitTopLevel(inner, ',')) {
    const item = rawItem.trim();
    if (!item) continue;
    if (item.startsWith('{') && item.endsWith('}')) {
      let incPath = null;
      let optional = false;
      for (const rawField of splitTopLevel(item.slice(1, -1), ',')) {
        const field = rawField.trim();
        if (!field) continue;
        const pair = splitTopLevel(field, '=', { firstOnly: true });
        if (!pair) return { ok: false };
        const keyPath = parseTomlKeyPath(pair[0]);
        if (!keyPath || keyPath.length !== 1) return { ok: false };
        const val = pair[1].trim();
        if (keyPath[0] === 'path') {
          const parsed = parseTomlStringValue(val);
          if (!parsed.ok || !parsed.value) return { ok: false };
          incPath = parsed.value;
        } else if (keyPath[0] === 'optional') {
          if (val !== 'true' && val !== 'false') return { ok: false };
          optional = val === 'true';
        } else {
          return { ok: false };
        }
      }
      if (!incPath) return { ok: false };
      entries.push({ path: incPath, optional });
    } else {
      const parsed = parseTomlStringValue(item);
      if (!parsed.ok || !parsed.value) return { ok: false };
      entries.push({ path: parsed.value, optional: false });
    }
  }
  return { ok: true, entries };
}

function supportsCargoConfigInclude(versionLine) {
  const match = typeof versionLine === 'string'
    ? versionLine.trim().match(/^cargo\s+(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?(?:\s|$)/)
    : null;
  if (!match) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  const prerelease = Boolean(match[4]);
  if (major !== 1) return major > 1;
  if (minor !== 93) return minor > 93;
  return patch > 0 || !prerelease;
}

/**
 * Extracts only the `[build]` compiler/wrapper keys (`rustc`, `rustc-wrapper`,
 * `rustc-workspace-wrapper`) and top-level `include` directives from a Cargo
 * config file, handling bare, quoted, dotted, and inline-table forms. Unrecognized
 * value forms on tracked keys or includes are marked ambiguous so callers fail closed.
 */
function extractCargoBuildSettings(configPath) {
  let text;
  try {
    text = readFileSync(configPath, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR' || error?.code === 'EISDIR' || error?.code === 'ELOOP') {
      return null;
    }
    throw error;
  }
  const settings = {};
  const includes = [];
  let includeAmbiguous = false;
  let hasIncludeDirective = false;
  let sectionPath = [];
  const state = { multi: null, arrayDepth: 0, bracketError: false };
  const recordKey = (key, rawVal) => {
    const parsed = parseTomlStringValue(rawVal);
    settings[key] = parsed.ok ? { value: parsed.value, configPath } : { ambiguous: true, configPath };
  };
  for (const rawLine of text.split(/\r?\n/)) {
    const wasMulti = Boolean(state.multi);
    const wasInArray = state.arrayDepth > 0;
    const line = stripTomlCommentTrackingMultiline(rawLine, state).trim();
    if (wasMulti || wasInArray || !line) continue;
    if (line.startsWith('[')) {
      const isArray = line.startsWith('[[') && line.endsWith(']]');
      const isTable = !isArray && line.endsWith(']');
      if (isArray || isTable) {
        const inner = isArray ? line.slice(2, -2) : line.slice(1, -1);
        sectionPath = parseTomlKeyPath(inner) ?? ['__invalid__'];
        if (sectionPath[0] === 'include') {
          hasIncludeDirective = true;
          includeAmbiguous = true;
        }
        continue;
      }
    }
    const eq = splitTopLevel(line, '=', { firstOnly: true });
    if (!eq) continue;
    const keyPath = parseTomlKeyPath(eq[0]);
    if (!keyPath) continue;
    const fullPath = [...sectionPath, ...keyPath];
    const rhs = eq[1].trim();
    if (fullPath[0] === 'include') {
      hasIncludeDirective = true;
      if (fullPath.length === 1) {
        const parsed = parseCargoIncludeArray(rhs);
        if (parsed.ok) includes.push(...parsed.entries);
        else includeAmbiguous = true;
      } else {
        includeAmbiguous = true;
      }
    } else if (fullPath.length === 2 && fullPath[0] === 'build' && BUILD_TRACKED_KEYS.has(fullPath[1])) {
      recordKey(fullPath[1], rhs);
    } else if (fullPath.length === 1 && fullPath[0] === 'build' && rhs.startsWith('{')) {
      if (!rhs.endsWith('}')) {
        for (const k of BUILD_TRACKED_KEYS) settings[k] = { ambiguous: true, configPath };
      } else {
        for (const entry of splitTopLevel(rhs.slice(1, -1), ',')) {
          const trimmedEntry = entry.trim();
          if (!trimmedEntry) continue;
          const pair = splitTopLevel(trimmedEntry, '=', { firstOnly: true });
          if (!pair) continue;
          const entryKey = parseTomlKeyPath(pair[0]);
          if (entryKey?.length === 1 && BUILD_TRACKED_KEYS.has(entryKey[0])) {
            recordKey(entryKey[0], pair[1]);
          }
        }
      }
    }
  }
  if (state.multi || state.arrayDepth !== 0 || state.bracketError) {
    includeAmbiguous = true;
  }
  return { settings, includes, includeAmbiguous, hasIncludeDirective };
}

function readEffectiveCargoBuildConfig(root, baseEnv = process.env) {
  const baseFiles = discoverCargoConfigFiles(root, baseEnv);
  const allFiles = [...baseFiles];
  const seenFileSet = new Set(baseFiles);
  const addTrackedFile = (filePath) => {
    if (!seenFileSet.has(filePath)) {
      seenFileSet.add(filePath);
      allFiles.push(filePath);
    }
  };
  const resolved = { rustc: null, 'rustc-wrapper': null, 'rustc-workspace-wrapper': null };
  let hasAmbiguousInclude = false;
  let ambiguousIncludePath = null;
  let hasIncludeDirective = false;
  let includeDirectivePath = null;
  const markAmbiguousInclude = (cfgPath) => {
    hasAmbiguousInclude = true;
    ambiguousIncludePath ??= cfgPath;
  };

  const MAX_INCLUDE_DEPTH = 16;
  const MAX_INCLUDED_FILES = 64;
  let includedCount = 0;

  const mergeFileTree = (cfgPath, activeStack, depth, optional = false, declaredBy = cfgPath) => {
    const parsed = extractCargoBuildSettings(cfgPath);
    if (parsed === null) {
      if (!optional) markAmbiguousInclude(declaredBy);
      return false;
    }
    if (parsed.hasIncludeDirective) {
      hasIncludeDirective = true;
      includeDirectivePath ??= cfgPath;
    }
    if (parsed.includeAmbiguous) markAmbiguousInclude(cfgPath);
    for (const key of BUILD_TRACKED_KEYS) {
      if (resolved[key] === null && Object.hasOwn(parsed.settings, key)) {
        resolved[key] = parsed.settings[key];
      }
    }
    if (parsed.includes.length > 0) {
      let canonical = cfgPath;
      try { canonical = realpathSync(cfgPath); } catch {}
      const nextStack = new Set(activeStack);
      nextStack.add(canonical);
      // In Cargo, the including file overrides included files, and later `include` entries override earlier ones.
      for (let i = parsed.includes.length - 1; i >= 0; i -= 1) {
        const inc = parsed.includes[i];
        const incPath = resolve(dirname(cfgPath), inc.path);
        addTrackedFile(incPath);
        let incCanonical = incPath;
        try { incCanonical = realpathSync(incPath); } catch {}
        if (depth >= MAX_INCLUDE_DEPTH || includedCount >= MAX_INCLUDED_FILES || nextStack.has(incCanonical)) {
          markAmbiguousInclude(cfgPath);
          continue;
        }
        includedCount += 1;
        mergeFileTree(incPath, nextStack, depth + 1, inc.optional, cfgPath);
      }
    }
    return true;
  };

  // Within each directory, Cargo selects legacy `config` over `config.toml` when both exist.
  const seenDirsWithLegacy = new Set();
  for (const cfgPath of baseFiles) {
    const dir = dirname(cfgPath);
    if (cfgPath.endsWith(`${sep}config.toml`) && seenDirsWithLegacy.has(dir)) continue;
    const existed = mergeFileTree(cfgPath, new Set(), 0, true);
    if (existed && cfgPath.endsWith(`${sep}config`)) seenDirsWithLegacy.add(dir);
  }
  return {
    files: allFiles,
    build: resolved,
    hasAmbiguousInclude,
    ambiguousIncludePath,
    hasIncludeDirective,
    includeDirectivePath,
  };
}

function envStateToken(env, key) {
  return typeof env[key] === 'string' ? `set:${env[key]}` : 'unset';
}

export function buildRustCargoEnv(root, baseEnv = process.env, { realRustc, buildConfig } = {}) {
  const resolvedRoot = resolve(root);
  const homeDir = resolve(resolvedRoot, baseEnv.HOME?.trim() || homedir());
  const homeVariants = canonicalPathVariants(homeDir, resolvedRoot);
  const rootVariants = canonicalPathVariants(resolvedRoot);
  const remapArgs = [];
  const seenPrefixes = new Set();
  const addRemap = (prefix, replacement) => {
    if (!prefix || seenPrefixes.has(prefix)) return;
    seenPrefixes.add(prefix);
    remapArgs.push(`--remap-path-prefix=${prefix}=${replacement}`);
  };
  for (const h of homeVariants) addRemap(h, 'build-home');
  const cargoHomeEnv = baseEnv.CARGO_HOME?.trim();
  if (cargoHomeEnv) {
    for (const c of canonicalPathVariants(cargoHomeEnv, resolvedRoot)) {
      if (!homeVariants.some((h) => isPathWithin(h, c))) addRemap(c, 'build-cargo-home');
    }
  }
  const rustupHomeEnv = baseEnv.RUSTUP_HOME?.trim();
  if (rustupHomeEnv) {
    for (const u of canonicalPathVariants(rustupHomeEnv, resolvedRoot)) {
      if (!homeVariants.some((h) => isPathWithin(h, u))) addRemap(u, 'build-rustup-home');
    }
  }
  for (const r of rootVariants) addRemap(r, 'ava-protocol');

  const rustcEnv = baseEnv.RUSTC?.trim() || '';
  const buildRustcEnv = baseEnv.CARGO_BUILD_RUSTC?.trim() || '';
  if (!rustcEnv && !buildRustcEnv) {
    const effectiveConfig = buildConfig ?? readEffectiveCargoBuildConfig(resolvedRoot, baseEnv);
    const build = effectiveConfig.build ?? effectiveConfig;
    if (build.rustc && (build.rustc.ambiguous || build.rustc.value.trim() !== '')) {
      throw new Error(
        `Cargo config ${build.rustc.configPath} sets [build].rustc, which cannot be composed with build_runtime path remapping; set RUSTC in the environment instead`,
      );
    }
    if (effectiveConfig.hasAmbiguousInclude) {
      throw new Error(
        `Cargo config ${effectiveConfig.ambiguousIncludePath} uses an unparsed or unresolved include directive that may set [build].rustc; set RUSTC in the environment or inline [build] settings`,
      );
    }
  }

  const resolveRustcCandidate = (value) => (
    value && (value.includes('/') || value.includes('\\')) ? resolve(resolvedRoot, value) : value
  );
  const resolvedRustcEnv = resolveRustcCandidate(rustcEnv);
  const resolvedBuildRustcEnv = resolveRustcCandidate(buildRustcEnv);
  const safeRealRustc = realRustc && realRustc !== rustcRemapWrapperPath ? realRustc : null;
  const resolvedAvaRealRustc = resolveRustcCandidate(baseEnv.AVA_REAL_RUSTC?.trim() || '');

  let resolvedRealRustc;
  if (resolvedRustcEnv && resolvedRustcEnv !== rustcRemapWrapperPath) {
    resolvedRealRustc = resolvedRustcEnv;
  } else if (resolvedRustcEnv === rustcRemapWrapperPath) {
    resolvedRealRustc =
      (resolvedAvaRealRustc && resolvedAvaRealRustc !== rustcRemapWrapperPath ? resolvedAvaRealRustc : null)
      || safeRealRustc
      || resolveExecutableSync('rustc', baseEnv.PATH, resolvedRoot);
  } else if (resolvedBuildRustcEnv && resolvedBuildRustcEnv !== rustcRemapWrapperPath) {
    resolvedRealRustc = resolvedBuildRustcEnv;
  } else {
    resolvedRealRustc = safeRealRustc || resolveExecutableSync('rustc', baseEnv.PATH, resolvedRoot);
  }

  // Inject --remap-path-prefix via RUSTC shim so Cargo resolves .cargo/config.toml
  // ([build].rustc-wrapper, [build].rustc-workspace-wrapper, [build].rustflags,
  // [target.<triple>].rustflags, [target.'cfg(...)'].rustflags) and env overrides natively.
  const effectiveRemapArgs = remapArgs.join('\x1f');
  const env = {
    ...baseEnv,
    RUSTC: rustcRemapWrapperPath,
    AVA_REAL_RUSTC: resolvedRealRustc,
    AVA_RUST_REMAP_ARGS: effectiveRemapArgs,
  };
  delete env.CARGO_BUILD_RUSTC;
  delete env.AVA_RUSTC_CHAIN_WRAPPER;
  return { env, effectiveRemapArgs };
}

function configRelativeBaseDir(configPath) {
  // Cargo's ConfigRelativePath resolves file-relative paths against `config_path.parent().parent()`
  // uniformly across `.cargo/config*`, `$CARGO_HOME/config*`, and included config files.
  return dirname(dirname(configPath));
}

async function resolveActiveWrapperIdentities(root, baseEnv, buildConfig) {
  const resolvedRoot = resolve(root);
  const pathEnv = baseEnv.PATH ?? '';
  const selectWrapper = (envKey, buildEnvKey, cfgKey) => {
    if (typeof baseEnv[envKey] === 'string') return { source: envKey, value: baseEnv[envKey].trim(), baseDir: resolvedRoot };
    if (typeof baseEnv[buildEnvKey] === 'string') return { source: buildEnvKey, value: baseEnv[buildEnvKey].trim(), baseDir: resolvedRoot };
    const cfg = buildConfig[cfgKey];
    if (!cfg) return null;
    if (cfg.ambiguous) return { source: cfgKey, ambiguous: true };
    return { source: cfgKey, value: cfg.value.trim(), baseDir: configRelativeBaseDir(cfg.configPath) };
  };

  const specs = [
    ['rustc-wrapper', selectWrapper('RUSTC_WRAPPER', 'CARGO_BUILD_RUSTC_WRAPPER', 'rustc-wrapper')],
    ['rustc-workspace-wrapper', selectWrapper('RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER', 'rustc-workspace-wrapper')],
  ];

  const records = [];
  const paths = [];
  let cacheable = true;
  for (const [kind, spec] of specs) {
    if (!spec) continue;
    if (spec.ambiguous) {
      cacheable = false;
      records.push([kind, 'ambiguous', '', '', '']);
      continue;
    }
    if (!spec.value) continue;
    const absPath = spec.value.includes('/') || spec.value.includes('\\')
      ? resolve(spec.baseDir, spec.value)
      : await resolveExecutable(spec.value, pathEnv, { cwd: resolvedRoot, fallbackToName: false });
    if (!absPath) {
      cacheable = false;
      records.push([kind, spec.value, '', '', 'missing']);
      continue;
    }
    const contentHash = await hashOptionalFile(absPath);
    if (contentHash === 'missing') {
      cacheable = false;
      records.push([kind, spec.value, absPath, '', 'missing']);
      continue;
    }
    let canonical = absPath;
    try { canonical = realpathSync(absPath); } catch {}
    paths.push(absPath);
    records.push([kind, spec.value, absPath, canonical, contentHash]);
  }
  return { records, paths, cacheable };
}

async function rustCompilerIdentity(root, cachedRust, signal) {
  const effectiveConfig = readEffectiveCargoBuildConfig(root, process.env);
  const {
    files: cargoConfigFiles,
    build: buildConfig,
    hasAmbiguousInclude,
    hasIncludeDirective,
    includeDirectivePath,
  } = effectiveConfig;
  const rustcEnv = process.env.RUSTC?.trim() || process.env.CARGO_BUILD_RUSTC?.trim() || '';
  const [cargoPathResolved, rustcPath] = await Promise.all([
    resolveExecutable('cargo', process.env.PATH ?? '', { cwd: root, fallbackToName: false }),
    rustcEnv
      ? (rustcEnv.includes('/') || rustcEnv.includes('\\')
        ? Promise.resolve(resolve(root, rustcEnv))
        : resolveExecutable(rustcEnv, process.env.PATH ?? '', { cwd: root }))
      : resolveExecutable('rustc', process.env.PATH ?? '', { cwd: root }),
  ]);
  const cargoPathForRun = cargoPathResolved || 'cargo';
  const { env: rustCargoEnv, effectiveRemapArgs } = buildRustCargoEnv(root, process.env, {
    realRustc: rustcPath,
    buildConfig: effectiveConfig,
  });
  const cargoBuildEnv = { ...rustCargoEnv, CARGO_TARGET_DIR: join(root, '.build/rust-target') };
  const cargoVersion = await runTool(cargoPathForRun, ['--version'], {
    cwd: root,
    capture: true,
    signal,
    env: cargoBuildEnv,
  });
  if (hasIncludeDirective && !supportsCargoConfigInclude(cargoVersion)) {
    throw new Error(
      `Cargo config ${includeDirectivePath} uses include, which requires Cargo 1.93.0 or newer (found ${cargoVersion || 'unknown version'})`,
    );
  }
  const homeDir = resolve(root, process.env.HOME?.trim() || homedir());
  const rustupHome = resolve(root, process.env.RUSTUP_HOME?.trim() || join(homeDir, '.rustup'));
  const rustupSettings = join(rustupHome, 'settings.toml');
  const toolchainFiles = [
    join(root, 'rust-toolchain.toml'),
    join(root, 'rust-toolchain'),
    join(root, rustCustodyDir, 'rust-toolchain.toml'),
    join(root, rustCustodyDir, 'rust-toolchain'),
  ];
  const effectiveRealRustc = rustCargoEnv.AVA_REAL_RUSTC || rustcPath;
  const effectiveRustcPath = effectiveRealRustc.includes('/') || effectiveRealRustc.includes('\\')
    ? resolve(root, effectiveRealRustc)
    : await resolveExecutable(effectiveRealRustc, process.env.PATH ?? '', { cwd: root, fallbackToName: false });
  const activeWrappers = await resolveActiveWrapperIdentities(root, process.env, buildConfig);
  const customRustcHash = rustcEnv
    ? (effectiveRustcPath ? await hashOptionalFile(effectiveRustcPath) : 'missing')
    : null;
  const cacheable = !hasAmbiguousInclude
    && Boolean(cargoPathResolved)
    && Boolean(effectiveRustcPath)
    && activeWrappers.cacheable
    && (customRustcHash === null || customRustcHash !== 'missing');
  const rustcPathForRun = effectiveRustcPath || effectiveRealRustc;
  const targetRustflags = Object.keys(process.env)
    .filter((key) => /^CARGO_TARGET_.*_RUSTFLAGS$/.test(key))
    .sort()
    .map((key) => `${key}=${envStateToken(process.env, key)}`);
  const flags = [
    effectiveRemapArgs,
    envStateToken(process.env, 'RUSTFLAGS'),
    envStateToken(process.env, 'CARGO_ENCODED_RUSTFLAGS'),
    envStateToken(process.env, 'CARGO_BUILD_RUSTFLAGS'),
    ...targetRustflags,
    envStateToken(process.env, 'RUSTC'),
    envStateToken(process.env, 'CARGO_BUILD_RUSTC'),
    envStateToken(process.env, 'RUSTC_WRAPPER'),
    envStateToken(process.env, 'CARGO_BUILD_RUSTC_WRAPPER'),
    envStateToken(process.env, 'RUSTC_WORKSPACE_WRAPPER'),
    envStateToken(process.env, 'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER'),
  ];
  const env = [rustcEnv, process.env.RUSTUP_TOOLCHAIN ?? '', rustupHome, process.env.CARGO_HOME ?? '', ...flags];
  const basePaths = [cargoPathForRun, rustcPathForRun, ...activeWrappers.paths, rustupSettings, ...toolchainFiles, ...cargoConfigFiles];
  const cachedSysroot = typeof cachedRust?.sysrootRustc === 'string' && cachedRust.sysrootRustc ? cachedRust.sysrootRustc : null;
  const probePaths = cachedSysroot ? [...basePaths, cachedSysroot] : basePaths;
  const probeStats = await Promise.all(probePaths.map(statOptional));
  if (
    cacheable
    && cachedRust
    && cachedRust.cacheable === true
    && typeof cachedRust.version === 'string'
    && typeof cachedRust.rustcHash === 'string'
    && (cachedSysroot === null || typeof cachedRust.sysrootRustcHash === 'string')
    && cachedRust.cargoPath === cargoPathForRun
    && cachedRust.cargoVersion === cargoVersion
    && cachedRust.rustcPath === rustcPathForRun
    && cachedRust.remapArgs === effectiveRemapArgs
    && Array.isArray(cachedRust.cargoConfigs)
    && equalTuples(activeWrappers.records, cachedRust.activeWrappers)
    && (customRustcHash === null || cachedRust.rustcHash === customRustcHash)
    && equalStringLists(env, cachedRust.env)
    && equalTuples(probeStats, cachedRust.stats)
  ) {
    return {
      cargoPath: cargoPathForRun,
      cargoVersion,
      cargoBuildEnv,
      version: cachedRust.version,
      rustcPath: rustcPathForRun,
      rustcHash: cachedRust.rustcHash,
      sysrootRustc: cachedSysroot,
      sysrootRustcHash: cachedSysroot ? cachedRust.sysrootRustcHash : null,
      remapArgs: effectiveRemapArgs,
      env,
      flags,
      cargoConfigs: cachedRust.cargoConfigs,
      activeWrappers: activeWrappers.records,
      cacheable: true,
      stats: probeStats,
    };
  }
  const [version, sysroot, cargoConfigs, rustcHash] = await Promise.all([
    runTool(rustcPathForRun, ['--version'], { cwd: root, capture: true, signal }),
    runTool(rustcPathForRun, ['--print', 'sysroot'], { cwd: root, capture: true, signal }).catch(() => ''),
    Promise.all(cargoConfigFiles.map(async (filePath) => [filePath, await hashOptionalFile(filePath)])),
    customRustcHash !== null
      ? Promise.resolve(customRustcHash)
      : (effectiveRustcPath ? hashOptionalFile(effectiveRustcPath) : Promise.resolve('missing')),
  ]);
  const sysrootRustc = sysroot ? join(sysroot, 'bin', 'rustc') : null;
  const [sysrootRustcHash, sysrootStat] = sysrootRustc
    ? await Promise.all([
      sysrootRustc === rustcPathForRun ? Promise.resolve(rustcHash) : hashOptionalFile(sysrootRustc),
      sysrootRustc === cachedSysroot ? Promise.resolve(probeStats[basePaths.length]) : statOptional(sysrootRustc),
    ])
    : [null, null];
  const baseStats = probeStats.slice(0, basePaths.length);
  const stats = sysrootRustc ? [...baseStats, sysrootStat] : baseStats;
  return {
    cargoPath: cargoPathForRun,
    cargoVersion,
    cargoBuildEnv,
    version,
    rustcPath: rustcPathForRun,
    rustcHash,
    sysrootRustc,
    sysrootRustcHash,
    remapArgs: effectiveRemapArgs,
    env,
    flags,
    cargoConfigs,
    activeWrappers: activeWrappers.records,
    cacheable: cacheable && rustcHash !== 'missing',
    stats,
  };
}

async function discoverInputPaths(root) {
  const [tsSourcesNested, rustSrcFiles, compilerFilesNested] = await Promise.all([
    Promise.all(packages.map((name) => filesUnder(root, `packages/${name}/src`))),
    filesUnder(root, `${rustCustodyDir}/src`),
    Promise.all(['bin', 'lib'].map((directory) => filesUnder(root, `node_modules/typescript/${directory}`))),
  ]);
  const sources = tsSourcesNested.flat().filter((p) => p.endsWith('.ts')).sort();
  const rustSources = rustSrcFiles.filter((p) => p.endsWith('.rs')).sort();
  const compilerFiles = compilerFilesNested.flat().sort();
  const tsPkgPath = 'node_modules/typescript/package.json';
  const tsPaths = [
    'package.json',
    'package-lock.json',
    'tsconfig.json',
    tsPkgPath,
    ...packages.flatMap((name) => [`packages/${name}/package.json`, `packages/${name}/tsconfig.build.json`]),
    ...sources,
  ].sort();
  const rustPaths = [
    rustCustodyManifest,
    rustCustodyLock,
    ...rustSources,
  ].sort();
  return { sources, rustSources, compilerFiles, tsPkgPath, tsPaths, rustPaths };
}

function isNotRacyClean(statRows, stampStat) {
  if (!stampStat || !Array.isArray(statRows)) return false;
  return statRows.every((row) => (
    Array.isArray(row)
    && row.length === 6
    && BigInt(row[2]) < stampStat.mtimeNs
    && BigInt(row[3]) < stampStat.ctimeNs
  ));
}

async function inputs(root, cachedCompiler, cachedRust, signal, cachedStamp = null, stampStat = null) {
  const discovered = await discoverInputPaths(root);
  const { sources, compilerFiles, tsPkgPath, tsPaths, rustPaths } = discovered;
  const builderPath = fileURLToPath(import.meta.url);
  const [tsStats, rustStats, compilerStats, rust, builderStat, wrapperStat] = await Promise.all([
    statRecords(root, tsPaths),
    statRecords(root, rustPaths),
    statRecords(root, compilerFiles),
    rustCompilerIdentity(root, cachedRust, signal),
    statOptional(builderPath),
    statOptional(rustcRemapWrapperPath),
  ]);
  const currentBuilderStat = [builderStat, wrapperStat];
  let builder;
  let wrapperHash;
  if (
    cachedStamp
    && typeof cachedStamp.builder === 'string'
    && typeof cachedStamp.wrapperHash === 'string'
    && equalTuples(currentBuilderStat, cachedStamp.builderStat)
    && isNotRacyClean(currentBuilderStat, stampStat)
  ) {
    builder = cachedStamp.builder;
    wrapperHash = cachedStamp.wrapperHash;
  } else {
    const [builderBytes, wrapperBytes] = await Promise.all([
      readFile(builderPath),
      readFile(rustcRemapWrapperPath),
    ]);
    wrapperHash = hash(wrapperBytes);
    builder = hash(JSON.stringify([hash(builderBytes), wrapperHash]));
  }

  const compilerStatClean = Boolean(
    cachedCompiler
    && typeof cachedCompiler.hash === 'string'
    && equalTuples(compilerStats, cachedCompiler.stats)
    && isNotRacyClean(compilerStats, stampStat),
  );
  const tsFastHit = Boolean(
    cachedStamp
    && cachedStamp.tsSchema === TS_INPUT_SCHEMA
    && cachedStamp.builder === builder
    && cachedStamp.node === process.version
    && typeof cachedStamp.tsInputHash === 'string'
    && typeof cachedCompiler?.version === 'string'
    && compilerStatClean
    && equalTuples(tsStats, cachedStamp.tsStats)
    && isNotRacyClean(tsStats, stampStat),
  );
  const rustMeta = {
    schema: RUST_INPUT_SCHEMA,
    builder,
    cargo: rust.cargoVersion,
    cargoPath: rust.cargoPath,
    rust: rust.version,
    rustcPath: rust.rustcPath,
    rustcHash: rust.rustcHash,
    sysrootRustc: rust.sysrootRustc,
    sysrootRustcHash: rust.sysrootRustcHash,
    rustFlags: rust.flags,
    cargoConfigs: rust.cargoConfigs,
    activeWrappers: rust.activeWrappers,
  };
  const rustMetaHash = hash(JSON.stringify(rustMeta));
  const rustFastHit = Boolean(
    cachedStamp
    && cachedStamp.rustMetaHash === rustMetaHash
    && typeof cachedStamp.rustInputHash === 'string'
    && equalTuples(rustStats, cachedStamp.rustStats)
    && isNotRacyClean(rustStats, stampStat),
  );

  let version;
  let compilerHash;
  let tsInputHash;
  let rustInputHash;
  const computeTs = async () => {
    if (tsFastHit) {
      version = cachedCompiler.version;
      compilerHash = cachedCompiler.hash;
      tsInputHash = cachedStamp.tsInputHash;
      return;
    }
    let tsPkgBytes;
    const tsRecords = await Promise.all(tsPaths.map(async (path) => {
      const bytes = await readFile(join(root, path));
      if (path === tsPkgPath) tsPkgBytes = bytes;
      return [path, hashInputBytes(path, bytes)];
    }));
    version = JSON.parse(tsPkgBytes.toString('utf8')).version;
    if (compilerStatClean && cachedCompiler.version === version) {
      compilerHash = cachedCompiler.hash;
    } else {
      const compilerRecords = await Promise.all(compilerFiles.map(async (path) => [path, hash(await readFile(join(root, path)))]));
      compilerHash = hash(JSON.stringify(compilerRecords));
    }
    tsInputHash = hash(JSON.stringify({
      schema: TS_INPUT_SCHEMA,
      builder,
      node: process.version,
      typescript: version,
      compilerHash,
      records: tsRecords,
    }));
  };
  const computeRust = async () => {
    if (rustFastHit) {
      rustInputHash = cachedStamp.rustInputHash;
      return;
    }
    const rustRecords = await Promise.all(rustPaths.map(async (path) => [path, hash(await readFile(join(root, path)))]));
    rustInputHash = hash(JSON.stringify({ ...rustMeta, records: rustRecords }));
  };
  await Promise.all([computeTs(), computeRust()]);

  const inputHash = hash(JSON.stringify({ schema: INPUT_HASH_SCHEMA, tsInputHash, rustInputHash }));
  return {
    sources,
    compilerFiles,
    tsPaths,
    rustPaths,
    tsStats,
    rustStats,
    builderStat: currentBuilderStat,
    builder,
    wrapperHash,
    rustMetaHash,
    compiler: { version, hash: compilerHash, stats: compilerStats },
    rust,
    tsInputHash,
    rustInputHash,
    inputHash,
  };
}

async function verifyInputsUnchanged(root, before, signal) {
  const discovered = await discoverInputPaths(root);
  const builderPath = fileURLToPath(import.meta.url);
  if (
    equalStringLists(discovered.tsPaths, before.tsPaths)
    && equalStringLists(discovered.rustPaths, before.rustPaths)
    && equalStringLists(discovered.compilerFiles, before.compilerFiles)
  ) {
    try {
      const [tsStats, rustStats, compilerStats, builderStat, wrapperStat, rustStatsAfter] = await Promise.all([
        statRecords(root, discovered.tsPaths),
        statRecords(root, discovered.rustPaths),
        statRecords(root, discovered.compilerFiles),
        statOptional(builderPath),
        statOptional(rustcRemapWrapperPath),
        Promise.all(before.rust.stats.map(([absPath]) => statOptional(absPath))),
      ]);
      if (
        equalTuples(tsStats, before.tsStats)
        && equalTuples(rustStats, before.rustStats)
        && equalTuples(compilerStats, before.compiler.stats)
        && equalTuples([builderStat, wrapperStat], before.builderStat)
        && equalTuples(rustStatsAfter, before.rust.stats)
      ) {
        return before;
      }
    } catch (error) {
      if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR' && error.code !== 'ELOOP') throw error;
    }
  }
  // Fall back to full content hashing only when a file list or stat tuple changed during compilation.
  const after = await inputs(root, before.compiler, before.rust, signal, null);
  if (before.inputHash !== after.inputHash) {
    throw new Error('Runtime build inputs changed during compilation');
  }
  return after;
}

async function tsOutputIdentity(root, sources, cachedOutputs, cachedOutputStats) {
  const expected = sources.filter((p) => !p.endsWith('.d.ts')).flatMap((p) => {
    const stem = p.replace('/src/', '/dist/').slice(0, -3);
    return [`${stem}.js`, `${stem}.d.ts`];
  }).sort();
  const actual = (await Promise.all(packages.map((name) => filesUnder(root, `packages/${name}/dist`))))
    .flat()
    .filter((p) => p !== custodyBinaryOutput)
    .sort();
  if (!equalStringLists(expected, actual)) return null;
  let stats;
  try {
    stats = await statRecords(root, actual);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'ELOOP') return null;
    throw error;
  }
  if (
    Array.isArray(cachedOutputs)
    && cachedOutputs.length === actual.length
    && cachedOutputs.every((item, i) => Array.isArray(item) && item.length === 2 && item[0] === actual[i] && typeof item[1] === 'string')
    && cachedOutputStats
    && equalTuples(stats, cachedOutputStats)
  ) {
    return { outputs: cachedOutputs, outputStats: stats };
  }
  const outputs = await Promise.all(actual.map(async (path) => [path, hash(await readFile(join(root, path)))]));
  return { outputs, outputStats: stats };
}

async function rustOutputIdentity(root, cachedOutputs, cachedOutputStats) {
  const actual = [custodyBinaryOutput];
  let stats;
  try {
    stats = await statRecords(root, actual);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'ELOOP') return null;
    throw error;
  }
  const binMode = BigInt(stats[0][5]);
  if ((binMode & 0o111n) === 0n) return null;
  if (
    Array.isArray(cachedOutputs)
    && cachedOutputs.length === 1
    && Array.isArray(cachedOutputs[0])
    && cachedOutputs[0].length === 2
    && cachedOutputs[0][0] === custodyBinaryOutput
    && typeof cachedOutputs[0][1] === 'string'
    && cachedOutputStats
    && equalTuples(stats, cachedOutputStats)
  ) {
    return { outputs: cachedOutputs, outputStats: stats };
  }
  const outputs = [[custodyBinaryOutput, hash(await readFile(join(root, custodyBinaryOutput)))]];
  return { outputs, outputStats: stats };
}

export async function buildRuntimeUnlocked(root, { force = false, signal } = {}) {
  root = resolve(root);
  if (signal?.aborted) throw signal.reason ?? new Error('Runtime build aborted');
  const stamp = join(root, '.build/runtime-build.json');
  let cached;
  let stampStat = null;
  if (!force) {
    try {
      [cached, stampStat] = await Promise.all([
        readFile(stamp, 'utf8').then((raw) => JSON.parse(raw)),
        stat(stamp, { bigint: true }),
      ]);
    } catch (error) {
      if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
      cached = undefined;
      stampStat = null;
    }
  }
  const before = await inputs(root, cached?.compiler, cached?.rust, signal, cached ?? null, stampStat);
  const [cachedTsIdentity, cachedRustIdentity] = await Promise.all([
    !force && cached?.tsInputHash === before.tsInputHash
      ? tsOutputIdentity(root, before.sources, cached.tsOutputs, cached.tsOutputStats)
      : Promise.resolve(null),
    !force && before.rust.cacheable && cached?.rust?.cacheable === true && cached?.rustInputHash === before.rustInputHash
      ? rustOutputIdentity(root, cached.rustOutputs, cached.rustOutputStats)
      : Promise.resolve(null),
  ]);
  const tsReady = Boolean(cachedTsIdentity && equalTuples(cachedTsIdentity.outputs, cached?.tsOutputs));
  const rustReady = Boolean(cachedRustIdentity && equalTuples(cachedRustIdentity.outputs, cached?.rustOutputs));

  if (tsReady && rustReady) {
    return { status: 'cached', inputHash: before.inputHash };
  }
  if (signal?.aborted) throw signal.reason ?? new Error('Runtime build aborted');

  const stagedBinary = join(root, custodyBinaryOutput);
  const preservedBinary = join(root, `.build/ava-custody.keep.${process.pid}`);
  const compiler = join(root, 'node_modules/typescript/bin/tsc');
  const rustTargetDir = join(root, '.build/rust-target');
  const wrapperStatePath = join(rustTargetDir, '.ava-wrapper-state.json');
  let nextWrapperFingerprint = null;
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort(signal.reason);
  let binaryPreserved = false;
  let firstError;
  const runStep = (command, args, options) => runTool(command, args, { ...options, signal: controller.signal })
    .catch((err) => { firstError ??= err; controller.abort(); throw err; });

  try {
    await rm(stamp, { force: true });
    if (!tsReady) {
      if (rustReady) {
        await mkdir(join(root, '.build'), { recursive: true });
        await rename(stagedBinary, preservedBinary);
        binaryPreserved = true;
      }
      const removals = await Promise.allSettled(
        packages.map((name) => rm(join(root, 'packages', name, 'dist'), { recursive: true, force: true })),
      );
      const removalFailure = removals.find((result) => result.status === 'rejected');
      if (removalFailure) throw removalFailure.reason;
    } else if (!rustReady) {
      await rm(stagedBinary, { force: true });
    }

    signal?.addEventListener('abort', onExternalAbort, { once: true });
    if (signal?.aborted) onExternalAbort();
    if (signal?.aborted) throw signal.reason ?? new Error('Runtime build aborted');
    const steps = [];
    if (!tsReady) {
      steps.push(runStep(
        process.execPath,
        [compiler, '-b', ...packages.map((name) => `packages/${name}/tsconfig.build.json`), '--force'],
        { cwd: root, stdio: 'inherit' },
      ));
    }
    if (!rustReady) {
      nextWrapperFingerprint = before.rust.cacheable
        ? hash(JSON.stringify({
          wrapperHash: before.wrapperHash,
          remapArgs: before.rust.remapArgs,
          cargoPath: before.rust.cargoPath,
          cargoVersion: before.rust.cargoVersion,
          realRustc: before.rust.rustcPath,
          rustcHash: before.rust.rustcHash,
          sysrootRustc: before.rust.sysrootRustc,
          sysrootRustcHash: before.rust.sysrootRustcHash,
          rustcWrapper: envStateToken(process.env, 'RUSTC_WRAPPER'),
          cargoBuildRustcWrapper: envStateToken(process.env, 'CARGO_BUILD_RUSTC_WRAPPER'),
          rustcWorkspaceWrapper: envStateToken(process.env, 'RUSTC_WORKSPACE_WRAPPER'),
          cargoBuildRustcWorkspaceWrapper: envStateToken(process.env, 'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER'),
          cargoConfigs: before.rust.cargoConfigs,
          activeWrappers: before.rust.activeWrappers,
        }))
        : null;
      let prevWrapperFingerprint = null;
      try {
        prevWrapperFingerprint = JSON.parse(await readFile(wrapperStatePath, 'utf8'))?.wrapperFingerprint ?? null;
      } catch (error) {
        if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
      }
      if (force || !before.rust.cacheable || prevWrapperFingerprint !== nextWrapperFingerprint) {
        await rm(join(rustTargetDir, 'release'), { recursive: true, force: true });
        await rm(wrapperStatePath, { force: true });
      }
      steps.push(runStep(
        before.rust.cargoPath,
        ['build', '--manifest-path', join(root, rustCustodyManifest), '--release', '--locked', '--bin', rustCustodyBinName],
        { cwd: root, stdio: 'inherit', env: before.rust.cargoBuildEnv },
      ));
    }
    await Promise.allSettled(steps);
    if (firstError) throw firstError;
    if (signal?.aborted) throw signal.reason ?? new Error('Runtime build aborted');

    if (!rustReady) {
      await mkdir(dirname(stagedBinary), { recursive: true });
      await copyFile(join(rustTargetDir, 'release', rustCustodyBinName), stagedBinary);
      await chmod(stagedBinary, 0o755);
    } else if (binaryPreserved) {
      await mkdir(dirname(stagedBinary), { recursive: true });
      await rename(preservedBinary, stagedBinary);
      binaryPreserved = false;
    }
  } finally {
    signal?.removeEventListener('abort', onExternalAbort);
    if (binaryPreserved) {
      await mkdir(dirname(stagedBinary), { recursive: true }).catch(() => {});
      await rename(preservedBinary, stagedBinary).catch(() => rm(preservedBinary, { force: true }));
    }
  }

  const [after, tsIdentity, rustIdentity] = await Promise.all([
    verifyInputsUnchanged(root, before, signal),
    tsReady ? Promise.resolve(cachedTsIdentity) : tsOutputIdentity(root, before.sources),
    rustReady ? rustOutputIdentity(root, cachedRustIdentity.outputs, cachedRustIdentity.outputStats) : rustOutputIdentity(root),
  ]);
  if (!tsIdentity || !rustIdentity) throw new Error('Runtime build produced unexpected outputs');

  if (!rustReady && nextWrapperFingerprint !== null) {
    await writeFileAtomic(wrapperStatePath, JSON.stringify({ wrapperFingerprint: nextWrapperFingerprint }) + '\n');
  }

  const { cargoBuildEnv: _ignoredCargoBuildEnv, ...persistedRust } = after.rust;
  await writeFileAtomic(stamp, JSON.stringify({
    inputHash: after.inputHash,
    tsInputHash: after.tsInputHash,
    rustInputHash: after.rustInputHash,
    tsSchema: TS_INPUT_SCHEMA,
    node: process.version,
    tsStats: after.tsStats,
    rustStats: after.rustStats,
    builderStat: after.builderStat,
    builder: after.builder,
    wrapperHash: after.wrapperHash,
    rustMetaHash: after.rustMetaHash,
    tsOutputs: tsIdentity.outputs,
    tsOutputStats: tsIdentity.outputStats,
    rustOutputs: rustIdentity.outputs,
    rustOutputStats: rustIdentity.outputStats,
    compiler: after.compiler,
    rust: persistedRust,
  }) + '\n');
  return { status: 'built', inputHash: after.inputHash };
}

export async function buildRuntime(root, { force = false, signal } = {}) {
  root = resolve(root);
  return withBuildLock(root, () => buildRuntimeUnlocked(root, { force, signal }), { signal });
}

if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.slice(2).some((arg) => arg !== '--force')) throw new Error('Usage: build_runtime.mjs [--force]');
  const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
  const controller = new AbortController();
  const signals = installSignalAbort(controller, (_sig, isFirst) => {
    if (!isFirst) {
      for (const child of activeToolChildren) signalProcessGroup(child, 'SIGKILL');
    }
  });
  try {
    const result = await buildRuntime(root, { force: process.argv.includes('--force'), signal: controller.signal });
    console.log(`Runtime ${result.status}: ${result.inputHash}`);
  } catch (error) {
    if (signals.signal) {
      process.exitCode = signals.signal === 'SIGINT' ? 130 : 143;
    } else {
      throw error;
    }
  } finally {
    signals.dispose();
  }
}
