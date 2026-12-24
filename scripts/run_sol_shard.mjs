import { createHash } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { readdir, stat } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { availableParallelism, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  collectSolidityImportSpecifiers,
  installSignalAbort,
  isPathWithin,
  parseGasSnapshot,
  signalProcessGroup,
  stopProcessGroupWithEscalation,
} from './script-helpers.mjs';

export const DEFAULT_GAS_SHARDS = 6;

async function collectSolidityTests(root, relDir, out) {
  let entries;
  try {
    entries = await readdir(resolve(root, relDir), { withFileTypes: true });
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  await Promise.all(entries.map(async (entry) => {
    if (entry.name.startsWith('.')) return;
    const relPath = `${relDir}/${entry.name}`;
    if (entry.isDirectory()) {
      if (relPath !== 'test/helpers') await collectSolidityTests(root, relPath, out);
    } else if (entry.isFile() && entry.name.endsWith('.t.sol')) {
      out.push(relPath);
    }
  }));
}

export async function discoverSolidityTests(root) {
  const files = [];
  await collectSolidityTests(root, 'test', files);
  const sized = await Promise.all(files.map(async (file) => ({
    file,
    size: (await stat(resolve(root, file))).size,
  })));
  // Assign the longest tests first to spread them across runners.
  sized.sort((a, b) => (b.size - a.size) || a.file.localeCompare(b.file));
  return sized;
}

export function assignShard(sizedFiles, shardIndex, shardTotal) {
  if (!Number.isInteger(shardTotal) || shardTotal < 1) throw new RangeError('shardTotal must be >= 1');
  if (!Number.isInteger(shardIndex) || shardIndex < 0 || shardIndex >= shardTotal) {
    throw new RangeError(`shardIndex must be in 0..${shardTotal - 1}`);
  }
  const loads = new Array(shardTotal).fill(0);
  const buckets = Array.from({ length: shardTotal }, () => []);
  for (const item of sizedFiles) {
    let best = 0;
    for (let i = 1; i < shardTotal; i++) {
      if (loads[i] < loads[best]) best = i;
    }
    buckets[best].push(item.file);
    loads[best] += item.size;
  }
  const selected = buckets[shardIndex].sort();
  const skipped = buckets.flatMap((bucket, i) => (i === shardIndex ? [] : bucket)).sort();
  return { selected, skipped };
}

const SOLIDITY_COMMENT_OR_STRING_RE =
  /\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*|"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$)/g;
const NON_DETERMINISTIC_TEST_RE = /\bfunction\s+(?:testFuzz|invariant)[A-Za-z0-9_]*\s*\(/;
const DETERMINISTIC_TEST_RE = /\bfunction\s+test(?!Fuzz)[A-Za-z0-9_]*\s*\(/;

function extractLocalSolidityImports(source) {
  return collectSolidityImportSpecifiers(source).filter(
    (spec) => (spec.startsWith('./') || spec.startsWith('../')) && !spec.includes('\0') && !spec.includes('\\'),
  );
}

function canonicalPath(absPath) {
  try {
    return realpathSync(absPath);
  } catch {
    return resolve(absPath);
  }
}

function readCachedSource(absPath, sourceCache) {
  if (sourceCache?.has(absPath)) return sourceCache.get(absPath);
  let text;
  try {
    text = readFileSync(absPath, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'EISDIR' || error.code === 'ELOOP') {
      return null;
    }
    throw error;
  }
  sourceCache?.set(absPath, text);
  return text;
}

function hasMatchingTest(source, testRe, { filePath = null, root = null, sourceCache = null } = {}) {
  const cleaned = source.replace(SOLIDITY_COMMENT_OR_STRING_RE, ' ');
  if (testRe.test(cleaned)) return true;
  if (!filePath) return false;

  const realRoot = root ? canonicalPath(resolve(root)) : null;
  const startPath = canonicalPath(resolve(filePath));
  const visited = new Set([startPath]);
  const stack = [{ path: startPath, text: source }];

  while (stack.length > 0) {
    const current = stack.pop();
    const baseDir = dirname(current.path);
    for (const spec of extractLocalSolidityImports(current.text)) {
      const candidate = canonicalPath(resolve(baseDir, spec));
      if ((realRoot && !isPathWithin(realRoot, candidate)) || visited.has(candidate)) continue;
      visited.add(candidate);
      const imported = readCachedSource(candidate, sourceCache);
      if (imported === null) continue;
      if (testRe.test(imported.replace(SOLIDITY_COMMENT_OR_STRING_RE, ' '))) return true;
      stack.push({ path: candidate, text: imported });
    }
  }
  return false;
}

export function hasNonDeterministicTests(source, options) {
  return hasMatchingTest(source, NON_DETERMINISTIC_TEST_RE, options);
}

export function hasDeterministicTests(source, options) {
  return hasMatchingTest(source, DETERMINISTIC_TEST_RE, options);
}

export function extractDeclaredContracts(source) {
  const cleaned = source.replace(SOLIDITY_COMMENT_OR_STRING_RE, ' ');
  const contracts = new Set();
  for (const match of cleaned.matchAll(/\b(?:(abstract)\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    if (!match[1]) contracts.add(match[2]);
  }
  return contracts;
}

export function collectDeclaredContracts(root, relFiles, sourceCache = null) {
  const contracts = new Set();
  for (const file of relFiles) {
    const absPath = resolve(root, file);
    const source = sourceCache
      ? readCachedSource(canonicalPath(absPath), sourceCache)
      : readFileSync(absPath, 'utf8');
    if (source === null) continue;
    for (const name of extractDeclaredContracts(source)) {
      contracts.add(name);
    }
  }
  return contracts;
}

export function verifyGasSubset(baselineText, shardText, options = {}) {
  const baseline = parseGasSnapshot(baselineText);
  const shard = parseGasSnapshot(shardText);
  const diffs = [];
  for (const [key, actual] of shard) {
    const expected = baseline.get(key);
    if (expected === undefined) diffs.push(`Missing in .gas-snapshot: ${key} (gas: ${actual})`);
    else if (expected !== actual) diffs.push(`Gas drift for ${key}: expected ${expected}, got ${actual}`);
  }

  const allNonInvariantContracts = options.allNonInvariantContracts
    ? new Set(options.allNonInvariantContracts)
    : null;
  const shardContracts = options.shardContracts
    ? new Set(options.shardContracts)
    : null;

  if (allNonInvariantContracts || shardContracts) {
    const reportedSuites = new Set();
    const suiteDiffs = [];
    const testDiffs = [];
    for (const key of baseline.keys()) {
      const suite = key.slice(0, key.indexOf(':'));
      if (allNonInvariantContracts && !allNonInvariantContracts.has(suite) && !reportedSuites.has(suite)) {
        reportedSuites.add(suite);
        suiteDiffs.push(`Orphan suite in .gas-snapshot (no matching contract in non-invariant test/**/*.t.sol): ${suite}`);
      }
      if (shardContracts && shardContracts.has(suite) && !shard.has(key)) {
        testDiffs.push(`Orphan test in .gas-snapshot (not produced by shard for contract ${suite}): ${key}`);
      }
    }
    diffs.push(...suiteDiffs, ...testDiffs);
  }

  return { checked: shard.size, diffs };
}

export function mergeGasSnapshots(shardTexts) {
  const merged = new Map();
  for (const text of shardTexts) {
    if (!text) continue;
    for (const [key, gas] of parseGasSnapshot(text)) {
      if (merged.has(key)) {
        throw new Error(`Duplicate gas snapshot entry across shards: ${key}`);
      }
      merged.set(key, gas);
    }
  }
  const keys = [...merged.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const content = keys.length > 0
    ? `${keys.map((key) => `${key} (gas: ${merged.get(key)})`).join('\n')}\n`
    : '';
  return { count: keys.length, content };
}

export function parseShardArgs(argv) {
  let checkGas = false;
  let snap = false;
  const positional = [];
  for (const arg of argv) {
    if (arg === '--check-gas') {
      checkGas = true;
    } else if (arg === '--snap') {
      snap = true;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}. Usage: run_sol_shard.mjs (<shardIndex> <shardTotal> [--check-gas] | --check-gas | --snap)`);
    } else {
      positional.push(arg);
    }
  }
  if (checkGas && snap) {
    throw new Error('Cannot combine --check-gas and --snap. Usage: run_sol_shard.mjs (<shardIndex> <shardTotal> [--check-gas] | --check-gas | --snap)');
  }
  if (positional.length === 0 && (checkGas || snap)) {
    return { shardIndex: null, shardTotal: null, checkGas, snap, fullSuite: true };
  }
  if (snap || positional.length !== 2) {
    throw new Error('Usage: run_sol_shard.mjs (<shardIndex> <shardTotal> [--check-gas] | --check-gas | --snap)');
  }
  const shardIndex = Number(positional[0]);
  const shardTotal = Number(positional[1]);
  if (!Number.isInteger(shardIndex) || !Number.isInteger(shardTotal)) {
    throw new RangeError('shardIndex and shardTotal must be integers');
  }
  return { shardIndex, shardTotal, checkGas };
}

function formatMatchGlob(files) {
  if (files.length === 0) return null;
  return files.length === 1 ? files[0] : `{${files.join(',')}}`;
}

export function buildShardPlan({
  selected,
  skipped,
  shardIndex,
  checkGas,
  snapFile,
  nonInvariantFuzzFiles = [],
  nonInvariantHasDeterministic = true,
  gasSnapshotOnly = false,
}) {
  const outDir = `.build/out-shard-${shardIndex}`;
  const cacheDir = `.build/cache-shard-${shardIndex}`;
  const skipArgs = skipped.flatMap((file) => ['--skip', file]);
  const commonFlags = ['--offline', '--threads', '0', '--out', outDir, '--cache-path', cacheDir];
  const nonInvariant = selected.filter((file) => !file.startsWith('test/invariant/'));
  const invariant = selected.filter((file) => file.startsWith('test/invariant/'));

  const commands = [];
  if (selected.length > 0) {
    if (gasSnapshotOnly) {
      if (nonInvariant.length > 0 && nonInvariantHasDeterministic) {
        commands.push([
          'snapshot', ...commonFlags,
          '--no-match-path', 'test/invariant/*',
          '--no-match-test', '^(testFuzz|invariant)',
          '--match-path', formatMatchGlob(nonInvariant),
          '--snap', snapFile,
          ...skipArgs,
        ]);
      }
    } else if (!checkGas) {
      commands.push([
        'test', ...commonFlags,
        '--match-path', formatMatchGlob(selected),
        ...skipArgs,
      ]);
    } else {
      if (invariant.length > 0) {
        commands.push([
          'test', ...commonFlags,
          '--match-path', formatMatchGlob(invariant),
          ...skipArgs,
        ]);
      }
      if (nonInvariant.length > 0) {
        // Only spawn pass-1 `forge snapshot` when non-invariant files actually declare deterministic tests.
        if (nonInvariantHasDeterministic) {
          const gasGlob = formatMatchGlob(nonInvariant);
          // `forge snapshot` executes every deterministic test, fails on test failure, and records gas in one pass.
          commands.push([
            'snapshot', ...commonFlags,
            '--no-match-path', 'test/invariant/*',
            '--no-match-test', '^(testFuzz|invariant)',
            '--match-path', gasGlob,
            '--snap', snapFile,
            ...skipArgs,
          ]);
        }
        // Only spawn pass-2 `forge test` when non-invariant files actually declare fuzz or invariant tests.
        if (nonInvariantFuzzFiles.length > 0) {
          commands.push([
            'test', ...commonFlags,
            '--no-match-path', 'test/invariant/*',
            '--match-test', '^(testFuzz|invariant)',
            '--match-path', formatMatchGlob(nonInvariantFuzzFiles),
            ...skipArgs,
          ]);
        }
      }
    }
  }
  return { outDir, cacheDir, nonInvariant, invariant, commands };
}

const activeForgeChildren = new Set();

async function runForge(root, args, { quiet = false, signal, getSignalName } = {}) {
  if (signal?.aborted) {
    throw signal.reason ?? new Error(`forge ${args[0]} aborted`);
  }
  const child = spawn('forge', args, {
    cwd: root,
    stdio: quiet ? ['ignore', 'pipe', 'pipe'] : 'inherit',
    detached: true,
  });
  activeForgeChildren.add(child);
  const stdoutChunks = [];
  const stderrChunks = [];
  if (quiet) {
    child.stdout?.on('data', (chunk) => stdoutChunks.push(chunk));
    child.stderr?.on('data', (chunk) => stderrChunks.push(chunk));
  }
  let clearEscalation = () => {};
  const onAbort = () => {
    clearEscalation();
    const sig = getSignalName?.() ?? signal?.reason?.signal ?? 'SIGTERM';
    clearEscalation = stopProcessGroupWithEscalation(child, sig, 3_000);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  if (signal?.aborted) onAbort();
  let code;
  let exitSignal;
  try {
    [code, exitSignal] = await once(child, 'close');
  } finally {
    clearEscalation();
    signal?.removeEventListener('abort', onAbort);
    activeForgeChildren.delete(child);
  }
  if (signal?.aborted) {
    throw signal.reason ?? new Error(`forge ${args[0]} aborted`);
  }
  if (exitSignal || code !== 0) {
    if (quiet) {
      const out = Buffer.concat(stdoutChunks).toString('utf8').trim();
      const errOut = Buffer.concat(stderrChunks).toString('utf8').trim();
      if (out) console.error(out);
      if (errOut) console.error(errOut);
    }
    throw new Error(`forge ${args[0]} failed (${exitSignal ? `signal ${exitSignal}` : `exit ${code}`})`);
  }
}

function sha256File(absPath) {
  return createHash('sha256').update(readFileSync(absPath)).digest('hex');
}

function writeFileAtomic(targetPath, content) {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    writeFileSync(tmpPath, content);
    renameSync(tmpPath, targetPath);
  } finally {
    if (existsSync(tmpPath)) {
      try { rmSync(tmpPath, { force: true }); } catch {}
    }
  }
}

function collectNonTestSolFilesSync(root, relDir = 'test', out = [], isRoot = true) {
  const absDir = resolve(root, relDir);
  if (!existsSync(absDir)) return out;
  for (const entry of readdirSync(absDir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const relPath = `${relDir}/${entry.name}`;
    if (entry.isDirectory()) {
      collectNonTestSolFilesSync(root, relPath, out, false);
    } else if (entry.isFile() && entry.name.endsWith('.sol') && !entry.name.endsWith('.t.sol')) {
      out.push(relPath);
    }
  }
  if (isRoot) out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return out;
}

export function collectFoundryEnv(env = process.env) {
  const out = {};
  for (const key of Object.keys(env).sort()) {
    if (key.startsWith('FOUNDRY_') && env[key] !== undefined) {
      out[key] = env[key];
    }
  }
  return out;
}

export function allEntryArtifactsPresent(outDirAbs, entry) {
  if (!entry || typeof entry.artifacts !== 'object' || entry.artifacts === null) return false;
  for (const versions of Object.values(entry.artifacts)) {
    if (!versions || typeof versions !== 'object') return false;
    for (const profiles of Object.values(versions)) {
      if (!profiles || typeof profiles !== 'object') return false;
      for (const artifactRef of Object.values(profiles)) {
        const relArtifact = typeof artifactRef === 'string' ? artifactRef : artifactRef?.path;
        if (typeof relArtifact !== 'string' || !existsSync(resolve(outDirAbs, relArtifact))) return false;
      }
    }
  }
  return true;
}

function sameStringArray(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i]);
}

function sameStringRecord(a, b) {
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  const aKeys = Object.keys(a);
  const bKeys = Object.keys(b);
  if (aKeys.length !== bKeys.length) return false;
  return aKeys.every((key) => Object.hasOwn(b, key) && a[key] === b[key]);
}

export function isShardCacheFresh({
  root,
  outDirAbs,
  cache,
  prevMeta,
  foundryConfigHash,
  foundryEnv = {},
  selected,
  skipped,
  testSupportFiles,
}) {
  if (!prevMeta || prevMeta.version !== 2) return false;
  if (prevMeta.foundryConfigHash !== foundryConfigHash) return false;
  if (!sameStringRecord(prevMeta.foundryEnv, foundryEnv)) return false;
  if (prevMeta.cacheFormat !== cache?._format) return false;
  if (!sameStringArray(prevMeta.selected, selected)) return false;
  if (!sameStringArray(prevMeta.skipped, skipped)) return false;
  if (!sameStringArray(prevMeta.testSupportFiles, testSupportFiles)) return false;

  const files = cache?.files ?? {};
  const nonTestHashes = {};
  const cachedTestKeys = [];
  for (const [relPath, entry] of Object.entries(files)) {
    if (relPath.startsWith('test/')) {
      cachedTestKeys.push(relPath);
    } else {
      nonTestHashes[relPath] = entry?.contentHash ?? null;
    }
  }
  if (!sameStringRecord(prevMeta.nonTestHashes, nonTestHashes)) return false;

  const prevDigests = prevMeta.testFileDigests;
  if (!prevDigests || typeof prevDigests !== 'object') return false;
  const prevTestKeys = Object.keys(prevDigests);
  if (prevTestKeys.length !== cachedTestKeys.length) return false;
  for (const relPath of selected) {
    if (!Object.hasOwn(prevDigests, relPath)) return false;
  }
  for (const relPath of cachedTestKeys) {
    const meta = prevDigests[relPath];
    if (!meta) return false;
    const absPath = resolve(root, relPath);
    let info;
    try {
      info = statSync(absPath);
    } catch (error) {
      if (error.code === 'ENOENT' || error.code === 'ENOTDIR' || error.code === 'ELOOP') return false;
      throw error;
    }
    const mtimeSec = Math.floor(info.mtimeMs / 1000);
    if (meta.mtimeSec !== mtimeSec) return false;
    if (sha256File(absPath) !== meta.sha256) return false;
    if (!allEntryArtifactsPresent(outDirAbs, files[relPath])) return false;
  }
  return true;
}

/**
 * Compiles non-test sources first (`forge build --skip test`) and then compiles
 * the shard's entire selected test graph atomically in one deterministic Solc
 * invocation whenever any shard input changes. This keeps `src/`/`script/` warm
 * while guaranteeing bit-for-bit identical `--via-ir` test bytecode across
 * clean, warm incremental, full-suite (`npm run test:sol:gas`), and CI shard runs.
 */
async function compileShardAtomic(
  root,
  { outDir, cacheDir, selected, skipped, quiet = false, skipInitialProdBuild = false, signal, getSignalName },
) {
  if (selected.length === 0) return;
  const outDirAbs = resolve(root, outDir);
  const cacheDirAbs = resolve(root, cacheDir);
  const foundryCachePath = join(cacheDirAbs, 'solidity-files-cache.json');
  const shardMetaPath = join(cacheDirAbs, 'solidity-files-cache.shard.json');
  mkdirSync(outDirAbs, { recursive: true });
  mkdirSync(cacheDirAbs, { recursive: true });

  // 1. Warm production & script sources identically to CI's `forge build --skip test`
  //    (skipped only when this invocation just seeded the shard from an identical production build).
  if (!skipInitialProdBuild) {
    await runForge(
      root,
      ['build', '--offline', '--skip', 'test', '--out', outDir, '--cache-path', cacheDir],
      { quiet, signal, getSignalName },
    );
  }

  const foundryConfigHash = sha256File(resolve(root, 'foundry.toml'));
  const foundryEnv = collectFoundryEnv(process.env);
  const testSupportFiles = collectNonTestSolFilesSync(root);
  const cache = JSON.parse(readFileSync(foundryCachePath, 'utf8'));
  let prevMeta = null;
  try {
    prevMeta = JSON.parse(readFileSync(shardMetaPath, 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
  }

  if (isShardCacheFresh({
    root,
    outDirAbs,
    cache,
    prevMeta,
    foundryConfigHash,
    foundryEnv,
    selected,
    skipped,
    testSupportFiles,
  })) {
    return;
  }

  // 2. Drop all cached `test/` entries (preserving warm `src/` and `script/`) so Solc
  //    recompiles the shard's exact test graph as one clean deterministic batch.
  const prunedFiles = {};
  for (const [relPath, entry] of Object.entries(cache.files ?? {})) {
    if (!relPath.startsWith('test/')) prunedFiles[relPath] = entry;
  }
  writeFileAtomic(foundryCachePath, JSON.stringify({ ...cache, files: prunedFiles }));

  const skipArgs = skipped.flatMap((file) => ['--skip', file]);
  await runForge(
    root,
    ['build', '--offline', '--out', outDir, '--cache-path', cacheDir, ...skipArgs],
    { quiet, signal, getSignalName },
  );

  const updatedCache = JSON.parse(readFileSync(foundryCachePath, 'utf8'));
  const nonTestHashes = {};
  const testFileDigests = {};
  for (const [relPath, entry] of Object.entries(updatedCache.files ?? {})) {
    if (relPath.startsWith('test/')) {
      const absPath = resolve(root, relPath);
      try {
        const info = statSync(absPath);
        testFileDigests[relPath] = {
          sha256: sha256File(absPath),
          mtimeSec: Math.floor(info.mtimeMs / 1000),
        };
      } catch (error) {
        if (error.code !== 'ENOENT' && error.code !== 'ENOTDIR' && error.code !== 'ELOOP') throw error;
      }
    } else {
      nonTestHashes[relPath] = entry?.contentHash ?? null;
    }
  }
  writeFileAtomic(
    shardMetaPath,
    JSON.stringify({
      version: 2,
      foundryConfigHash,
      foundryEnv,
      cacheFormat: updatedCache._format,
      selected,
      skipped,
      testSupportFiles,
      nonTestHashes,
      testFileDigests,
    }),
  );
}

async function seedMissingShardProductionBuilds(root, shardTargets, { signal, getSignalName } = {}) {
  const missing = shardTargets.filter(
    (target) => !existsSync(resolve(root, target.cacheDir, 'solidity-files-cache.json')),
  );
  if (missing.length === 0) return new Set();

  const seedRelBase = `.build/.seed-${process.pid}-${Math.random().toString(16).slice(2)}`;
  const seedOutRel = `${seedRelBase}/out`;
  const seedCacheRel = `${seedRelBase}/cache`;
  const seedBaseAbs = resolve(root, seedRelBase);
  const seeded = new Set();
  try {
    await runForge(
      root,
      ['build', '--offline', '--skip', 'test', '--out', seedOutRel, '--cache-path', seedCacheRel],
      { signal, getSignalName },
    );
    const seedOutAbs = resolve(root, seedOutRel);
    const seedCache = JSON.parse(readFileSync(resolve(root, seedCacheRel, 'solidity-files-cache.json'), 'utf8'));
    for (const target of missing) {
      const targetOutAbs = resolve(root, target.outDir);
      const targetCacheAbs = resolve(root, target.cacheDir);
      mkdirSync(targetOutAbs, { recursive: true });
      mkdirSync(targetCacheAbs, { recursive: true });
      cpSync(seedOutAbs, targetOutAbs, { recursive: true, force: true });
      const shardCache = {
        ...seedCache,
        paths: {
          ...seedCache.paths,
          artifacts: target.outDir,
          build_infos: `${target.outDir}/build-info`,
        },
      };
      writeFileAtomic(join(targetCacheAbs, 'solidity-files-cache.json'), JSON.stringify(shardCache));
      seeded.add(target.cacheDir);
    }
    return seeded;
  } finally {
    rmSync(seedBaseAbs, { recursive: true, force: true });
  }
}

async function runWithConcurrency(items, limit, worker, { signal } = {}) {
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort(signal.reason);
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (signal?.aborted) onExternalAbort();
  const results = new Array(items.length);
  let nextIdx = 0;
  let firstError = null;
  const runWorker = async () => {
    while (true) {
      if (firstError || controller.signal.aborted) return;
      const idx = nextIdx++;
      if (idx >= items.length) return;
      try {
        results[idx] = await worker(items[idx], idx, controller.signal);
      } catch (error) {
        if (!firstError) {
          firstError = error;
          controller.abort(error);
        }
        return;
      }
    }
  };
  try {
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, runWorker));
  } finally {
    signal?.removeEventListener('abort', onExternalAbort);
  }
  if (firstError) throw firstError;
  if (signal?.aborted) throw signal.reason ?? new Error('Aborted');
  return results;
}

if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
  const parsedArgs = parseShardArgs(process.argv.slice(2));
  const sized = await discoverSolidityTests(root);
  const allTestFiles = sized.map((item) => item.file);
  mkdirSync(resolve(root, '.build'), { recursive: true });

  const abortController = new AbortController();
  const signals = installSignalAbort(abortController, (_sig, isFirst) => {
    if (!isFirst) {
      for (const child of activeForgeChildren) signalProcessGroup(child, 'SIGKILL');
    }
  });
  const getSignalName = () => signals.signal ?? 'SIGTERM';

  try {
  if (parsedArgs.fullSuite) {
    const tempDir = mkdtempSync(join(tmpdir(), 'ava-gas-full-'));
    try {
      const sourceCache = new Map();
      const shardTargets = Array.from({ length: DEFAULT_GAS_SHARDS }, (_, shardIndex) => {
        const { selected, skipped } = assignShard(sized, shardIndex, DEFAULT_GAS_SHARDS);
        const nonInvariantSelected = selected.filter((file) => !file.startsWith('test/invariant/'));
        const nonInvariantHasDeterministic = nonInvariantSelected.some((file) => {
          const absPath = resolve(root, file);
          const text = readCachedSource(canonicalPath(absPath), sourceCache);
          return text !== null && hasDeterministicTests(text, { filePath: absPath, root, sourceCache });
        });
        const snapFile = nonInvariantHasDeterministic ? join(tempDir, `shard-${shardIndex}.gas-snapshot`) : null;
        const plan = buildShardPlan({
          selected,
          skipped,
          shardIndex,
          checkGas: true,
          snapFile,
          nonInvariantHasDeterministic,
          gasSnapshotOnly: true,
        });
        return { shardIndex, selected, skipped, snapFile, plan };
      });

      const seededCacheDirs = await seedMissingShardProductionBuilds(
        root,
        shardTargets.map((t) => ({ outDir: t.plan.outDir, cacheDir: t.plan.cacheDir })),
        { signal: abortController.signal, getSignalName },
      );

      const envConcurrency = Number(process.env.AVA_SOL_SHARD_CONCURRENCY ?? '');
      const maxConcurrency = Number.isInteger(envConcurrency) && envConcurrency > 0
        ? envConcurrency
        : Math.min(3, Math.max(1, availableParallelism() - 1));

      const shardTexts = await runWithConcurrency(shardTargets, maxConcurrency, async (target, _idx, taskSignal) => {
        if (target.selected.length === 0 || target.plan.commands.length === 0) return '';
        await compileShardAtomic(root, {
          outDir: target.plan.outDir,
          cacheDir: target.plan.cacheDir,
          selected: target.selected,
          skipped: target.skipped,
          quiet: maxConcurrency > 1,
          skipInitialProdBuild: seededCacheDirs.has(target.plan.cacheDir),
          signal: taskSignal,
          getSignalName,
        });
        for (const forgeArgs of target.plan.commands) {
          await runForge(root, forgeArgs, { quiet: maxConcurrency > 1, signal: taskSignal, getSignalName });
        }
        return target.snapFile && existsSync(target.snapFile) ? readFileSync(target.snapFile, 'utf8') : '';
      }, { signal: abortController.signal });

      const merged = mergeGasSnapshots(shardTexts);
      if (merged.count === 0) {
        throw new Error('Gas snapshot run produced 0 deterministic entries');
      }

      if (parsedArgs.snap) {
        writeFileAtomic(resolve(root, '.gas-snapshot'), merged.content);
        console.log(`Wrote ${merged.count} deterministic gas snapshot entries across ${DEFAULT_GAS_SHARDS} shards to .gas-snapshot.`);
      } else {
        const allNonInvariant = allTestFiles.filter((file) => !file.startsWith('test/invariant/'));
        const allNonInvariantContracts = collectDeclaredContracts(root, allNonInvariant, sourceCache);
        const baselineText = readFileSync(resolve(root, '.gas-snapshot'), 'utf8');
        const { checked, diffs } = verifyGasSubset(baselineText, merged.content, {
          allNonInvariantContracts,
          shardContracts: allNonInvariantContracts,
        });
        if (diffs.length > 0) {
          for (const diff of diffs) console.error(diff);
          throw new Error(`Gas snapshot mismatch (${diffs.length} differences)`);
        }
        console.log(`Verified ${checked} deterministic gas snapshot entries across ${DEFAULT_GAS_SHARDS} shards (0 diffs).`);
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  } else {
    const { shardIndex, shardTotal, checkGas } = parsedArgs;
    const { selected, skipped } = assignShard(sized, shardIndex, shardTotal);

    if (selected.length === 0) {
      console.log(`Shard ${shardIndex}/${shardTotal}: no test files assigned (skipping ${skipped.length}).`);
    } else {
      console.log(`Shard ${shardIndex}/${shardTotal}: running ${selected.length} test files (skipping ${skipped.length}):`);
      for (const file of selected) console.log(`  - ${file}`);
    }

    let tempDir = null;
    let snapFile = null;
    const nonInvariantSelected = selected.filter((file) => !file.startsWith('test/invariant/'));

    try {
      const sourceCache = new Map();
      const nonInvariantSources = checkGas
        ? new Map(nonInvariantSelected.map((file) => {
          const absPath = resolve(root, file);
          const text = readFileSync(absPath, 'utf8');
          sourceCache.set(canonicalPath(absPath), text);
          return [file, text];
        }))
        : new Map();
      const nonInvariantFuzzFiles = checkGas
        ? nonInvariantSelected.filter((file) => hasNonDeterministicTests(nonInvariantSources.get(file), {
          filePath: resolve(root, file),
          root,
          sourceCache,
        }))
        : [];
      const nonInvariantHasDeterministic = checkGas
        ? nonInvariantSelected.some((file) => hasDeterministicTests(nonInvariantSources.get(file), {
          filePath: resolve(root, file),
          root,
          sourceCache,
        }))
        : false;
      const fuzzOnlyShard = checkGas
        && nonInvariantSelected.length > 0
        && nonInvariantFuzzFiles.length === nonInvariantSelected.length
        && !nonInvariantHasDeterministic;
      if (checkGas && nonInvariantHasDeterministic) {
        tempDir = mkdtempSync(join(tmpdir(), `ava-gas-shard-${shardIndex}-`));
        snapFile = join(tempDir, 'shard.gas-snapshot');
      }
      const plan = buildShardPlan({
        selected,
        skipped,
        shardIndex,
        checkGas,
        snapFile,
        nonInvariantFuzzFiles,
        nonInvariantHasDeterministic,
      });
      await compileShardAtomic(root, {
        outDir: plan.outDir,
        cacheDir: plan.cacheDir,
        selected,
        skipped,
        signal: abortController.signal,
        getSignalName,
      });
      for (const forgeArgs of plan.commands) {
        await runForge(root, forgeArgs, { signal: abortController.signal, getSignalName });
      }

      if (checkGas) {
        const allNonInvariant = allTestFiles.filter((file) => !file.startsWith('test/invariant/'));
        const baselineText = readFileSync(resolve(root, '.gas-snapshot'), 'utf8');
        const nonInvariantSet = new Set(plan.nonInvariant);
        const allNonInvariantContracts = new Set();
        const shardContracts = new Set();
        for (const file of allNonInvariant) {
          const source = nonInvariantSources.get(file) ?? readFileSync(resolve(root, file), 'utf8');
          const names = extractDeclaredContracts(source);
          const inShard = nonInvariantSet.has(file);
          for (const name of names) {
            allNonInvariantContracts.add(name);
            if (inShard) shardContracts.add(name);
          }
        }

        const shardText = snapFile && existsSync(snapFile) ? readFileSync(snapFile, 'utf8') : '';
        const { checked, diffs } = verifyGasSubset(baselineText, shardText, {
          allNonInvariantContracts,
          ...(plan.nonInvariant.length > 0 ? { shardContracts } : {}),
        });
        if (plan.nonInvariant.length > 0 && checked === 0 && !fuzzOnlyShard) {
          throw new Error('Gas snapshot shard checked 0 tests');
        }
        if (diffs.length > 0) {
          for (const diff of diffs) console.error(diff);
          throw new Error(`Gas snapshot mismatch (${diffs.length} differences)`);
        }
        if (plan.nonInvariant.length > 0) {
          const suffix = fuzzOnlyShard && checked === 0 ? ' (fuzz-only shard)' : '';
          console.log(`Shard ${shardIndex}/${shardTotal}: verified ${checked} deterministic gas snapshot entries (0 diffs)${suffix}.`);
        }
      }
    } finally {
      if (tempDir) rmSync(tempDir, { recursive: true, force: true });
    }
  }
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
