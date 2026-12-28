import { createHash } from 'node:crypto';
import {
  constants,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { readdir, stat } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { availableParallelism, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  collectSolidityImportSpecifiers,
  installSignalAbort,
  isMainModule,
  isPathWithin,
  parseGasSnapshot,
  signalProcessGroup,
  stopProcessGroupWithEscalation,
  throwIfAborted,
} from './script-helpers.mjs';

export const DEFAULT_GAS_SHARDS = 6;
const PROD_OUT_DIR = '.build/sol-prod-out';
const PROD_CACHE_DIR = '.build/sol-prod-cache';
const USAGE = 'Usage: run_sol_shard.mjs (<shardIndex> <shardTotal> [--check-gas] [--skip-prod-build] | --all [--check-gas] | --check-gas | --snap)';
const UNREADABLE_FILE_CODES = new Set(['ENOENT', 'ENOTDIR', 'EISDIR', 'ELOOP']);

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
  const bySizeDesc = (a, b) => (b.size - a.size) || a.file.localeCompare(b.file);
  const invariants = sizedFiles.filter((item) => item.file.startsWith('test/invariant/')).sort(bySizeDesc);
  const regular = sizedFiles.filter((item) => !item.file.startsWith('test/invariant/')).sort(bySizeDesc);

  const invLoads = new Array(shardTotal).fill(0);
  const totalLoads = new Array(shardTotal).fill(0);
  const buckets = Array.from({ length: shardTotal }, () => []);

  const pickLeastLoaded = (loads) => {
    let best = 0;
    for (let i = 1; i < shardTotal; i++) {
      if (loads[i] < loads[best]) best = i;
    }
    return best;
  };

  // Pass 1: balance invariant suites independently so no single shard accumulates them.
  for (const item of invariants) {
    const best = pickLeastLoaded(invLoads);
    buckets[best].push(item.file);
    invLoads[best] += item.size;
    totalLoads[best] += item.size;
  }
  // Pass 2: fill remaining suites by total accumulated byte load.
  for (const item of regular) {
    const best = pickLeastLoaded(totalLoads);
    buckets[best].push(item.file);
    totalLoads[best] += item.size;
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
    (spec) => (spec.startsWith('./') || spec.startsWith('../') || spec.startsWith('test/'))
      && !spec.includes('\0')
      && !spec.includes('\\'),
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
    if (UNREADABLE_FILE_CODES.has(error.code)) {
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
      if (spec.startsWith('test/') && !realRoot) continue;
      const candidate = canonicalPath(
        spec.startsWith('test/') ? resolve(realRoot, spec) : resolve(baseDir, spec),
      );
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
  let skipProdBuild = false;
  let all = false;
  const positional = [];
  for (const arg of argv) {
    if (arg === '--check-gas') {
      checkGas = true;
    } else if (arg === '--snap') {
      snap = true;
    } else if (arg === '--skip-prod-build') {
      skipProdBuild = true;
    } else if (arg === '--all') {
      all = true;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}. ${USAGE}`);
    } else {
      positional.push(arg);
    }
  }
  if (checkGas && snap) {
    throw new Error(`Cannot combine --check-gas and --snap. ${USAGE}`);
  }
  if (all) {
    if (snap) {
      throw new Error(`Cannot combine --all and --snap. ${USAGE}`);
    }
    if (skipProdBuild) {
      throw new Error(`Cannot combine --skip-prod-build with full-suite mode. ${USAGE}`);
    }
    if (positional.length > 0) {
      throw new Error(`Cannot combine --all with shard indices. ${USAGE}`);
    }
    return { shardIndex: null, shardTotal: null, checkGas, snap: false, fullSuite: true, all: true };
  }
  if (positional.length === 0 && (checkGas || snap)) {
    if (skipProdBuild) {
      throw new Error(`Cannot combine --skip-prod-build with full-suite mode. ${USAGE}`);
    }
    return { shardIndex: null, shardTotal: null, checkGas, snap, fullSuite: true };
  }
  if (snap || positional.length !== 2) {
    throw new Error(USAGE);
  }
  const shardIndex = Number(positional[0]);
  const shardTotal = Number(positional[1]);
  if (!Number.isInteger(shardIndex) || !Number.isInteger(shardTotal)) {
    throw new RangeError('shardIndex and shardTotal must be integers');
  }
  return { shardIndex, shardTotal, checkGas, skipProdBuild };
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
  threads = 0,
}) {
  const outDir = `.build/out-shard-${shardIndex}`;
  const cacheDir = `.build/cache-shard-${shardIndex}`;
  const skipArgs = skipped.flatMap((file) => ['--skip', file]);
  const commonFlags = ['--offline', '--threads', String(threads), '--out', outDir, '--cache-path', cacheDir];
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
  throwIfAborted(signal, `forge ${args[0]} aborted`);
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
    const sig = getSignalName?.() ?? signal?.reason?.signal ?? 'SIGTERM';
    clearEscalation = stopProcessGroupWithEscalation(child, sig, 3_000);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  let code;
  let exitSignal;
  try {
    [code, exitSignal] = await once(child, 'close');
  } finally {
    clearEscalation();
    signal?.removeEventListener('abort', onAbort);
    activeForgeChildren.delete(child);
  }
  throwIfAborted(signal, `forge ${args[0]} aborted`);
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

function copyFileAtomic(srcPath, targetPath) {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    copyFileSync(srcPath, tmpPath, constants.COPYFILE_FICLONE);
    renameSync(tmpPath, targetPath);
  } finally {
    if (existsSync(tmpPath)) {
      try { rmSync(tmpPath, { force: true }); } catch {}
    }
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function canonicalEqual(a, b) {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    return a.length === b.length && a.every((item, i) => canonicalEqual(item, b[i]));
  }
  const aKeys = Object.keys(a);
  const bKeys = Object.keys(b);
  if (aKeys.length !== bKeys.length) return false;
  return aKeys.every((key) => Object.hasOwn(b, key) && canonicalEqual(a[key], b[key]));
}

function isValidFoundryCache(cache) {
  return isPlainObject(cache)
    && typeof cache._format === 'string'
    && isPlainObject(cache.paths)
    && isPlainObject(cache.files)
    && Array.isArray(cache.builds)
    && cache.builds.every((bid) => typeof bid === 'string' && bid.length > 0)
    && isPlainObject(cache.profiles);
}

function assertSafeBuildId(buildId) {
  if (typeof buildId !== 'string' || buildId.length === 0 || !/^[A-Za-z0-9._-]+$/.test(buildId)
    || buildId === '.' || buildId === '..') {
    throw new Error(`Unsafe build_id in Foundry cache: ${String(buildId)}`);
  }
  return buildId;
}

function assertSafeRelArtifactPath(outDirAbs, relPath, label = 'artifact') {
  if (!isSafeRepoRelPath(relPath)) {
    throw new Error(`Unsafe ${label} path in Foundry cache: ${String(relPath)}`);
  }
  const resolved = resolve(outDirAbs, relPath);
  if (!isPathWithin(outDirAbs, resolved) || resolved === outDirAbs) {
    throw new Error(`Resolved ${label} path escapes build output directory: ${relPath}`);
  }
  return resolved;
}

function removeEmptyParentDirs(boundaryAbs, fileAbs) {
  let dir = dirname(fileAbs);
  while (dir !== boundaryAbs && isPathWithin(boundaryAbs, dir)) {
    try {
      rmdirSync(dir);
    } catch (error) {
      if (error.code === 'ENOENT') {
        dir = dirname(dir);
        continue;
      }
      if (error.code === 'ENOTEMPTY' || error.code === 'EEXIST') break;
      throw error;
    }
    dir = dirname(dir);
  }
}

export function collectArtifactRefs(files) {
  if (!isPlainObject(files)) {
    throw new Error('Foundry cache files map must be an object');
  }
  const artifactPaths = new Set();
  const buildIds = new Set();
  for (const [sourcePath, entry] of Object.entries(files)) {
    if (!isPlainObject(entry) || !isPlainObject(entry.artifacts)) {
      throw new Error(`Invalid Foundry cache entry for ${sourcePath}`);
    }
    for (const versions of Object.values(entry.artifacts)) {
      if (!isPlainObject(versions)) {
        throw new Error(`Invalid artifacts map for ${sourcePath}`);
      }
      for (const profiles of Object.values(versions)) {
        if (!isPlainObject(profiles)) {
          throw new Error(`Invalid compiler version artifacts map for ${sourcePath}`);
        }
        for (const artifactRef of Object.values(profiles)) {
          const relArtifact = typeof artifactRef === 'string' ? artifactRef : artifactRef?.path;
          if (typeof relArtifact !== 'string' || relArtifact.length === 0) {
            throw new Error(`Invalid artifact path reference in ${sourcePath}`);
          }
          if (relArtifact.includes('\0') || relArtifact.includes('\\') || isAbsolute(relArtifact)
            || relArtifact.split('/').some((seg) => seg === '' || seg === '.' || seg === '..')) {
            throw new Error(`Unsafe artifact path in Foundry cache (${sourcePath}): ${relArtifact}`);
          }
          artifactPaths.add(relArtifact);
          if (typeof artifactRef === 'object' && artifactRef !== null && artifactRef.build_id !== undefined) {
            buildIds.add(assertSafeBuildId(artifactRef.build_id));
          }
        }
      }
    }
  }
  return { artifactPaths, buildIds };
}

function sameStringSet(a, b) {
  const aSet = new Set(a);
  const bSet = new Set(b);
  if (aSet.size !== bSet.size) return false;
  for (const item of aSet) {
    if (!bSet.has(item)) return false;
  }
  return true;
}

function splitNonTestEntries(files) {
  const nonTest = {};
  const test = {};
  for (const [relPath, entry] of Object.entries(files)) {
    if (relPath.startsWith('test/')) test[relPath] = entry;
    else nonTest[relPath] = entry;
  }
  return { nonTest, test };
}

function collectImportedPaths(files) {
  const imported = new Set();
  for (const entry of Object.values(files)) {
    if (!Array.isArray(entry?.imports)) continue;
    for (const imp of entry.imports) {
      if (typeof imp === 'string' && imp.length > 0) imported.add(imp);
    }
  }
  return imported;
}

function isSafeRepoRelPath(relPath) {
  return typeof relPath === 'string'
    && relPath.length > 0
    && !relPath.includes('\0')
    && !relPath.includes('\\')
    && !isAbsolute(relPath)
    && relPath.split('/').every((seg) => seg !== '' && seg !== '.' && seg !== '..');
}

function readJsonAllowMissingOrCorrupt(filePath) {
  let raw;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  try {
    return JSON.parse(raw);
  } catch (error) {
    if (error instanceof SyntaxError) return null;
    throw error;
  }
}

export function mergeShardProductionCache({
  prodCache,
  shardCache,
  targetOutDir,
  retainedExtraNonTestKeys = new Set(),
}) {
  if (!isValidFoundryCache(prodCache)) {
    throw new Error('Invalid production Foundry cache shape');
  }
  const { nonTest: prodNonTest } = splitNonTestEntries(prodCache.files);
  const prodRefs = collectArtifactRefs(prodNonTest);

  const hasValidShardCache = shardCache !== null && isValidFoundryCache(shardCache);
  const profilesMatch = hasValidShardCache
    && shardCache._format === prodCache._format
    && canonicalEqual(shardCache.profiles, prodCache.profiles);
  const metadataMatches = profilesMatch
    && canonicalEqual(shardCache.preprocessed, prodCache.preprocessed)
    && canonicalEqual(shardCache.mocks, prodCache.mocks);

  const oldSplit = hasValidShardCache ? splitNonTestEntries(shardCache.files) : { nonTest: {}, test: {} };
  const keptTest = metadataMatches ? oldSplit.test : {};
  const keptTestRefs = collectArtifactRefs(keptTest);
  // Retain test-only non-test sources (e.g. libraries outside src/canonical imported only by tests)
  // when verified intact on disk by the caller and still referenced transitively by kept tests.
  const keptExtraNonTest = {};
  if (metadataMatches && retainedExtraNonTestKeys.size > 0) {
    const queue = [...collectImportedPaths(keptTest)];
    const visited = new Set();
    let head = 0;
    while (head < queue.length) {
      const relPath = queue[head++];
      if (visited.has(relPath)) continue;
      visited.add(relPath);
      if (Object.hasOwn(prodNonTest, relPath)
        || !retainedExtraNonTestKeys.has(relPath)
        || !Object.hasOwn(oldSplit.nonTest, relPath)) {
        continue;
      }
      const entry = oldSplit.nonTest[relPath];
      keptExtraNonTest[relPath] = entry;
      if (!Array.isArray(entry?.imports)) continue;
      for (const imp of entry.imports) {
        if (typeof imp === 'string' && imp.length > 0 && !visited.has(imp)) {
          queue.push(imp);
        }
      }
    }
  }
  const keptExtraRefs = collectArtifactRefs(keptExtraNonTest);
  const oldShardRefs = hasValidShardCache
    ? collectArtifactRefs(shardCache.files)
    : { artifactPaths: new Set(), buildIds: new Set() };
  if (hasValidShardCache) {
    for (const bid of shardCache.builds) {
      oldShardRefs.buildIds.add(assertSafeBuildId(bid));
    }
  }

  const changedNonTest = {};
  let nonTestMatches = metadataMatches
    && Object.keys(oldSplit.nonTest).length === Object.keys(prodNonTest).length + Object.keys(keptExtraNonTest).length;
  for (const [relPath, prodEntry] of Object.entries(prodNonTest)) {
    const oldEntry = Object.hasOwn(oldSplit.nonTest, relPath) ? oldSplit.nonTest[relPath] : null;
    const entryMatches = metadataMatches
      && oldEntry !== null
      && oldEntry.contentHash === prodEntry.contentHash
      && canonicalEqual(oldEntry.artifacts, prodEntry.artifacts);
    if (!entryMatches) {
      nonTestMatches = false;
      changedNonTest[relPath] = prodEntry;
    }
  }
  const changedRefs = collectArtifactRefs(changedNonTest);

  const expectedPaths = {
    ...prodCache.paths,
    artifacts: targetOutDir,
    build_infos: `${targetOutDir}/build-info`,
  };
  const expectedBuilds = [...new Set([...prodRefs.buildIds, ...keptExtraRefs.buildIds, ...keptTestRefs.buildIds])].sort();
  const keptArts = new Set([...prodRefs.artifactPaths, ...keptExtraRefs.artifactPaths, ...keptTestRefs.artifactPaths]);
  const keptBids = new Set([...prodRefs.buildIds, ...keptExtraRefs.buildIds, ...keptTestRefs.buildIds]);

  const staleArtifacts = [...oldShardRefs.artifactPaths].filter((relPath) => !keptArts.has(relPath)).sort();
  const staleBuildIds = [...oldShardRefs.buildIds].filter((bid) => !keptBids.has(bid)).sort();
  const fastSkipEligible = nonTestMatches
    && canonicalEqual(shardCache.paths, expectedPaths)
    && sameStringSet(shardCache.builds, expectedBuilds);

  const mergedCache = {
    ...prodCache,
    paths: expectedPaths,
    files: { ...prodNonTest, ...keptExtraNonTest, ...keptTest },
    builds: expectedBuilds,
  };
  return {
    prodNonTest,
    prodRefs,
    changedRefs,
    keptExtraNonTest,
    keptExtraRefs,
    keptTest,
    keptTestRefs,
    staleArtifacts,
    staleBuildIds,
    fastSkipEligible,
    mergedCache,
  };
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

  const prevExtraDigests = prevMeta.extraNonTestDigests ?? {};
  if (!isPlainObject(prevExtraDigests)) return false;
  for (const [relPath, meta] of Object.entries(prevExtraDigests)) {
    if (!Object.hasOwn(nonTestHashes, relPath)) return false;
    if (!meta || typeof meta.sha256 !== 'string' || !isSafeRepoRelPath(relPath)) return false;
    const absPath = resolve(root, relPath);
    if (!isPathWithin(root, absPath)) return false;
    let actualHash;
    try {
      actualHash = sha256File(absPath);
    } catch (error) {
      if (UNREADABLE_FILE_CODES.has(error.code)) return false;
      throw error;
    }
    if (actualHash !== meta.sha256) return false;
    if (!allEntryArtifactsPresent(outDirAbs, files[relPath])) return false;
  }

  const prevDigests = prevMeta.testFileDigests;
  if (!prevDigests || typeof prevDigests !== 'object') return false;
  const prevTestKeys = Object.keys(prevDigests);
  if (prevTestKeys.length !== cachedTestKeys.length) return false;
  for (const relPath of selected) {
    if (!Object.hasOwn(prevDigests, relPath)) return false;
  }
  for (const relPath of cachedTestKeys) {
    const meta = prevDigests[relPath];
    if (!meta || typeof meta.sha256 !== 'string') return false;
    const absPath = resolve(root, relPath);
    let actualHash;
    try {
      actualHash = sha256File(absPath);
    } catch (error) {
      if (UNREADABLE_FILE_CODES.has(error.code)) {
        return false;
      }
      throw error;
    }
    if (actualHash !== meta.sha256) return false;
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
export async function compileShardAtomic(
  root,
  {
    outDir,
    cacheDir,
    selected,
    skipped,
    quiet = false,
    skipInitialProdBuild = false,
    prodNonTestKeys = null,
    runForgeFn = null,
    signal,
    getSignalName,
  },
) {
  if (selected.length === 0) return;
  const execForge = runForgeFn ?? runForge;
  const outDirAbs = resolve(root, outDir);
  const cacheDirAbs = resolve(root, cacheDir);
  const foundryCachePath = join(cacheDirAbs, 'solidity-files-cache.json');
  const shardMetaPath = join(cacheDirAbs, 'solidity-files-cache.shard.json');
  mkdirSync(outDirAbs, { recursive: true });
  mkdirSync(cacheDirAbs, { recursive: true });

  // 1. Warm production & script sources identically to CI's `forge build --skip test`
  //    (skipped only when this invocation just seeded the shard from an identical production build).
  if (!skipInitialProdBuild) {
    await execForge(
      root,
      ['build', '--offline', '--skip', 'test', '--out', outDir, '--cache-path', cacheDir],
      { quiet, signal, getSignalName },
    );
  } else if (!existsSync(foundryCachePath)) {
    throw new Error(`--skip-prod-build requires a pre-warmed Foundry cache at ${foundryCachePath}`);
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

  // 2. Drop all cached `test/` entries and test-only non-test entries (preserving warm prod `src/`/`script/`)
  //    so Solc recompiles the shard's exact test graph as one clean deterministic batch.
  const prevExtraKeys = isPlainObject(prevMeta?.extraNonTestDigests) ? prevMeta.extraNonTestDigests : {};
  const knownProdKeys = prodNonTestKeys ?? new Set(
    Object.keys(
      filterBootstrapNonTestEntries(
        root,
        splitNonTestEntries(cache.files ?? {}).nonTest,
        new Set(Object.keys(prevExtraKeys)),
      ),
    ),
  );
  const prunedFiles = {};
  for (const [relPath, entry] of Object.entries(cache.files ?? {})) {
    if (!relPath.startsWith('test/') && knownProdKeys.has(relPath)) prunedFiles[relPath] = entry;
  }
  writeFileAtomic(foundryCachePath, JSON.stringify({ ...cache, files: prunedFiles }));

  const skipArgs = skipped.flatMap((file) => ['--skip', file]);
  await execForge(
    root,
    ['build', '--offline', '--out', outDir, '--cache-path', cacheDir, ...skipArgs],
    { quiet, signal, getSignalName },
  );

  const updatedCache = JSON.parse(readFileSync(foundryCachePath, 'utf8'));
  const nonTestHashes = {};
  const extraNonTestDigests = {};
  const testFileDigests = {};
  for (const [relPath, entry] of Object.entries(updatedCache.files ?? {})) {
    if (relPath.startsWith('test/')) {
      const absPath = resolve(root, relPath);
      try {
        testFileDigests[relPath] = {
          sha256: sha256File(absPath),
        };
      } catch (error) {
        if (!UNREADABLE_FILE_CODES.has(error.code)) throw error;
      }
    } else {
      nonTestHashes[relPath] = entry?.contentHash ?? null;
      if (!knownProdKeys.has(relPath) && isSafeRepoRelPath(relPath)) {
        const absPath = resolve(root, relPath);
        if (isPathWithin(root, absPath)) {
          try {
            extraNonTestDigests[relPath] = { sha256: sha256File(absPath) };
          } catch (error) {
            if (!UNREADABLE_FILE_CODES.has(error.code)) throw error;
          }
        }
      }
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
      extraNonTestDigests,
      testFileDigests,
    }),
  );
}

function readFoundryCache(cachePath, { allowCorrupt = false } = {}) {
  let raw;
  try {
    raw = readFileSync(cachePath, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  try {
    const parsed = JSON.parse(raw);
    if (!isValidFoundryCache(parsed)) {
      if (allowCorrupt) return null;
      throw new Error(`Invalid Foundry cache shape at ${cachePath}`);
    }
    return parsed;
  } catch (error) {
    if (allowCorrupt && error instanceof SyntaxError) return null;
    throw error;
  }
}

function assertRefsPresentOnDisk(outDirAbs, refs, label) {
  for (const relPath of refs.artifactPaths) {
    const absPath = assertSafeRelArtifactPath(outDirAbs, relPath, `${label} artifact`);
    if (!existsSync(absPath)) {
      throw new Error(`Missing ${label} artifact file: ${absPath}`);
    }
  }
  const buildInfoDir = resolve(outDirAbs, 'build-info');
  for (const bid of refs.buildIds) {
    const absPath = resolve(buildInfoDir, `${assertSafeBuildId(bid)}.json`);
    if (!existsSync(absPath)) {
      throw new Error(`Missing ${label} build-info file: ${absPath}`);
    }
  }
}

function filterBootstrapNonTestEntries(root, nonTest, extraKeys) {
  const filtered = {};
  for (const [relPath, entry] of Object.entries(nonTest)) {
    if (!extraKeys.has(relPath)) filtered[relPath] = entry;
  }
  const hasCanonicalDir = existsSync(resolve(root, 'src/canonical'));
  if (!hasCanonicalDir) return filtered;
  const roots = Object.keys(filtered).filter(
    (relPath) => relPath.startsWith('src/canonical/') || relPath.startsWith('script/'),
  );
  const reachable = {};
  const queue = [...roots];
  while (queue.length > 0) {
    const current = queue.pop();
    if (Object.hasOwn(reachable, current) || !Object.hasOwn(filtered, current)) continue;
    const entry = filtered[current];
    reachable[current] = entry;
    if (!Array.isArray(entry?.imports)) continue;
    for (const imp of entry.imports) {
      if (typeof imp === 'string' && Object.hasOwn(filtered, imp) && !Object.hasOwn(reachable, imp)) {
        queue.push(imp);
      }
    }
  }
  return reachable;
}

function bootstrapProdCacheFromShards(root, shardTargets, prodOutDir, prodCacheDir) {
  const prodOutAbs = resolve(root, prodOutDir);
  const prodCacheAbs = resolve(root, prodCacheDir);
  const preparedShards = shardTargets.map((target) => {
    const shardMeta = readJsonAllowMissingOrCorrupt(
      resolve(root, target.cacheDir, 'solidity-files-cache.shard.json'),
    );
    const extraObj = isPlainObject(shardMeta?.extraNonTestDigests) ? shardMeta.extraNonTestDigests : null;
    const extraKeys = new Set(extraObj ? Object.keys(extraObj) : []);
    const priority = extraObj && extraKeys.size === 0 ? 0 : 1;
    return { target, extraKeys, priority };
  });
  preparedShards.sort((a, b) => a.priority - b.priority);
  const candidates = [
    ...preparedShards,
    { target: { outDir: '.build/out', cacheDir: '.build/cache' }, extraKeys: new Set() },
  ];
  for (const { target, extraKeys } of candidates) {
    const candidateOutAbs = resolve(root, target.outDir);
    const candidateCacheAbs = resolve(root, target.cacheDir);
    if (candidateOutAbs === prodOutAbs || candidateCacheAbs === prodCacheAbs) continue;
    const candidateCachePath = resolve(candidateCacheAbs, 'solidity-files-cache.json');
    const candidateCache = readFoundryCache(candidateCachePath, { allowCorrupt: true });
    if (!candidateCache) continue;
    const { nonTest: rawNonTest } = splitNonTestEntries(candidateCache.files);
    const nonTest = filterBootstrapNonTestEntries(root, rawNonTest, extraKeys);
    if (Object.keys(nonTest).length === 0) continue;
    let refs;
    try {
      refs = collectArtifactRefs(nonTest);
      assertRefsPresentOnDisk(candidateOutAbs, refs, 'bootstrap shard');
    } catch {
      continue;
    }
    rmSync(prodOutAbs, { recursive: true, force: true });
    rmSync(prodCacheAbs, { recursive: true, force: true });
    mkdirSync(prodOutAbs, { recursive: true });
    mkdirSync(prodCacheAbs, { recursive: true });
    for (const relPath of refs.artifactPaths) {
      const dstPath = assertSafeRelArtifactPath(prodOutAbs, relPath, 'production artifact');
      mkdirSync(dirname(dstPath), { recursive: true });
      copyFileSync(
        assertSafeRelArtifactPath(candidateOutAbs, relPath, 'bootstrap artifact'),
        dstPath,
      );
    }
    const prodBuildInfoDir = resolve(prodOutAbs, 'build-info');
    if (refs.buildIds.size > 0) mkdirSync(prodBuildInfoDir, { recursive: true });
    for (const bid of refs.buildIds) {
      const safeBid = assertSafeBuildId(bid);
      copyFileSync(
        resolve(candidateOutAbs, 'build-info', `${safeBid}.json`),
        resolve(prodBuildInfoDir, `${safeBid}.json`),
      );
    }
    const bootstrapped = {
      ...candidateCache,
      paths: {
        ...candidateCache.paths,
        artifacts: prodOutDir,
        build_infos: `${prodOutDir}/build-info`,
      },
      files: nonTest,
      builds: [...refs.buildIds].sort(),
    };
    writeFileAtomic(join(prodCacheAbs, 'solidity-files-cache.json'), JSON.stringify(bootstrapped));
    return true;
  }
  return false;
}

function collectRetainedExtraNonTestKeys(root, targetOutAbs, prodNonTest, shardCache, shardMeta) {
  const retained = new Set();
  if (!shardCache || !isPlainObject(shardMeta?.extraNonTestDigests)) return retained;
  const prodNonTestKeys = new Set(Object.keys(prodNonTest));
  for (const [relPath, entry] of Object.entries(shardCache.files)) {
    if (relPath.startsWith('test/') || prodNonTestKeys.has(relPath)) continue;
    const expectedSha = shardMeta.extraNonTestDigests[relPath]?.sha256;
    if (typeof expectedSha !== 'string' || !isSafeRepoRelPath(relPath)) continue;
    const absPath = resolve(root, relPath);
    if (!isPathWithin(root, absPath)) continue;
    let actualSha;
    try {
      actualSha = sha256File(absPath);
    } catch (error) {
      if (UNREADABLE_FILE_CODES.has(error.code)) continue;
      throw error;
    }
    if (actualSha !== expectedSha) continue;
    try {
      const refs = collectArtifactRefs({ [relPath]: entry });
      assertRefsPresentOnDisk(targetOutAbs, refs, 'extra non-test');
    } catch {
      continue;
    }
    retained.add(relPath);
  }
  return retained;
}

export async function syncShardProductionBuilds(
  root,
  shardTargets,
  {
    prodOutDir = PROD_OUT_DIR,
    prodCacheDir = PROD_CACHE_DIR,
    runProdBuild = null,
    signal,
    getSignalName,
  } = {},
) {
  if (shardTargets.length === 0) return new Set();
  const prodOutAbs = resolve(root, prodOutDir);
  const prodCacheAbs = resolve(root, prodCacheDir);
  const prodCachePath = join(prodCacheAbs, 'solidity-files-cache.json');

  if (!existsSync(prodCachePath)) {
    bootstrapProdCacheFromShards(root, shardTargets, prodOutDir, prodCacheDir);
  } else if (!readFoundryCache(prodCachePath, { allowCorrupt: true })) {
    rmSync(prodOutAbs, { recursive: true, force: true });
    rmSync(prodCacheAbs, { recursive: true, force: true });
    bootstrapProdCacheFromShards(root, shardTargets, prodOutDir, prodCacheDir);
  }

  mkdirSync(prodOutAbs, { recursive: true });
  mkdirSync(prodCacheAbs, { recursive: true });
  const buildArgs = ['build', '--offline', '--skip', 'test', '--out', prodOutDir, '--cache-path', prodCacheDir];
  if (runProdBuild) {
    await runProdBuild(root, buildArgs, { signal, getSignalName });
  } else {
    await runForge(root, buildArgs, { signal, getSignalName });
  }

  const prodCache = readFoundryCache(prodCachePath);
  if (!prodCache) {
    throw new Error(`Production Foundry cache missing after build: ${prodCachePath}`);
  }
  const { nonTest: prodNonTest } = splitNonTestEntries(prodCache.files);
  const prodRefs = collectArtifactRefs(prodNonTest);
  assertRefsPresentOnDisk(prodOutAbs, prodRefs, 'production');

  const synced = new Set();
  const prodBuildInfoDir = resolve(prodOutAbs, 'build-info');
  for (const target of shardTargets) {
    const targetOutAbs = resolve(root, target.outDir);
    const targetCacheAbs = resolve(root, target.cacheDir);
    const targetCachePath = join(targetCacheAbs, 'solidity-files-cache.json');
    const targetMetaPath = join(targetCacheAbs, 'solidity-files-cache.shard.json');
    const targetBuildInfoDir = resolve(targetOutAbs, 'build-info');
    const shardCache = readFoundryCache(targetCachePath, { allowCorrupt: true });
    const shardMeta = readJsonAllowMissingOrCorrupt(targetMetaPath);
    const retainedExtraNonTestKeys = collectRetainedExtraNonTestKeys(
      root,
      targetOutAbs,
      prodNonTest,
      shardCache,
      shardMeta,
    );
    const merged = mergeShardProductionCache({
      prodCache,
      shardCache,
      targetOutDir: target.outDir,
      retainedExtraNonTestKeys,
    });

    const missingProdArt = [...merged.prodRefs.artifactPaths].some(
      (relPath) => !existsSync(assertSafeRelArtifactPath(targetOutAbs, relPath, 'artifact')),
    );
    const missingProdBid = [...merged.prodRefs.buildIds].some(
      (bid) => !existsSync(resolve(targetBuildInfoDir, `${assertSafeBuildId(bid)}.json`)),
    );
    if (merged.fastSkipEligible && !missingProdArt && !missingProdBid) {
      synced.add(target.cacheDir);
      continue;
    }

    mkdirSync(targetOutAbs, { recursive: true });
    mkdirSync(targetCacheAbs, { recursive: true });
    for (const relPath of merged.prodRefs.artifactPaths) {
      const dstPath = assertSafeRelArtifactPath(targetOutAbs, relPath, 'artifact');
      if (merged.changedRefs.artifactPaths.has(relPath) || !existsSync(dstPath)) {
        copyFileAtomic(assertSafeRelArtifactPath(prodOutAbs, relPath, 'production artifact'), dstPath);
      }
    }
    for (const bid of merged.prodRefs.buildIds) {
      const safeBid = assertSafeBuildId(bid);
      const dstPath = resolve(targetBuildInfoDir, `${safeBid}.json`);
      if (merged.changedRefs.buildIds.has(safeBid) || !existsSync(dstPath)) {
        copyFileAtomic(resolve(prodBuildInfoDir, `${safeBid}.json`), dstPath);
      }
    }
    for (const relPath of merged.staleArtifacts) {
      const stalePath = assertSafeRelArtifactPath(targetOutAbs, relPath, 'stale artifact');
      rmSync(stalePath, { force: true });
      removeEmptyParentDirs(targetOutAbs, stalePath);
    }
    for (const bid of merged.staleBuildIds) {
      const stalePath = resolve(targetBuildInfoDir, `${assertSafeBuildId(bid)}.json`);
      rmSync(stalePath, { force: true });
    }
    writeFileAtomic(targetCachePath, JSON.stringify(merged.mergedCache));
    synced.add(target.cacheDir);
  }
  return synced;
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

function analyzeShardTests(root, selected, sourceCache = new Map()) {
  const nonInvariantSelected = selected.filter((file) => !file.startsWith('test/invariant/'));
  const nonInvariantFuzzFiles = [];
  let nonInvariantHasDeterministic = false;
  for (const file of nonInvariantSelected) {
    const absPath = resolve(root, file);
    const source = readCachedSource(canonicalPath(absPath), sourceCache);
    if (source === null) continue;
    const opts = { filePath: absPath, root, sourceCache };
    if (hasNonDeterministicTests(source, opts)) nonInvariantFuzzFiles.push(file);
    if (!nonInvariantHasDeterministic && hasDeterministicTests(source, opts)) {
      nonInvariantHasDeterministic = true;
    }
  }
  const fuzzOnlyShard = nonInvariantSelected.length > 0
    && nonInvariantFuzzFiles.length === nonInvariantSelected.length
    && !nonInvariantHasDeterministic;
  return { nonInvariantSelected, nonInvariantFuzzFiles, nonInvariantHasDeterministic, fuzzOnlyShard };
}

function resolveShardConcurrency() {
  const envConcurrency = Number(process.env.AVA_SOL_SHARD_CONCURRENCY ?? '');
  return Number.isInteger(envConcurrency) && envConcurrency > 0
    ? envConcurrency
    : Math.min(3, Math.max(1, Math.floor(availableParallelism() / 2)));
}

async function runFullShardedSuite(root, sized, allTestFiles, parsedArgs, { signal, getSignalName }) {
  const tempDir = parsedArgs.all && !parsedArgs.checkGas
    ? null
    : mkdtempSync(join(tmpdir(), 'ava-gas-full-'));
  try {
    const sourceCache = new Map();
    const maxConcurrency = resolveShardConcurrency();
    const shardThreads = maxConcurrency > 1
      ? Math.max(1, Math.floor(availableParallelism() / maxConcurrency))
      : 0;
    const gasSnapshotOnly = !parsedArgs.all;
    const runGasCheck = parsedArgs.checkGas || parsedArgs.snap;

    const shardTargets = Array.from({ length: DEFAULT_GAS_SHARDS }, (_, shardIndex) => {
      const { selected, skipped } = assignShard(sized, shardIndex, DEFAULT_GAS_SHARDS);
      const { nonInvariantFuzzFiles, nonInvariantHasDeterministic } = runGasCheck
        ? analyzeShardTests(root, selected, sourceCache)
        : { nonInvariantFuzzFiles: [], nonInvariantHasDeterministic: false };
      const snapFile = tempDir && nonInvariantHasDeterministic
        ? join(tempDir, `shard-${shardIndex}.gas-snapshot`)
        : null;
      const plan = buildShardPlan({
        selected,
        skipped,
        shardIndex,
        checkGas: runGasCheck,
        snapFile,
        nonInvariantFuzzFiles,
        nonInvariantHasDeterministic,
        gasSnapshotOnly,
        threads: shardThreads,
      });
      return { shardIndex, selected, skipped, snapFile, plan };
    });

    const activeTargets = shardTargets.filter((t) => t.selected.length > 0 && t.plan.commands.length > 0);
    const syncedCacheDirs = activeTargets.length > 0
      ? await syncShardProductionBuilds(
        root,
        activeTargets.map((t) => ({ outDir: t.plan.outDir, cacheDir: t.plan.cacheDir })),
        { signal, getSignalName },
      )
      : new Set();
    const prodCacheAfterSync = activeTargets.length > 0
      ? readFoundryCache(resolve(root, PROD_CACHE_DIR, 'solidity-files-cache.json'))
      : null;
    const prodNonTestKeys = prodCacheAfterSync
      ? new Set(Object.keys(prodCacheAfterSync.files).filter((relPath) => !relPath.startsWith('test/')))
      : null;

    const shardTexts = await runWithConcurrency(shardTargets, maxConcurrency, async (target, _idx, taskSignal) => {
      if (target.selected.length === 0 || target.plan.commands.length === 0) return '';
      await compileShardAtomic(root, {
        outDir: target.plan.outDir,
        cacheDir: target.plan.cacheDir,
        selected: target.selected,
        skipped: target.skipped,
        quiet: maxConcurrency > 1,
        skipInitialProdBuild: syncedCacheDirs.has(target.plan.cacheDir),
        prodNonTestKeys,
        signal: taskSignal,
        getSignalName,
      });
      for (const forgeArgs of target.plan.commands) {
        await runForge(root, forgeArgs, { quiet: maxConcurrency > 1, signal: taskSignal, getSignalName });
      }
      return target.snapFile && existsSync(target.snapFile) ? readFileSync(target.snapFile, 'utf8') : '';
    }, { signal });

    if (!runGasCheck) {
      console.log(`Passed ${allTestFiles.length} Solidity test files across ${DEFAULT_GAS_SHARDS} shards.`);
      return;
    }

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
      const suiteLabel = parsedArgs.all ? ' and full test suite' : '';
      console.log(`Verified ${checked} deterministic gas snapshot entries${suiteLabel} across ${DEFAULT_GAS_SHARDS} shards (0 diffs).`);
    }
  } finally {
    if (tempDir) rmSync(tempDir, { recursive: true, force: true });
  }
}

async function runSingleShard(root, sized, allTestFiles, parsedArgs, { signal, getSignalName }) {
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
  try {
    const sourceCache = new Map();
    const {
      nonInvariantFuzzFiles,
      nonInvariantHasDeterministic,
      fuzzOnlyShard,
    } = checkGas
      ? analyzeShardTests(root, selected, sourceCache)
      : { nonInvariantFuzzFiles: [], nonInvariantHasDeterministic: false, fuzzOnlyShard: false };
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
      skipInitialProdBuild: parsedArgs.skipProdBuild,
      signal,
      getSignalName,
    });
    for (const forgeArgs of plan.commands) {
      await runForge(root, forgeArgs, { signal, getSignalName });
    }

    if (checkGas) {
      const allNonInvariant = allTestFiles.filter((file) => !file.startsWith('test/invariant/'));
      const baselineText = readFileSync(resolve(root, '.gas-snapshot'), 'utf8');
      const allNonInvariantContracts = collectDeclaredContracts(root, allNonInvariant, sourceCache);
      const shardContracts = collectDeclaredContracts(root, plan.nonInvariant, sourceCache);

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

async function main() {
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
    const context = { signal: abortController.signal, getSignalName };
    if (parsedArgs.fullSuite) {
      await runFullShardedSuite(root, sized, allTestFiles, parsedArgs, context);
    } else {
      await runSingleShard(root, sized, allTestFiles, parsedArgs, context);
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

if (isMainModule(import.meta.url)) {
  await main();
}
