import { createHash } from 'node:crypto';
import {
  accessSync,
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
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
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { availableParallelism, homedir, tmpdir } from 'node:os';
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
const PROD_META_FILENAME = 'solidity-files-cache.prod.json';
const PROD_META_VERSION = 2;
const SHARD_META_VERSION = 3;
const USAGE = 'Usage: run_sol_shard.mjs (<shardIndex> <shardTotal> [--check-gas] [--skip-prod-build] | --all [--check-gas] | --check-gas | --snap | --build-prod [--out <dir>] [--cache-path <dir>] [--src-only] [--online])';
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
  let buildProd = false;
  let srcOnly = false;
  let online = false;
  let outDir = null;
  let cacheDir = null;
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--check-gas') {
      checkGas = true;
    } else if (arg === '--snap') {
      snap = true;
    } else if (arg === '--skip-prod-build') {
      skipProdBuild = true;
    } else if (arg === '--all') {
      all = true;
    } else if (arg === '--build-prod') {
      buildProd = true;
    } else if (arg === '--src-only') {
      srcOnly = true;
    } else if (arg === '--online') {
      online = true;
    } else if (arg === '--out' || arg === '--cache-path') {
      const value = argv[++i];
      if (!value || value.startsWith('-')) {
        throw new Error(`Missing value for ${arg}. ${USAGE}`);
      }
      if (arg === '--out') outDir = value;
      else cacheDir = value;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown flag: ${arg}. ${USAGE}`);
    } else {
      positional.push(arg);
    }
  }
  if (buildProd) {
    if (checkGas || snap || skipProdBuild || all || positional.length > 0) {
      throw new Error(`Cannot combine --build-prod with test, snapshot, or shard arguments. ${USAGE}`);
    }
    return {
      buildProd: true,
      outDir: outDir ?? '.build/out',
      cacheDir: cacheDir ?? '.build/cache',
      includeScripts: !srcOnly,
      offline: !online,
    };
  }
  if (srcOnly || online || outDir !== null || cacheDir !== null) {
    throw new Error(`--out, --cache-path, --src-only, and --online require --build-prod. ${USAGE}`);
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
  prodVerified = true,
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
  const metadataMatches = prodVerified
    && profilesMatch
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

let cachedFoundryVersion = null;

export function readFoundryVersion() {
  if (cachedFoundryVersion === null) {
    cachedFoundryVersion = execFileSync('forge', ['--version'], { encoding: 'utf8' }).trim();
  }
  return cachedFoundryVersion;
}

function collectSolFilesSync(root, relDir, out = [], isRoot = true) {
  const absDir = resolve(root, relDir);
  if (!existsSync(absDir)) return out;
  for (const entry of readdirSync(absDir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const relPath = `${relDir}/${entry.name}`;
    if (entry.isDirectory()) {
      collectSolFilesSync(root, relPath, out, false);
    } else if (entry.isFile() && entry.name.endsWith('.sol')) {
      out.push(relPath);
    }
  }
  if (isRoot) out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return out;
}

export function collectSolDigestsSync(root, relDir) {
  const digests = {};
  for (const relPath of collectSolFilesSync(root, relDir)) {
    digests[relPath] = sha256File(resolve(root, relPath));
  }
  return digests;
}

function pathsOverlap(a, b) {
  return a === b || isPathWithin(a, b) || isPathWithin(b, a);
}

function assertNoSymlinkSegments(baseAbs, relPath, label) {
  let current = baseAbs;
  for (const segment of relPath.split('/')) {
    current = join(current, segment);
    try {
      if (lstatSync(current).isSymbolicLink()) {
        throw new Error(`${label} path must not traverse a symlink: ${relPath}`);
      }
    } catch (error) {
      if (error.code === 'ENOENT') break;
      throw error;
    }
  }
}

export function assertSafeBuildTargetPath(root, relPath, label) {
  if (!isSafeRepoRelPath(relPath)) {
    throw new Error(`Unsafe ${label} path: ${String(relPath)}`);
  }
  const segments = relPath.split('/');
  if (segments[0] !== '.build' || segments.length < 2) {
    throw new Error(`${label} path must be a subdirectory under .build/: ${relPath}`);
  }
  const rootAbs = resolve(root);
  const absPath = resolve(rootAbs, relPath);
  if (!isPathWithin(rootAbs, absPath) || absPath === rootAbs) {
    throw new Error(`Resolved ${label} path escapes repository root: ${relPath}`);
  }
  assertNoSymlinkSegments(rootAbs, relPath, label);
  return absPath;
}

function assertDisjointBuildTargets(outDirAbs, cacheDirAbs) {
  if (pathsOverlap(outDirAbs, cacheDirAbs)) {
    throw new Error(`Build output and cache directories must be disjoint: ${outDirAbs} vs ${cacheDirAbs}`);
  }
}

function parseDefaultSolcVersion(root) {
  const toml = readFileSync(resolve(root, 'foundry.toml'), 'utf8');
  let inDefault = false;
  for (const rawLine of toml.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('[')) {
      inDefault = /^\[profile\.default\](?:\s*(?:#.*)?)?$/.test(line);
      continue;
    }
    if (!inDefault) continue;
    const match = line.match(/^solc_version\s*=\s*(?:"([0-9]+\.[0-9]+\.[0-9]+)"|'([0-9]+\.[0-9]+\.[0-9]+)')(?:\s*(?:#.*)?)?$/);
    if (match) return match[1] ?? match[2];
  }
  return null;
}

function isPinnedSolcInstalled(solcVersion) {
  if (typeof process.env.FOUNDRY_SOLC === 'string' && process.env.FOUNDRY_SOLC.length > 0) {
    return true;
  }
  if (!solcVersion) return false;
  const binName = process.platform === 'win32' ? `solc-${solcVersion}.exe` : `solc-${solcVersion}`;
  const binPath = join(homedir(), '.svm', solcVersion, binName);
  try {
    accessSync(binPath, process.platform === 'win32' ? constants.F_OK : constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function ensurePinnedSolcWarm(
  root,
  { srcDigests, quiet, signal, getSignalName, execForge, isSolcInstalledFn = null },
) {
  const solcVersion = parseDefaultSolcVersion(root);
  const checkInstalled = isSolcInstalledFn ?? isPinnedSolcInstalled;
  if (checkInstalled(solcVersion)) return false;

  const leaf = Object.hasOwn(srcDigests, 'src/core/AVACoreTypes.sol')
    ? 'src/core/AVACoreTypes.sol'
    : Object.keys(srcDigests)[0];
  if (!leaf) return false;

  const nonce = `${process.pid}-${Math.random().toString(16).slice(2)}`;
  const warmOutRel = `.build/.solc-warm-out-${nonce}`;
  const warmCacheRel = `.build/.solc-warm-cache-${nonce}`;
  const warmOutAbs = assertSafeBuildTargetPath(root, warmOutRel, 'solc warm output');
  const warmCacheAbs = assertSafeBuildTargetPath(root, warmCacheRel, 'solc warm cache');
  try {
    mkdirSync(warmOutAbs, { recursive: true });
    mkdirSync(warmCacheAbs, { recursive: true });
    await execForge(
      root,
      ['build', leaf, '--out', warmOutRel, '--cache-path', warmCacheRel],
      { quiet, signal, getSignalName },
    );
    return true;
  } finally {
    rmSync(warmOutAbs, { recursive: true, force: true });
    rmSync(warmCacheAbs, { recursive: true, force: true });
  }
}

function allEntryArtifactsAndBuildInfosPresent(outDirAbs, entry) {
  let refs;
  try {
    refs = collectArtifactRefs({ entry });
  } catch {
    return false;
  }
  const buildInfoDir = resolve(outDirAbs, 'build-info');
  for (const relArtifact of refs.artifactPaths) {
    let artAbs;
    try {
      artAbs = assertSafeRelArtifactPath(outDirAbs, relArtifact, 'artifact');
      assertNoSymlinkSegments(outDirAbs, relArtifact, 'artifact');
    } catch {
      return false;
    }
    if (!existsSync(artAbs)) return false;
  }
  for (const bid of refs.buildIds) {
    const relBid = `build-info/${bid}.json`;
    try {
      assertNoSymlinkSegments(outDirAbs, relBid, 'build-info');
    } catch {
      return false;
    }
    if (!existsSync(resolve(buildInfoDir, `${bid}.json`))) return false;
  }
  return true;
}

function collectLayerMetadata(outDirAbs, files, keys) {
  const hashes = {};
  const artifacts = {};
  const artifactDigests = {};
  const buildInfoDir = resolve(outDirAbs, 'build-info');
  for (const relPath of keys) {
    const entry = Object.hasOwn(files, relPath) ? files[relPath] : null;
    if (!entry || typeof entry.contentHash !== 'string' || entry.contentHash.length === 0) {
      throw new Error(`Missing or invalid contentHash in Foundry cache for ${relPath}`);
    }
    const refs = collectArtifactRefs({ [relPath]: entry });
    hashes[relPath] = entry.contentHash;
    artifacts[relPath] = entry.artifacts;
    for (const relArt of refs.artifactPaths) {
      const artAbs = assertSafeRelArtifactPath(outDirAbs, relArt, 'production artifact');
      assertNoSymlinkSegments(outDirAbs, relArt, 'production artifact');
      if (!existsSync(artAbs)) {
        throw new Error(`Missing production artifact file: ${artAbs}`);
      }
      artifactDigests[relArt] = sha256File(artAbs);
    }
    for (const bid of refs.buildIds) {
      assertNoSymlinkSegments(outDirAbs, `build-info/${bid}.json`, 'production build-info');
      const bidAbs = resolve(buildInfoDir, `${bid}.json`);
      if (!existsSync(bidAbs)) {
        throw new Error(`Missing production build-info file: ${bidAbs}`);
      }
    }
  }
  return { hashes, artifacts, artifactDigests };
}

function collectProdInputs(root, { includeScripts = true, foundryVersion = null } = {}) {
  return {
    foundryVersion: foundryVersion ?? readFoundryVersion(),
    foundryConfigHash: sha256File(resolve(root, 'foundry.toml')),
    foundryEnv: collectFoundryEnv(process.env),
    srcDigests: collectSolDigestsSync(root, 'src'),
    scriptDigests: includeScripts ? collectSolDigestsSync(root, 'script') : null,
  };
}

function canonicalizeValue(value) {
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  if (isPlainObject(value)) {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = canonicalizeValue(value[key]);
    }
    return out;
  }
  return value;
}

export function computeProdBuildDigest({ foundryVersion, prodMeta, cache }) {
  const entries = {};
  const keys = [
    ...Object.keys(prodMeta?.srcDigests ?? {}),
    ...Object.keys(prodMeta?.scriptDigests ?? {}),
  ].sort();
  for (const relPath of keys) {
    const entry = cache?.files?.[relPath];
    entries[relPath] = {
      contentHash: entry?.contentHash ?? null,
      artifacts: entry?.artifacts ?? null,
    };
  }
  return createHash('sha256')
    .update(JSON.stringify(canonicalizeValue({
      foundryVersion,
      foundryConfigHash: prodMeta?.foundryConfigHash ?? null,
      foundryEnv: prodMeta?.foundryEnv ?? {},
      cacheFormat: cache?._format ?? null,
      profiles: cache?.profiles ?? null,
      preprocessed: cache?.preprocessed ?? null,
      mocks: cache?.mocks ?? null,
      srcDigests: prodMeta?.srcDigests ?? {},
      srcArtifactDigests: prodMeta?.srcArtifactDigests ?? {},
      scriptDigests: prodMeta?.scriptDigests ?? null,
      scriptArtifactDigests: prodMeta?.scriptArtifactDigests ?? null,
      entries,
    })))
    .digest('hex');
}

function isProdLayerFresh({
  outDirAbs,
  files,
  prefix,
  digests,
  prevDigests,
  prevHashes,
  prevArtifacts,
  prevArtifactDigests,
}) {
  if (!isPlainObject(digests) || !isPlainObject(prevDigests)
    || !sameStringRecord(prevDigests, digests)
    || !isPlainObject(prevHashes)
    || !isPlainObject(prevArtifacts)
    || !isPlainObject(prevArtifactDigests)) {
    return false;
  }
  for (const relPath of Object.keys(files)) {
    if (relPath.startsWith(prefix) && !Object.hasOwn(digests, relPath)) {
      return false;
    }
  }
  const buildInfoDir = resolve(outDirAbs, 'build-info');
  const seenArtifacts = new Set();
  for (const relPath of Object.keys(digests)) {
    const entry = Object.hasOwn(files, relPath) ? files[relPath] : null;
    if (!entry
      || typeof entry.contentHash !== 'string'
      || entry.contentHash.length === 0
      || entry.contentHash !== prevHashes[relPath]
      || !canonicalEqual(entry.artifacts, prevArtifacts[relPath])) {
      return false;
    }
    let refs;
    try {
      refs = collectArtifactRefs({ [relPath]: entry });
    } catch {
      return false;
    }
    for (const relArt of refs.artifactPaths) {
      seenArtifacts.add(relArt);
      const expectedDigest = Object.hasOwn(prevArtifactDigests, relArt) ? prevArtifactDigests[relArt] : null;
      if (typeof expectedDigest !== 'string' || expectedDigest.length === 0) return false;
      let artAbs;
      try {
        artAbs = assertSafeRelArtifactPath(outDirAbs, relArt, 'artifact');
        assertNoSymlinkSegments(outDirAbs, relArt, 'artifact');
        if (sha256File(artAbs) !== expectedDigest) return false;
      } catch {
        return false;
      }
    }
    for (const bid of refs.buildIds) {
      try {
        assertNoSymlinkSegments(outDirAbs, `build-info/${bid}.json`, 'build-info');
      } catch {
        return false;
      }
      if (!existsSync(resolve(buildInfoDir, `${bid}.json`))) return false;
    }
  }
  return seenArtifacts.size === Object.keys(prevArtifactDigests).length;
}

export function isProdCacheFresh({
  root = null,
  outDir = null,
  outDirAbs,
  cache,
  prevMeta,
  foundryVersion,
  foundryConfigHash,
  foundryEnv = {},
  srcDigests,
  scriptDigests = null,
  includeScripts = true,
}) {
  const empty = { srcFresh: false, scriptsFresh: false, fresh: false };
  if (!isPlainObject(prevMeta) || prevMeta.version !== PROD_META_VERSION) return empty;
  if (!isValidFoundryCache(cache)) return empty;
  if (prevMeta.foundryVersion !== foundryVersion) return empty;
  if (prevMeta.foundryConfigHash !== foundryConfigHash) return empty;
  if (!sameStringRecord(prevMeta.foundryEnv, foundryEnv)) return empty;
  if (prevMeta.cacheFormat !== cache._format) return empty;
  if (!canonicalEqual(prevMeta.profiles, cache.profiles)) return empty;
  if (!canonicalEqual(prevMeta.preprocessed, cache.preprocessed)) return empty;
  if (!canonicalEqual(prevMeta.mocks, cache.mocks)) return empty;
  if (outDir !== null) {
    if (cache.paths.artifacts !== outDir || cache.paths.build_infos !== `${outDir}/build-info`) {
      return empty;
    }
  }
  if (root !== null && typeof cache.paths.root === 'string' && cache.paths.root.length > 0) {
    if (canonicalPath(resolve(cache.paths.root)) !== canonicalPath(resolve(root))) {
      return empty;
    }
  }
  if (!isPlainObject(srcDigests) || Object.keys(srcDigests).length === 0) return empty;

  const srcFresh = isProdLayerFresh({
    outDirAbs,
    files: cache.files,
    prefix: 'src/',
    digests: srcDigests,
    prevDigests: prevMeta.srcDigests,
    prevHashes: prevMeta.srcHashes,
    prevArtifacts: prevMeta.srcArtifacts,
    prevArtifactDigests: prevMeta.srcArtifactDigests,
  });
  if (!srcFresh) return empty;

  if (!includeScripts) {
    return { srcFresh: true, scriptsFresh: true, fresh: true };
  }

  const scriptsFresh = isProdLayerFresh({
    outDirAbs,
    files: cache.files,
    prefix: 'script/',
    digests: scriptDigests,
    prevDigests: prevMeta.scriptDigests,
    prevHashes: prevMeta.scriptHashes,
    prevArtifacts: prevMeta.scriptArtifacts,
    prevArtifactDigests: prevMeta.scriptArtifactDigests,
  });
  return { srcFresh: true, scriptsFresh, fresh: scriptsFresh };
}

function snapshotCacheEntries(files, keys) {
  const snap = {};
  for (const relPath of keys) {
    const entry = files?.[relPath];
    snap[relPath] = {
      contentHash: entry?.contentHash ?? null,
      artifacts: entry?.artifacts ?? null,
    };
  }
  return snap;
}

function assertEntriesUnchanged(beforeSnap, afterCache, label) {
  for (const [relPath, expected] of Object.entries(beforeSnap)) {
    const actual = afterCache?.files?.[relPath];
    if (!actual
      || actual.contentHash !== expected.contentHash
      || !canonicalEqual(actual.artifacts, expected.artifacts)) {
      throw new Error(`Unexpected mutation of frozen ${label} cache entry during downstream build: ${relPath}`);
    }
  }
}

function filterEntriesByPrefix(files, allowedPrefixes) {
  const kept = {};
  for (const [relPath, entry] of Object.entries(files)) {
    if (allowedPrefixes.some((prefix) => relPath.startsWith(prefix))) {
      kept[relPath] = entry;
    }
  }
  return kept;
}

/**
 * Builds the canonical production compiler boundary atomically in two layers:
 *   1. Pure `src/` (`forge build src`) compiled in one clean invocation with zero
 *      `script/` or `test/` sources mixed in.
 *   2. `script/` (`forge build script`) compiled on top of the frozen warm `src/` cache
 *      when `includeScripts` is enabled.
 * Any change to `src/`, `foundry.toml`, `FOUNDRY_*`, compiled production artifacts, or
 * the Foundry toolchain wipes the target output/cache directories and rebuilds from
 * scratch so cold, warm, and partially restored caches emit identical production bytecode.
 */
export async function compileProductionAtomic(
  root,
  {
    outDir = '.build/out',
    cacheDir = '.build/cache',
    includeScripts = true,
    offline = true,
    quiet = false,
    foundryVersion = null,
    prodInputs = null,
    isSolcInstalledFn = null,
    runForgeFn = null,
    signal,
    getSignalName,
  } = {},
) {
  const execForge = runForgeFn ?? runForge;
  const outDirAbs = assertSafeBuildTargetPath(root, outDir, 'build output');
  const cacheDirAbs = assertSafeBuildTargetPath(root, cacheDir, 'Foundry cache');
  assertDisjointBuildTargets(outDirAbs, cacheDirAbs);
  const foundryCachePath = join(cacheDirAbs, 'solidity-files-cache.json');
  const prodMetaPath = join(cacheDirAbs, PROD_META_FILENAME);

  const inputs = prodInputs ?? collectProdInputs(root, { includeScripts, foundryVersion });
  const { foundryVersion: version, foundryConfigHash, foundryEnv, srcDigests } = inputs;
  const scriptDigests = includeScripts ? inputs.scriptDigests : null;
  if (Object.keys(srcDigests).length === 0) {
    throw new Error(`No Solidity sources found under ${resolve(root, 'src')}`);
  }

  const existingCache = readFoundryCache(foundryCachePath, { allowCorrupt: true });
  const prevMeta = readJsonAllowMissingOrCorrupt(prodMetaPath);
  const status = isProdCacheFresh({
    root,
    outDir,
    outDirAbs,
    cache: existingCache,
    prevMeta,
    foundryVersion: version,
    foundryConfigHash,
    foundryEnv,
    srcDigests,
    scriptDigests,
    includeScripts,
  });
  if (status.fresh) {
    if (!offline) {
      await ensurePinnedSolcWarm(root, {
        srcDigests,
        quiet,
        signal,
        getSignalName,
        execForge,
        isSolcInstalledFn,
      });
    }
    return { rebuiltSrc: false, rebuiltScripts: false, prodMeta: prevMeta, cache: existingCache };
  }

  const offlineArgs = offline ? ['--offline'] : [];
  let rebuiltSrc = !status.srcFresh;
  let cache = null;
  let srcSnap = null;

  if (status.srcFresh) {
    // `src/` is verified fresh; attempt to prune non-src entries/artifacts and rebuild only Layer 2.
    // Fall back to a full clean wipe if existing non-src cache metadata is corrupt or unsafe.
    try {
      const srcOnlyFiles = filterEntriesByPrefix(existingCache.files, ['src/']);
      const srcRefs = collectArtifactRefs(srcOnlyFiles);
      const oldRefs = collectArtifactRefs(existingCache.files);
      for (const bid of existingCache.builds) oldRefs.buildIds.add(assertSafeBuildId(bid));
      for (const relPath of oldRefs.artifactPaths) {
        if (!srcRefs.artifactPaths.has(relPath)) {
          const stalePath = assertSafeRelArtifactPath(outDirAbs, relPath, 'stale non-src artifact');
          assertNoSymlinkSegments(outDirAbs, relPath, 'stale non-src artifact');
          rmSync(stalePath, { force: true });
          removeEmptyParentDirs(outDirAbs, stalePath);
        }
      }
      const buildInfoDir = resolve(outDirAbs, 'build-info');
      for (const bid of oldRefs.buildIds) {
        if (!srcRefs.buildIds.has(bid)) {
          assertNoSymlinkSegments(outDirAbs, `build-info/${bid}.json`, 'stale build-info');
          rmSync(resolve(buildInfoDir, `${bid}.json`), { force: true });
        }
      }
      cache = {
        ...existingCache,
        files: srcOnlyFiles,
        builds: [...srcRefs.buildIds].sort(),
      };
      writeFileAtomic(foundryCachePath, JSON.stringify(cache));
      srcSnap = snapshotCacheEntries(srcOnlyFiles, Object.keys(srcDigests));
    } catch {
      rebuiltSrc = true;
      cache = null;
    }
  }

  if (rebuiltSrc) {
    rmSync(outDirAbs, { recursive: true, force: true });
    rmSync(cacheDirAbs, { recursive: true, force: true });
    mkdirSync(outDirAbs, { recursive: true });
    mkdirSync(cacheDirAbs, { recursive: true });

    await execForge(
      root,
      ['build', ...offlineArgs, 'src', '--out', outDir, '--cache-path', cacheDir],
      { quiet, signal, getSignalName },
    );
    cache = readFoundryCache(foundryCachePath);
    if (!cache) {
      throw new Error(`Production Foundry cache missing after src build: ${foundryCachePath}`);
    }
    for (const relPath of Object.keys(cache.files)) {
      if (!Object.hasOwn(srcDigests, relPath)) {
        throw new Error(`Production src build must only include src/ sources: ${relPath}`);
      }
    }
    srcSnap = snapshotCacheEntries(cache.files, Object.keys(srcDigests));
  }

  // Layer 2: compile `script/` atomically on top of the frozen warm `src/` cache.
  if (includeScripts && Object.keys(scriptDigests).length > 0) {
    await execForge(
      root,
      ['build', ...offlineArgs, 'script', '--out', outDir, '--cache-path', cacheDir],
      { quiet, signal, getSignalName },
    );
    cache = readFoundryCache(foundryCachePath);
    if (!cache) {
      throw new Error(`Production Foundry cache missing after script build: ${foundryCachePath}`);
    }
    for (const relPath of Object.keys(cache.files)) {
      if (!Object.hasOwn(srcDigests, relPath) && !Object.hasOwn(scriptDigests, relPath)) {
        throw new Error(`Production script build must only include src/ and script/ sources: ${relPath}`);
      }
    }
    assertEntriesUnchanged(srcSnap, cache, 'src');
  } else if (!offline && !rebuiltSrc) {
    await ensurePinnedSolcWarm(root, {
      srcDigests,
      quiet,
      signal,
      getSignalName,
      execForge,
      isSolcInstalledFn,
    });
  }

  const srcMeta = collectLayerMetadata(outDirAbs, cache.files, Object.keys(srcDigests));
  const scriptMeta = includeScripts
    ? collectLayerMetadata(outDirAbs, cache.files, Object.keys(scriptDigests))
    : null;
  const prodMeta = {
    version: PROD_META_VERSION,
    foundryVersion: version,
    foundryConfigHash,
    foundryEnv,
    cacheFormat: cache._format,
    profiles: cache.profiles,
    preprocessed: cache.preprocessed,
    mocks: cache.mocks,
    srcDigests,
    srcHashes: srcMeta.hashes,
    srcArtifacts: srcMeta.artifacts,
    srcArtifactDigests: srcMeta.artifactDigests,
    scriptDigests,
    scriptHashes: scriptMeta?.hashes ?? null,
    scriptArtifacts: scriptMeta?.artifacts ?? null,
    scriptArtifactDigests: scriptMeta?.artifactDigests ?? null,
  };
  const verified = isProdCacheFresh({
    root,
    outDir,
    outDirAbs,
    cache,
    prevMeta: prodMeta,
    foundryVersion: version,
    foundryConfigHash,
    foundryEnv,
    srcDigests,
    scriptDigests,
    includeScripts,
  });
  if (!verified.fresh) {
    throw new Error(`Production build failed integrity verification for ${outDir}`);
  }
  writeFileAtomic(prodMetaPath, JSON.stringify(prodMeta));
  return {
    rebuiltSrc,
    rebuiltScripts: includeScripts && (rebuiltSrc || !status.scriptsFresh),
    prodMeta,
    cache,
  };
}

export function isShardCacheFresh({
  root,
  outDirAbs,
  cache,
  prevMeta,
  foundryVersion = null,
  prodBuildDigest = null,
  foundryConfigHash,
  foundryEnv = {},
  selected,
  skipped,
  testSupportFiles,
}) {
  if (!prevMeta || prevMeta.version !== SHARD_META_VERSION) return false;
  if (foundryVersion !== null && prevMeta.foundryVersion !== foundryVersion) return false;
  if (prodBuildDigest !== null && prevMeta.prodBuildDigest !== prodBuildDigest) return false;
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
    if (meta.artifacts !== undefined && !canonicalEqual(files[relPath]?.artifacts ?? null, meta.artifacts)) {
      return false;
    }
    if (!allEntryArtifactsAndBuildInfosPresent(outDirAbs, files[relPath])) return false;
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
    if (meta.artifacts !== undefined && !canonicalEqual(files[relPath]?.artifacts ?? null, meta.artifacts)) {
      return false;
    }
    if (!allEntryArtifactsAndBuildInfosPresent(outDirAbs, files[relPath])) return false;
  }
  return true;
}

/**
 * Ensures the canonical production boundary (`src/` then `script/`) is verified
 * and warm, then compiles the shard's entire selected test graph atomically in
 * one deterministic Solc invocation whenever any shard input or production build
 * changes. This guarantees bit-for-bit identical `--via-ir` production and test
 * bytecode across cold, warm, partially restored, full-suite, and CI shard runs.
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
    foundryVersion = null,
    runForgeFn = null,
    signal,
    getSignalName,
  },
) {
  if (selected.length === 0) return;
  const execForge = runForgeFn ?? runForge;
  const outDirAbs = assertSafeBuildTargetPath(root, outDir, 'shard output');
  const cacheDirAbs = assertSafeBuildTargetPath(root, cacheDir, 'shard cache');
  assertDisjointBuildTargets(outDirAbs, cacheDirAbs);
  const foundryCachePath = join(cacheDirAbs, 'solidity-files-cache.json');
  const prodMetaPath = join(cacheDirAbs, PROD_META_FILENAME);
  const shardMetaPath = join(cacheDirAbs, 'solidity-files-cache.shard.json');
  mkdirSync(outDirAbs, { recursive: true });
  mkdirSync(cacheDirAbs, { recursive: true });

  const prodInputs = collectProdInputs(root, { includeScripts: true, foundryVersion });
  const { foundryVersion: version, foundryConfigHash, foundryEnv, srcDigests, scriptDigests } = prodInputs;

  // 1. Ensure canonical `src/` -> `script/` production artifacts are verified and warm.
  let prodMeta;
  let cache;
  if (!skipInitialProdBuild) {
    const prodRes = await compileProductionAtomic(root, {
      outDir,
      cacheDir,
      includeScripts: true,
      offline: true,
      quiet,
      foundryVersion: version,
      prodInputs,
      runForgeFn: execForge,
      signal,
      getSignalName,
    });
    prodMeta = prodRes.prodMeta;
    cache = prodRes.cache;
  } else {
    cache = readFoundryCache(foundryCachePath, { allowCorrupt: true });
    prodMeta = readJsonAllowMissingOrCorrupt(prodMetaPath);
    const prodStatus = isProdCacheFresh({
      root,
      outDir,
      outDirAbs,
      cache,
      prevMeta: prodMeta,
      foundryVersion: version,
      foundryConfigHash,
      foundryEnv,
      srcDigests,
      scriptDigests,
      includeScripts: true,
    });
    if (!prodStatus.fresh) {
      throw new Error(
        `--skip-prod-build requires a verified canonical production build at ${cacheDir} (run: node scripts/run_sol_shard.mjs --build-prod --out ${outDir} --cache-path ${cacheDir})`,
      );
    }
  }

  const testSupportFiles = collectNonTestSolFilesSync(root);
  const prodBuildDigest = computeProdBuildDigest({ foundryVersion: version, prodMeta, cache });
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
    foundryVersion: version,
    prodBuildDigest,
    foundryConfigHash,
    foundryEnv,
    selected,
    skipped,
    testSupportFiles,
  })) {
    return;
  }

  // 2. Drop all cached `test/` entries and non-production extras while keeping every
  //    verified `src/` and `script/` entry frozen, so Solc recompiles the shard's exact
  //    test graph as one clean deterministic batch.
  const knownProdKeys = prodNonTestKeys ?? new Set([
    ...Object.keys(prodMeta.srcDigests),
    ...Object.keys(prodMeta.scriptDigests ?? {}),
  ]);
  const prunedFiles = {};
  for (const [relPath, entry] of Object.entries(cache.files ?? {})) {
    if (!relPath.startsWith('test/') && knownProdKeys.has(relPath)) prunedFiles[relPath] = entry;
  }
  const prodSnap = snapshotCacheEntries(prunedFiles, [...knownProdKeys]);
  const keptProdRefs = collectArtifactRefs(prunedFiles);
  writeFileAtomic(foundryCachePath, JSON.stringify({
    ...cache,
    files: prunedFiles,
    builds: [...keptProdRefs.buildIds].sort(),
  }));

  const skipArgs = skipped.flatMap((file) => ['--skip', file]);
  await execForge(
    root,
    ['build', '--offline', '--out', outDir, '--cache-path', cacheDir, ...skipArgs],
    { quiet, signal, getSignalName },
  );

  const updatedCache = readFoundryCache(foundryCachePath);
  if (!updatedCache) {
    throw new Error(`Shard Foundry cache missing after test build: ${foundryCachePath}`);
  }
  assertEntriesUnchanged(prodSnap, updatedCache, 'production');

  const nonTestHashes = {};
  const extraNonTestDigests = {};
  const testFileDigests = {};
  for (const [relPath, entry] of Object.entries(updatedCache.files ?? {})) {
    if (relPath.startsWith('test/')) {
      const absPath = resolve(root, relPath);
      try {
        testFileDigests[relPath] = {
          sha256: sha256File(absPath),
          artifacts: entry?.artifacts ?? null,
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
            extraNonTestDigests[relPath] = {
              sha256: sha256File(absPath),
              artifacts: entry?.artifacts ?? null,
            };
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
      version: SHARD_META_VERSION,
      foundryVersion: version,
      prodBuildDigest,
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
    assertNoSymlinkSegments(outDirAbs, relPath, `${label} artifact`);
    if (!existsSync(absPath)) {
      throw new Error(`Missing ${label} artifact file: ${absPath}`);
    }
  }
  const buildInfoDir = resolve(outDirAbs, 'build-info');
  for (const bid of refs.buildIds) {
    const safeBid = assertSafeBuildId(bid);
    assertNoSymlinkSegments(outDirAbs, `build-info/${safeBid}.json`, `${label} build-info`);
    const absPath = resolve(buildInfoDir, `${safeBid}.json`);
    if (!existsSync(absPath)) {
      throw new Error(`Missing ${label} build-info file: ${absPath}`);
    }
  }
}

function bootstrapProdCacheFromShards(
  root,
  shardTargets,
  prodOutDir,
  prodCacheDir,
  { foundryVersion, foundryConfigHash, foundryEnv, srcDigests, scriptDigests, requireFullFresh = false },
) {
  const prodOutAbs = assertSafeBuildTargetPath(root, prodOutDir, 'production output');
  const prodCacheAbs = assertSafeBuildTargetPath(root, prodCacheDir, 'production cache');
  assertDisjointBuildTargets(prodOutAbs, prodCacheAbs);
  const rawCandidates = [
    ...shardTargets,
    { outDir: '.build/out', cacheDir: '.build/cache' },
  ];
  const scored = [];
  for (const target of rawCandidates) {
    let candidateOutAbs;
    let candidateCacheAbs;
    try {
      candidateOutAbs = assertSafeBuildTargetPath(root, target.outDir, 'bootstrap output');
      candidateCacheAbs = assertSafeBuildTargetPath(root, target.cacheDir, 'bootstrap cache');
    } catch {
      continue;
    }
    if (pathsOverlap(candidateOutAbs, prodOutAbs)
      || pathsOverlap(candidateCacheAbs, prodCacheAbs)
      || pathsOverlap(candidateOutAbs, prodCacheAbs)
      || pathsOverlap(candidateCacheAbs, prodOutAbs)) {
      continue;
    }
    const candidateCache = readFoundryCache(
      resolve(candidateCacheAbs, 'solidity-files-cache.json'),
      { allowCorrupt: true },
    );
    const candidateMeta = readJsonAllowMissingOrCorrupt(
      resolve(candidateCacheAbs, PROD_META_FILENAME),
    );
    const status = isProdCacheFresh({
      root,
      outDir: target.outDir,
      outDirAbs: candidateOutAbs,
      cache: candidateCache,
      prevMeta: candidateMeta,
      foundryVersion,
      foundryConfigHash,
      foundryEnv,
      srcDigests,
      scriptDigests,
      includeScripts: true,
    });
    if (!status.srcFresh || (requireFullFresh && !status.fresh)) continue;
    scored.push({
      target,
      candidateOutAbs,
      candidateCache,
      candidateMeta,
      status,
      priority: status.fresh ? 0 : 1,
    });
  }
  scored.sort((a, b) => a.priority - b.priority);

  for (const { candidateOutAbs, candidateCache, candidateMeta, status } of scored) {
    const allowedKeys = new Set([
      ...Object.keys(srcDigests),
      ...(status.scriptsFresh ? Object.keys(scriptDigests) : []),
    ]);
    const prodEntries = {};
    for (const relPath of allowedKeys) {
      if (Object.hasOwn(candidateCache.files, relPath)) {
        prodEntries[relPath] = candidateCache.files[relPath];
      }
    }
    if (Object.keys(prodEntries).length === 0) continue;
    let refs;
    try {
      refs = collectArtifactRefs(prodEntries);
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
      assertNoSymlinkSegments(prodOutAbs, relPath, 'production artifact');
      copyFileAtomic(
        assertSafeRelArtifactPath(candidateOutAbs, relPath, 'bootstrap artifact'),
        dstPath,
      );
    }
    const prodBuildInfoDir = resolve(prodOutAbs, 'build-info');
    if (refs.buildIds.size > 0) mkdirSync(prodBuildInfoDir, { recursive: true });
    for (const bid of refs.buildIds) {
      const safeBid = assertSafeBuildId(bid);
      assertNoSymlinkSegments(prodOutAbs, `build-info/${safeBid}.json`, 'production build-info');
      copyFileAtomic(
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
      files: prodEntries,
      builds: [...refs.buildIds].sort(),
    };
    const bootstrappedMeta = status.scriptsFresh
      ? candidateMeta
      : {
        ...candidateMeta,
        scriptDigests: null,
        scriptHashes: null,
        scriptArtifacts: null,
        scriptArtifactDigests: null,
      };
    writeFileAtomic(join(prodCacheAbs, 'solidity-files-cache.json'), JSON.stringify(bootstrapped));
    writeFileAtomic(join(prodCacheAbs, PROD_META_FILENAME), JSON.stringify(bootstrappedMeta));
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
    foundryVersion = null,
    runProdBuild = null,
    signal,
    getSignalName,
  } = {},
) {
  if (shardTargets.length === 0) return new Set();
  const prodOutAbs = assertSafeBuildTargetPath(root, prodOutDir, 'production output');
  const prodCacheAbs = assertSafeBuildTargetPath(root, prodCacheDir, 'production cache');
  assertDisjointBuildTargets(prodOutAbs, prodCacheAbs);
  const prodCachePath = join(prodCacheAbs, 'solidity-files-cache.json');
  const prodMetaPath = join(prodCacheAbs, PROD_META_FILENAME);

  const prodInputs = collectProdInputs(root, { includeScripts: true, foundryVersion });
  const { foundryVersion: version, foundryConfigHash, foundryEnv, srcDigests, scriptDigests } = prodInputs;

  const existingProdStatus = isProdCacheFresh({
    root,
    outDir: prodOutDir,
    outDirAbs: prodOutAbs,
    cache: readFoundryCache(prodCachePath, { allowCorrupt: true }),
    prevMeta: readJsonAllowMissingOrCorrupt(prodMetaPath),
    foundryVersion: version,
    foundryConfigHash,
    foundryEnv,
    srcDigests,
    scriptDigests,
    includeScripts: true,
  });
  if (!existingProdStatus.fresh) {
    bootstrapProdCacheFromShards(root, shardTargets, prodOutDir, prodCacheDir, {
      foundryVersion: version,
      foundryConfigHash,
      foundryEnv,
      srcDigests,
      scriptDigests,
      requireFullFresh: existingProdStatus.srcFresh,
    });
  }

  const { prodMeta, cache: prodCache } = await compileProductionAtomic(root, {
    outDir: prodOutDir,
    cacheDir: prodCacheDir,
    includeScripts: true,
    offline: true,
    foundryVersion: version,
    prodInputs,
    runForgeFn: runProdBuild,
    signal,
    getSignalName,
  });

  const { nonTest: prodNonTest } = splitNonTestEntries(prodCache.files);
  const prodRefs = collectArtifactRefs(prodNonTest);
  assertRefsPresentOnDisk(prodOutAbs, prodRefs, 'production');

  const prodMetaJson = JSON.stringify(prodMeta);
  const synced = new Set();
  const prodBuildInfoDir = resolve(prodOutAbs, 'build-info');
  for (const target of shardTargets) {
    const targetOutAbs = assertSafeBuildTargetPath(root, target.outDir, 'shard output');
    const targetCacheAbs = assertSafeBuildTargetPath(root, target.cacheDir, 'shard cache');
    assertDisjointBuildTargets(targetOutAbs, targetCacheAbs);
    const targetCachePath = join(targetCacheAbs, 'solidity-files-cache.json');
    const targetProdMetaPath = join(targetCacheAbs, PROD_META_FILENAME);
    const targetMetaPath = join(targetCacheAbs, 'solidity-files-cache.shard.json');
    const targetBuildInfoDir = resolve(targetOutAbs, 'build-info');
    const shardCache = readFoundryCache(targetCachePath, { allowCorrupt: true });
    const shardProdMeta = readJsonAllowMissingOrCorrupt(targetProdMetaPath);
    const shardProdVerified = canonicalEqual(shardProdMeta, prodMeta)
      && isProdCacheFresh({
        root,
        outDir: target.outDir,
        outDirAbs: targetOutAbs,
        cache: shardCache,
        prevMeta: shardProdMeta,
        foundryVersion: version,
        foundryConfigHash,
        foundryEnv,
        srcDigests,
        scriptDigests,
        includeScripts: true,
      }).fresh;
    const shardMeta = readJsonAllowMissingOrCorrupt(targetMetaPath);
    const retainedExtraNonTestKeys = shardProdVerified
      ? collectRetainedExtraNonTestKeys(root, targetOutAbs, prodNonTest, shardCache, shardMeta)
      : new Set();
    const merged = mergeShardProductionCache({
      prodCache,
      shardCache,
      targetOutDir: target.outDir,
      retainedExtraNonTestKeys,
      prodVerified: shardProdVerified,
    });

    if (shardProdVerified && merged.fastSkipEligible) {
      synced.add(target.cacheDir);
      continue;
    }

    mkdirSync(targetOutAbs, { recursive: true });
    mkdirSync(targetCacheAbs, { recursive: true });
    for (const relPath of merged.prodRefs.artifactPaths) {
      const dstPath = assertSafeRelArtifactPath(targetOutAbs, relPath, 'artifact');
      assertNoSymlinkSegments(targetOutAbs, relPath, 'artifact');
      if (merged.changedRefs.artifactPaths.has(relPath) || !existsSync(dstPath)) {
        copyFileAtomic(assertSafeRelArtifactPath(prodOutAbs, relPath, 'production artifact'), dstPath);
      }
    }
    for (const bid of merged.prodRefs.buildIds) {
      const safeBid = assertSafeBuildId(bid);
      assertNoSymlinkSegments(targetOutAbs, `build-info/${safeBid}.json`, 'build-info');
      const dstPath = resolve(targetBuildInfoDir, `${safeBid}.json`);
      if (merged.changedRefs.buildIds.has(safeBid) || !existsSync(dstPath)) {
        copyFileAtomic(resolve(prodBuildInfoDir, `${safeBid}.json`), dstPath);
      }
    }
    for (const relPath of merged.staleArtifacts) {
      const stalePath = assertSafeRelArtifactPath(targetOutAbs, relPath, 'stale artifact');
      assertNoSymlinkSegments(targetOutAbs, relPath, 'stale artifact');
      rmSync(stalePath, { force: true });
      removeEmptyParentDirs(targetOutAbs, stalePath);
    }
    for (const bid of merged.staleBuildIds) {
      const safeBid = assertSafeBuildId(bid);
      assertNoSymlinkSegments(targetOutAbs, `build-info/${safeBid}.json`, 'stale build-info');
      const stalePath = resolve(targetBuildInfoDir, `${safeBid}.json`);
      rmSync(stalePath, { force: true });
    }
    writeFileAtomic(targetCachePath, JSON.stringify(merged.mergedCache));
    if (!canonicalEqual(shardProdMeta, prodMeta)) {
      writeFileAtomic(targetProdMetaPath, prodMetaJson);
    }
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
    if (parsedArgs.buildProd) {
      await compileProductionAtomic(root, {
        outDir: parsedArgs.outDir,
        cacheDir: parsedArgs.cacheDir,
        includeScripts: parsedArgs.includeScripts,
        offline: parsedArgs.offline,
        ...context,
      });
    } else {
      const sized = await discoverSolidityTests(root);
      const allTestFiles = sized.map((item) => item.file);
      if (parsedArgs.fullSuite) {
        await runFullShardedSuite(root, sized, allTestFiles, parsedArgs, context);
      } else {
        await runSingleShard(root, sized, allTestFiles, parsedArgs, context);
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

if (isMainModule(import.meta.url)) {
  await main();
}
