import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { readdir, stat } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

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

export function extractDeclaredContracts(source) {
  const cleaned = source.replace(SOLIDITY_COMMENT_OR_STRING_RE, ' ');
  const contracts = new Set();
  for (const match of cleaned.matchAll(/\b(?:(abstract)\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
    if (!match[1]) contracts.add(match[2]);
  }
  return contracts;
}

export function collectDeclaredContracts(root, relFiles) {
  const contracts = new Set();
  for (const file of relFiles) {
    const source = readFileSync(resolve(root, file), 'utf8');
    for (const name of extractDeclaredContracts(source)) {
      contracts.add(name);
    }
  }
  return contracts;
}

function parseGasSnapshot(text) {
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

async function runForge(root, args) {
  const child = spawn('forge', args, { cwd: root, stdio: 'inherit' });
  const [code, signal] = await once(child, 'close');
  if (signal || code !== 0) throw new Error(`forge ${args[0]} failed (${signal ? `signal ${signal}` : `exit ${code}`})`);
}

if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
  const args = process.argv.slice(2);
  const checkGas = args.includes('--check-gas');
  const positional = args.filter((a) => !a.startsWith('-'));
  const shardIndex = Number(positional[0]);
  const shardTotal = Number(positional[1]);
  const sized = await discoverSolidityTests(root);
  const { selected, skipped } = assignShard(sized, shardIndex, shardTotal);
  const outDir = `.build/out-shard-${shardIndex}`;
  const cacheDir = `.build/cache-shard-${shardIndex}`;
  mkdirSync(resolve(root, '.build'), { recursive: true });
  const skipArgs = skipped.flatMap((file) => ['--skip', file]);
  const matchGlob = selected.length === 1 ? selected[0] : `{${selected.join(',')}}`;
  console.log(`Shard ${shardIndex}/${shardTotal}: running ${selected.length} test files (skipping ${skipped.length}):`);
  for (const file of selected) console.log(`  - ${file}`);

  await runForge(root, [
    'test', '--offline', '--threads', '0',
    '--out', outDir, '--cache-path', cacheDir,
    '--dynamic-test-linking',
    '--match-path', matchGlob,
    ...skipArgs,
  ]);

  const allNonInvariant = sized.map((item) => item.file).filter((file) => !file.startsWith('test/invariant/'));
  const nonInvariant = selected.filter((file) => !file.startsWith('test/invariant/'));
  if (checkGas) {
    const baselineText = readFileSync(resolve(root, '.gas-snapshot'), 'utf8');
    const nonInvariantSet = new Set(nonInvariant);
    const allNonInvariantContracts = new Set();
    const shardContracts = new Set();
    for (const file of allNonInvariant) {
      const names = extractDeclaredContracts(readFileSync(resolve(root, file), 'utf8'));
      const inShard = nonInvariantSet.has(file);
      for (const name of names) {
        allNonInvariantContracts.add(name);
        if (inShard) shardContracts.add(name);
      }
    }

    let shardText = '';
    if (nonInvariant.length > 0) {
      const tempDir = mkdtempSync(join(tmpdir(), `ava-gas-shard-${shardIndex}-`));
      const snapFile = join(tempDir, 'shard.gas-snapshot');
      try {
        const gasGlob = nonInvariant.length === 1 ? nonInvariant[0] : `{${nonInvariant.join(',')}}`;
        await runForge(root, [
          'snapshot', '--offline',
          '--out', outDir, '--cache-path', cacheDir,
          '--dynamic-test-linking',
          '--no-match-path', 'test/invariant/*',
          '--no-match-test', 'testFuzz',
          '--match-path', gasGlob,
          '--snap', snapFile,
          ...skipArgs,
        ]);
        shardText = readFileSync(snapFile, 'utf8');
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    }

    const { checked, diffs } = verifyGasSubset(baselineText, shardText, {
      allNonInvariantContracts,
      ...(nonInvariant.length > 0 ? { shardContracts } : {}),
    });
    if (nonInvariant.length > 0 && checked === 0) throw new Error('Gas snapshot shard checked 0 tests');
    if (diffs.length > 0) {
      for (const diff of diffs) console.error(diff);
      throw new Error(`Gas snapshot mismatch (${diffs.length} differences)`);
    }
    if (nonInvariant.length > 0) {
      console.log(`Shard ${shardIndex}/${shardTotal}: verified ${checked} deterministic gas snapshot entries (0 diffs).`);
    }
  }
}
