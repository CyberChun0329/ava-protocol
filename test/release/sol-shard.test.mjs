import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, statSync, utimesSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { collectSolidityImportSpecifiers } from '../../scripts/script-helpers.mjs';
import {
  allEntryArtifactsPresent,
  assertSafeBuildTargetPath,
  assignShard,
  buildShardPlan,
  collectArtifactRefs,
  collectDeclaredContracts,
  collectFoundryEnv,
  collectSolDigestsSync,
  compileProductionAtomic,
  compileShardAtomic,
  computeProdBuildDigest,
  DEFAULT_GAS_SHARDS,
  discoverSolidityTests,
  extractDeclaredContracts,
  hasDeterministicTests,
  hasNonDeterministicTests,
  isProdCacheFresh,
  isShardCacheFresh,
  mergeGasSnapshots,
  mergeShardProductionCache,
  parseShardArgs,
  syncShardProductionBuilds,
  verifyGasSubset,
} from '../../scripts/run_sol_shard.mjs';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

async function walkSolidityTestsOnDisk(absDir, relPrefix) {
  const out = [];
  for (const entry of await readdir(absDir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const rel = `${relPrefix}/${entry.name}`;
    if (entry.isDirectory()) {
      if (rel === 'test/helpers') continue;
      out.push(...await walkSolidityTestsOnDisk(join(absDir, entry.name), rel));
    } else if (entry.isFile() && entry.name.endsWith('.t.sol')) {
      out.push(rel);
    }
  }
  return out.sort((a, b) => a.localeCompare(b));
}

test('discoverSolidityTests finds every *.t.sol file on disk including test/patterns and partitions across 6 shards', async () => {
  const expected = await walkSolidityTestsOnDisk(resolve(repoRoot, 'test'), 'test');
  const discovered = await discoverSolidityTests(repoRoot);
  const discoveredFiles = discovered.map((item) => item.file).sort((a, b) => a.localeCompare(b));

  assert.equal(discovered.length, expected.length, 'discoverSolidityTests must cover every *.t.sol file under test/');
  assert.deepEqual(discoveredFiles, expected);

  const patternSuites = discoveredFiles.filter((file) => file.startsWith('test/patterns/'));
  assert.ok(patternSuites.length >= 7, `expected all test/patterns/*.t.sol suites, found ${patternSuites.length}`);
  assert.ok(discoveredFiles.includes('test/HierarchicalDelegation.t.sol'), 'missing test/HierarchicalDelegation.t.sol');
  assert.ok(discoveredFiles.includes('test/LivenessAndLeaseExtension.t.sol'), 'missing test/LivenessAndLeaseExtension.t.sol');
  assert.ok(discoveredFiles.includes('test/CrossKernelRecognition.t.sol'), 'missing test/CrossKernelRecognition.t.sol');

  for (const file of discoveredFiles) {
    assert.ok(!file.includes('\\'), `expected POSIX relative path, got ${file}`);
    assert.ok(!file.startsWith('test/helpers/'), `test/helpers must be excluded, got ${file}`);
  }

  const seen = new Set();
  for (let i = 0; i < 6; i++) {
    const { selected, skipped } = assignShard(discovered, i, 6);
    assert.ok(selected.length > 0, `shard ${i} must not be empty`);
    assert.equal(selected.length + skipped.length, discovered.length);
    for (const file of selected) {
      assert(!seen.has(file), `duplicate shard assignment: ${file}`);
      seen.add(file);
    }
  }
  assert.equal(seen.size, discovered.length, 'every discovered Solidity suite must be assigned to exactly one shard');
});

test('discoverSolidityTests skips test/helpers and hidden directories while recursively discovering nested suites', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-shard-test-'));
  try {
    await mkdir(join(scratch, 'test', 'helpers'), { recursive: true });
    await mkdir(join(scratch, 'test', '.hidden'), { recursive: true });
    await mkdir(join(scratch, 'test', 'nested', 'deep'), { recursive: true });
    await writeFile(join(scratch, 'test', 'Root.t.sol'), 'contract Root {}');
    await writeFile(join(scratch, 'test', 'nested', 'deep', 'Deep.t.sol'), 'contract Deep {}');
    await writeFile(join(scratch, 'test', 'helpers', 'Ignored.t.sol'), 'contract Ignored {}');
    await writeFile(join(scratch, 'test', '.hidden', 'Hidden.t.sol'), 'contract Hidden {}');
    await writeFile(join(scratch, 'test', 'NotATest.sol'), 'contract NotATest {}');

    const discovered = await discoverSolidityTests(scratch);
    assert.deepEqual(
      discovered.map((item) => item.file).sort(),
      ['test/Root.t.sol', 'test/nested/deep/Deep.t.sol'],
    );
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('assignShard partitions every Solidity test file disjointly and completely across shards', () => {
  const files = Array.from({ length: 17 }, (_, i) => ({
    file: i < 14 ? `test/Suite${i}.t.sol` : `test/invariant/Inv${i}.t.sol`,
    size: (17 - i) * 1000,
  }));
  const seen = new Set();
  for (let i = 0; i < 6; i++) {
    const { selected, skipped } = assignShard(files, i, 6);
    assert.equal(selected.length + skipped.length, files.length);
    for (const f of selected) {
      assert(!seen.has(f), `duplicate shard assignment: ${f}`);
      seen.add(f);
    }
  }
  assert.equal(seen.size, files.length);
  assert.throws(() => assignShard(files, -1, 6), RangeError);
  assert.throws(() => assignShard(files, 6, 6), RangeError);
  assert.throws(() => assignShard(files, 0, 0), RangeError);
});

test('verifyGasSubset passes on exact subset match and flags drift or missing baseline entries', () => {
  const baseline = [
    'SuiteA:testOne() (gas: 1000)',
    'SuiteB:testTwo() (gas: 2500)',
    'SuiteC:testThree() (gas: 4000)',
  ].join('\n');

  const ok = verifyGasSubset(baseline, 'SuiteA:testOne() (gas: 1000)\nSuiteC:testThree() (gas: 4000)\n');
  assert.equal(ok.checked, 2);
  assert.deepEqual(ok.diffs, []);

  const drift = verifyGasSubset(baseline, 'SuiteA:testOne() (gas: 1005)\nSuiteD:testNew() (gas: 99)\n');
  assert.equal(drift.checked, 2);
  assert.equal(drift.diffs.length, 2);
  assert.match(drift.diffs[0], /Gas drift/);
  assert.match(drift.diffs[1], /Missing in \.gas-snapshot/);
});

test('verifyGasSubset finds removed suites across shards and deleted or renamed tests within each shard', async () => {
  const baseline = [
    'SuiteA:testOne() (gas: 1000)',
    'SuiteA:testDeletedOrRenamed() (gas: 1200)',
    'SuiteB:testTwo() (gas: 2500)',
    'DeletedSuite:testGone1() (gas: 3000)',
    'DeletedSuite:testGone2() (gas: 3100)',
  ].join('\n');

  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-orphan-test-'));
  try {
    await mkdir(join(scratch, 'test'), { recursive: true });
    await writeFile(
      join(scratch, 'test', 'SuiteA.t.sol'),
      [
        '// contract CommentedOut {}',
        '/* contract BlockCommented {} */',
        'abstract contract AbstractBase {}',
        'contract SuiteA { string constant S = "contract FakeInString {}"; }',
      ].join('\n'),
    );
    await writeFile(join(scratch, 'test', 'SuiteB.t.sol'), 'contract SuiteB {}\n');

    const allNonInvariantContracts = collectDeclaredContracts(scratch, ['test/SuiteA.t.sol', 'test/SuiteB.t.sol']);
    assert.deepEqual([...allNonInvariantContracts].sort(), ['SuiteA', 'SuiteB']);
    const contractSourceCache = new Map();
    assert.deepEqual(
      [...collectDeclaredContracts(scratch, ['test/SuiteA.t.sol', 'test/SuiteB.t.sol'], contractSourceCache)].sort(),
      ['SuiteA', 'SuiteB'],
    );
    assert.equal(contractSourceCache.size, 2);
    assert.deepEqual(
      [...extractDeclaredContracts([
        'abstract /* inline */ contract Foo {}',
        'contract Bar { string constant A = \'contract FakeSingle {}\'; string constant B = "\\"contract FakeEscaped {}\\""; string constant C = "/* not comment"; }',
        'contract AfterString {}',
        '/* contract UnterminatedBlock {}',
      ].join('\n'))].sort(),
      ['AfterString', 'Bar'],
    );

    const shardContracts = collectDeclaredContracts(scratch, ['test/SuiteA.t.sol']);

    // SuiteA runs only testOne. Report DeletedSuite once across all shards and the missing
    // test in SuiteA on this shard. SuiteB belongs to another shard.
    const res = verifyGasSubset(baseline, 'SuiteA:testOne() (gas: 1000)\n', {
      allNonInvariantContracts,
      shardContracts,
    });
    assert.equal(res.checked, 1);
    assert.equal(res.diffs.length, 2);
    assert.match(res.diffs[0], /Orphan suite in \.gas-snapshot.*DeletedSuite/);
    assert.match(res.diffs[1], /Orphan test in \.gas-snapshot.*SuiteA:testDeletedOrRenamed\(\)/);

    // A complete shard matches the baseline once the deleted suite is removed.
    const cleanBaseline = [
      'SuiteA:testOne() (gas: 1000)',
      'SuiteB:testTwo() (gas: 2500)',
    ].join('\n');
    const cleanRes = verifyGasSubset(cleanBaseline, 'SuiteA:testOne() (gas: 1000)\n', {
      allNonInvariantContracts,
      shardContracts,
    });
    assert.equal(cleanRes.checked, 1);
    assert.deepEqual(cleanRes.diffs, []);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('repository .gas-snapshot contains zero orphan suites relative to non-invariant test/**/*.t.sol', async () => {
  const discovered = await discoverSolidityTests(repoRoot);
  const allNonInvariant = discovered
    .map((item) => item.file)
    .filter((file) => !file.startsWith('test/invariant/'));
  const allNonInvariantContracts = collectDeclaredContracts(repoRoot, allNonInvariant);
  const baselineText = await readFile(resolve(repoRoot, '.gas-snapshot'), 'utf8');
  const { diffs } = verifyGasSubset(baselineText, '', { allNonInvariantContracts });
  assert.deepEqual(diffs, [], `Unexpected orphan suites in .gas-snapshot: ${diffs.join('; ')}`);
});

test('parseShardArgs rejects unknown flags and malformed positional arguments', () => {
  assert.deepEqual(parseShardArgs(['0', '6']), { shardIndex: 0, shardTotal: 6, checkGas: false, skipProdBuild: false });
  assert.deepEqual(parseShardArgs(['2', '6', '--check-gas']), { shardIndex: 2, shardTotal: 6, checkGas: true, skipProdBuild: false });
  assert.deepEqual(parseShardArgs(['2', '6', '--check-gas', '--skip-prod-build']), { shardIndex: 2, shardTotal: 6, checkGas: true, skipProdBuild: true });
  assert.deepEqual(parseShardArgs(['--check-gas']), { shardIndex: null, shardTotal: null, checkGas: true, snap: false, fullSuite: true });
  assert.deepEqual(parseShardArgs(['--snap']), { shardIndex: null, shardTotal: null, checkGas: false, snap: true, fullSuite: true });
  assert.deepEqual(parseShardArgs(['--all']), { shardIndex: null, shardTotal: null, checkGas: false, snap: false, fullSuite: true, all: true });
  assert.deepEqual(parseShardArgs(['--all', '--check-gas']), { shardIndex: null, shardTotal: null, checkGas: true, snap: false, fullSuite: true, all: true });
  assert.deepEqual(parseShardArgs(['--build-prod']), { buildProd: true, outDir: '.build/out', cacheDir: '.build/cache', includeScripts: true, offline: true });
  assert.deepEqual(
    parseShardArgs(['--build-prod', '--out', '.build/out-shard-0', '--cache-path', '.build/cache-shard-0', '--src-only', '--online']),
    { buildProd: true, outDir: '.build/out-shard-0', cacheDir: '.build/cache-shard-0', includeScripts: false, offline: false },
  );
  assert.throws(() => parseShardArgs(['--build-prod', '--check-gas']), /Cannot combine --build-prod/);
  assert.throws(() => parseShardArgs(['--build-prod', '0', '6']), /Cannot combine --build-prod/);
  assert.throws(() => parseShardArgs(['--out', '.build/out']), /require --build-prod/);
  assert.throws(() => parseShardArgs(['--online']), /require --build-prod/);
  assert.throws(() => parseShardArgs(['--build-prod', '--out']), /Missing value for --out/);
  assert.throws(() => parseShardArgs(['--all', '--snap']), /Cannot combine --all and --snap/);
  assert.throws(() => parseShardArgs(['--all', '--skip-prod-build']), /Cannot combine --skip-prod-build/);
  assert.throws(() => parseShardArgs(['--all', '--check-gas', '--skip-prod-build']), /Cannot combine --skip-prod-build/);
  assert.throws(() => parseShardArgs(['0', '6', '--all']), /Cannot combine --all with shard indices/);
  assert.throws(() => parseShardArgs(['--check-gas', '--skip-prod-build']), /Cannot combine --skip-prod-build/);
  assert.throws(() => parseShardArgs(['--check-gas', '--snap']), /Cannot combine/);
  assert.throws(() => parseShardArgs(['0', '6', '--snap']), /Usage:/);
  assert.throws(() => parseShardArgs(['0', '6', '--check-gass']), /Unknown flag: --check-gass/);
  assert.throws(() => parseShardArgs(['0']), /Usage:/);
  assert.throws(() => parseShardArgs(['0', '6', 'extra']), /Usage:/);
});

test('CI workflow shard matrix matches DEFAULT_GAS_SHARDS and mergeGasSnapshots enforces canonical order and disjointness', async () => {
  const ciText = await readFile(resolve(repoRoot, '.github/workflows/ci.yml'), 'utf8');
  const matrixMatch = ciText.match(/shard:\s*\[([0-9,\s]+)\]/);
  assert.ok(matrixMatch, 'Expected solidity shard matrix in .github/workflows/ci.yml');
  const matrixShards = matrixMatch[1].split(',').map((s) => Number(s.trim()));
  assert.deepEqual(
    matrixShards,
    Array.from({ length: DEFAULT_GAS_SHARDS }, (_, i) => i),
    'DEFAULT_GAS_SHARDS must stay synchronized with .github/workflows/ci.yml solidity matrix',
  );
  assert.match(ciText, /node scripts\/run_sol_shard\.mjs --build-prod --online --out \.build\/out-shard-\$\{\{ matrix\.shard \}\} --cache-path \.build\/cache-shard-\$\{\{ matrix\.shard \}\}/);
  assert.match(ciText, new RegExp(`node scripts/run_sol_shard\\.mjs \\$\\{\\{ matrix\\.shard \\}\\} ${DEFAULT_GAS_SHARDS} --check-gas --skip-prod-build`));
  assert.match(ciText, /node scripts\/run_sol_shard\.mjs --build-prod --online --out \.build\/out --cache-path \.build\/cache/);

  const merged = mergeGasSnapshots([
    'SuiteB:testZ() (gas: 200)\nSuiteA:testb() (gas: 100)\n',
    'SuiteA:testA() (gas: 90)\n',
  ]);
  assert.equal(merged.count, 3);
  assert.equal(
    merged.content,
    'SuiteA:testA() (gas: 90)\nSuiteA:testb() (gas: 100)\nSuiteB:testZ() (gas: 200)\n',
  );
  assert.throws(
    () => mergeGasSnapshots(['SuiteA:testA() (gas: 90)\n', 'SuiteA:testA() (gas: 91)\n']),
    /Duplicate gas snapshot entry across shards/,
  );
});

test('isShardCacheFresh validates Foundry v1.5 artifact objects and invalidates on any shard input change', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-cache-fresh-'));
  try {
    const outDirAbs = join(scratch, '.build', 'out-shard-0');
    await mkdir(join(scratch, 'test'), { recursive: true });
    await mkdir(join(outDirAbs, 'A.t.sol'), { recursive: true });
    await mkdir(join(outDirAbs, 'build-info'), { recursive: true });
    const testPath = join(scratch, 'test', 'A.t.sol');
    const artifactPath = join(outDirAbs, 'A.t.sol', 'ATest.json');
    const buildInfoPath = join(outDirAbs, 'build-info', 'abc.json');
    await writeFile(testPath, 'contract ATest {}\n');
    await writeFile(artifactPath, '{}');
    await writeFile(buildInfoPath, '{"id":"abc"}');

    const content = await readFile(testPath);
    const sha = createHash('sha256').update(content).digest('hex');
    const info = statSync(testPath);
    const mtimeSec = Math.floor(info.mtimeMs / 1000);
    const size = info.size;
    const cache = {
      _format: 'hh-sol-cache-2',
      files: {
        'src/Core.sol': { contentHash: 'src-hash-1' },
        'test/A.t.sol': {
          artifacts: {
            ATest: {
              '0.8.26': {
                default: { path: 'A.t.sol/ATest.json', build_id: 'abc' },
              },
            },
          },
        },
      },
    };
    const prevMeta = {
      version: 3,
      foundryVersion: 'forge 1.5.1-stable',
      prodBuildDigest: 'prod-digest-1',
      foundryConfigHash: 'cfg-1',
      foundryEnv: { FOUNDRY_OFFLINE: 'true' },
      cacheFormat: 'hh-sol-cache-2',
      selected: ['test/A.t.sol'],
      skipped: ['test/B.t.sol'],
      testSupportFiles: ['test/helpers/H.sol', 'test/mocks/M.sol'],
      nonTestHashes: { 'src/Core.sol': 'src-hash-1' },
      testFileDigests: { 'test/A.t.sol': { sha256: sha } },
    };

    assert.equal(allEntryArtifactsPresent(outDirAbs, cache.files['test/A.t.sol']), true);
    assert.deepEqual(
      collectFoundryEnv({ PATH: '/usr/bin', FOUNDRY_PROFILE: 'fast', FOUNDRY_OFFLINE: 'true' }),
      { FOUNDRY_OFFLINE: 'true', FOUNDRY_PROFILE: 'fast' },
    );
    const baseArgs = {
      root: scratch,
      outDirAbs,
      cache,
      prevMeta,
      foundryVersion: 'forge 1.5.1-stable',
      prodBuildDigest: 'prod-digest-1',
      foundryConfigHash: 'cfg-1',
      foundryEnv: { FOUNDRY_OFFLINE: 'true' },
      selected: ['test/A.t.sol'],
      skipped: ['test/B.t.sol'],
      testSupportFiles: ['test/helpers/H.sol', 'test/mocks/M.sol'],
    };
    assert.equal(isShardCacheFresh(baseArgs), true);
    assert.equal(isShardCacheFresh({ ...baseArgs, prevMeta: { ...prevMeta, version: 2 } }), false);
    assert.equal(isShardCacheFresh({ ...baseArgs, foundryVersion: 'forge 1.6.0-stable' }), false);
    assert.equal(isShardCacheFresh({ ...baseArgs, prodBuildDigest: 'prod-digest-2' }), false);
    // Legacy metadata containing mtimeSec/size still validates via SHA-256 even when checkout updates mtimeSec.
    assert.equal(
      isShardCacheFresh({
        ...baseArgs,
        prevMeta: {
          ...prevMeta,
          testFileDigests: { 'test/A.t.sol': { sha256: sha, mtimeSec, size } },
        },
      }),
      true,
    );
    assert.equal(
      isShardCacheFresh({
        ...baseArgs,
        prevMeta: {
          ...prevMeta,
          testFileDigests: { 'test/A.t.sol': { sha256: sha, mtimeSec: mtimeSec - 3600, size } },
        },
      }),
      true,
    );
    assert.equal(
      isShardCacheFresh({
        ...baseArgs,
        prevMeta: {
          ...prevMeta,
          testFileDigests: { 'test/A.t.sol': { sha256: sha, mtimeSec: mtimeSec - 3600 } },
        },
      }),
      true,
    );
    assert.equal(isShardCacheFresh({ ...baseArgs, foundryConfigHash: 'cfg-2' }), false);
    assert.equal(isShardCacheFresh({ ...baseArgs, foundryEnv: { FOUNDRY_OFFLINE: 'true', FOUNDRY_PROFILE: 'fast' } }), false);
    assert.equal(isShardCacheFresh({ ...baseArgs, skipped: ['test/B.t.sol', 'test/C.t.sol'] }), false);
    assert.equal(isShardCacheFresh({ ...baseArgs, testSupportFiles: ['test/helpers/H.sol', 'test/mocks/M.sol', 'test/mocks/M2.sol'] }), false);
    assert.equal(
      isShardCacheFresh({
        ...baseArgs,
        cache: { ...cache, files: { ...cache.files, 'src/Core.sol': { contentHash: 'src-hash-2' } } },
      }),
      false,
    );

    // Same-second, same-byte-length mutation MUST invalidate freshness (no unsound mtime/size fast-skip).
    const sameLenSource = 'contract BTest {}\n';
    assert.equal(Buffer.byteLength(sameLenSource), size);
    await writeFile(testPath, sameLenSource);
    const sameLenStat = statSync(testPath);
    assert.equal(
      isShardCacheFresh({
        ...baseArgs,
        prevMeta: {
          ...prevMeta,
          testFileDigests: {
            'test/A.t.sol': {
              sha256: sha,
              mtimeSec: Math.floor(sameLenStat.mtimeMs / 1000),
              size: sameLenStat.size,
            },
          },
        },
      }),
      false,
    );

    // Modifying the test file length also invalidates freshness.
    await writeFile(testPath, 'contract ATest { uint256 x; }\n');
    assert.equal(isShardCacheFresh(baseArgs), false);

    // Removing the artifact invalidates allEntryArtifactsPresent; empty-artifact re-export files stay valid.
    await rm(artifactPath);
    assert.equal(allEntryArtifactsPresent(outDirAbs, cache.files['test/A.t.sol']), false);
    assert.equal(allEntryArtifactsPresent(outDirAbs, { artifacts: {} }), true);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('hasNonDeterministicTests detects testFuzz and invariant functions while ignoring comments and strings', () => {
  assert.equal(hasNonDeterministicTests('contract A { function testDet() public {} }'), false);
  assert.equal(hasNonDeterministicTests('contract A { // function testFuzzIgnored(uint8 x) public {}\n string constant S = "function invariantFake()"; }'), false);
  assert.equal(hasNonDeterministicTests('contract A { function testFuzzBounds(uint8 x) public {} }'), true);
  assert.equal(hasNonDeterministicTests('contract A { function invariantAccounting() public {} }'), true);
});

test('hasDeterministicTests and hasNonDeterministicTests transitively scan local relative Solidity imports safely', async () => {
  const parent = await mkdtemp(join(tmpdir(), 'ava-sol-imports-test-'));
  try {
    const scratch = join(parent, 'repo');
    const testDir = join(scratch, 'test');
    const helpersDir = join(testDir, 'helpers');
    const outsideFile = join(parent, 'ava-outside-secret.sol');
    await mkdir(helpersDir, { recursive: true });

    // Multi-hop inherited testFuzz* via aliased & named imports.
    const fuzzLeaf = join(helpersDir, 'FuzzLeaf.sol');
    const fuzzMid = join(helpersDir, 'FuzzMid.sol');
    const fuzzConcrete = join(testDir, 'FuzzConcrete.t.sol');
    await writeFile(fuzzLeaf, 'abstract contract FuzzLeaf { function testFuzzInherited(uint256 x) public {} }\n');
    await writeFile(fuzzMid, 'import { /* from "./Ignored.sol" */ FuzzLeaf } from "./FuzzLeaf.sol";\nabstract contract FuzzMid is FuzzLeaf {}\n');
    await writeFile(fuzzConcrete, 'import * as Mid from "./helpers/FuzzMid.sol";\ncontract FuzzConcrete is Mid.FuzzMid {}\n');

    // Inherited deterministic test* and cyclic imports without matching tests.
    const detBase = join(helpersDir, 'DetBase.sol');
    const detConcrete = join(testDir, 'DetConcrete.t.sol');
    await writeFile(detBase, 'abstract contract DetBase { function testInheritedDet() public {} }\n');
    await writeFile(detConcrete, 'import "./helpers/DetBase.sol";\ncontract DetConcrete is DetBase {}\n');

    const cycleA = join(testDir, 'CycleA.t.sol');
    const cycleB = join(testDir, 'CycleB.sol');
    await writeFile(cycleA, 'import "./CycleB.sol";\ncontract CycleA {}\n');
    await writeFile(cycleB, 'import "./CycleA.t.sol";\ncontract CycleB { string constant S = "import \'./helpers/FuzzLeaf.sol\';"; }\n');

    // Commented/string-literal imports must not trigger transitive scanning.
    const fakeImport = join(testDir, 'FakeImport.t.sol');
    await writeFile(
      fakeImport,
      [
        '// import "./helpers/FuzzLeaf.sol";',
        '/* import "./helpers/DetBase.sol"; */',
        'contract FakeImport { string constant S = "import \\"./helpers/FuzzLeaf.sol\\";"; }',
      ].join('\n'),
    );

    // Import escaping root must be ignored when root is supplied.
    await writeFile(outsideFile, 'contract Outside { function testFuzzEscape(uint8 x) public {} function testEscape() public {} }\n');
    const escapeTest = join(testDir, 'Escape.t.sol');
    await writeFile(escapeTest, 'import "../../ava-outside-secret.sol";\ncontract Escape {}\n');

    // Verify shared collectSolidityImportSpecifiers parity and local filter exclusions (package, \, \0, ../).
    const nestedDir = join(testDir, 'nested');
    await mkdir(nestedDir, { recursive: true });
    const parentRelTest = join(nestedDir, 'ParentRel.t.sol');
    const parentRelSrc = [
      'import "@ava-protocol/contracts/src/core/AVAGovernanceKernel.sol";',
      'import "./Sub\\FuzzLeaf.sol";',
      'import "./Nul\0FuzzLeaf.sol";',
      'import { DetBase } from "../helpers/DetBase.sol";',
      'contract ParentRel is DetBase {}',
    ].join('\n');
    await writeFile(parentRelTest, parentRelSrc);
    assert.deepEqual(collectSolidityImportSpecifiers(parentRelSrc), [
      '@ava-protocol/contracts/src/core/AVAGovernanceKernel.sol',
      './Sub\\FuzzLeaf.sol',
      './Nul\0FuzzLeaf.sol',
      '../helpers/DetBase.sol',
    ]);

    const unsafeOnlyTest = join(testDir, 'UnsafeOnly.t.sol');
    await writeFile(
      unsafeOnlyTest,
      [
        'import "helpers/FuzzLeaf.sol";',
        'import "./helpers\\FuzzLeaf.sol";',
        'import "./helpers/FuzzLeaf.sol\0.txt";',
        'contract UnsafeOnly {}',
      ].join('\n'),
    );

    const sourceCache = new Map();
    const fuzzSrc = await readFile(fuzzConcrete, 'utf8');
    assert.equal(hasNonDeterministicTests(fuzzSrc), false);
    assert.equal(hasNonDeterministicTests(fuzzSrc, { filePath: fuzzConcrete, root: scratch, sourceCache }), true);
    assert.equal(hasDeterministicTests(fuzzSrc, { filePath: fuzzConcrete, root: scratch, sourceCache }), false);

    const detSrc = await readFile(detConcrete, 'utf8');
    assert.equal(hasDeterministicTests(detSrc), false);
    assert.equal(hasDeterministicTests(detSrc, { filePath: detConcrete, root: scratch, sourceCache }), true);
    assert.equal(hasNonDeterministicTests(detSrc, { filePath: detConcrete, root: scratch, sourceCache }), false);

    const cycleSrc = await readFile(cycleA, 'utf8');
    assert.equal(hasNonDeterministicTests(cycleSrc, { filePath: cycleA, root: scratch, sourceCache }), false);
    assert.equal(hasDeterministicTests(cycleSrc, { filePath: cycleA, root: scratch, sourceCache }), false);

    const fakeSrc = await readFile(fakeImport, 'utf8');
    assert.equal(hasNonDeterministicTests(fakeSrc, { filePath: fakeImport, root: scratch, sourceCache }), false);
    assert.equal(hasDeterministicTests(fakeSrc, { filePath: fakeImport, root: scratch, sourceCache }), false);

    const escapeSrc = await readFile(escapeTest, 'utf8');
    assert.equal(hasNonDeterministicTests(escapeSrc, { filePath: escapeTest, root: scratch, sourceCache }), false);
    assert.equal(hasDeterministicTests(escapeSrc, { filePath: escapeTest, root: scratch, sourceCache }), false);

    assert.equal(hasDeterministicTests(parentRelSrc, { filePath: parentRelTest, root: scratch, sourceCache }), true);
    assert.equal(hasNonDeterministicTests(parentRelSrc, { filePath: parentRelTest, root: scratch, sourceCache }), false);

    const unsafeOnlySrc = await readFile(unsafeOnlyTest, 'utf8');
    assert.equal(hasNonDeterministicTests(unsafeOnlySrc, { filePath: unsafeOnlyTest, root: scratch, sourceCache }), false);
    assert.equal(hasDeterministicTests(unsafeOnlySrc, { filePath: unsafeOnlyTest, root: scratch, sourceCache }), false);

    // Repo-root `test/...` imports resolve safely within root (including transitive hops and nested suites).
    const repoRelFuzz = join(nestedDir, 'RepoRelFuzz.t.sol');
    const repoRelFuzzSrc = 'import "test/helpers/FuzzMid.sol";\ncontract RepoRelFuzz is FuzzMid {}\n';
    await writeFile(repoRelFuzz, repoRelFuzzSrc);
    assert.equal(hasNonDeterministicTests(repoRelFuzzSrc, { filePath: repoRelFuzz, root: scratch, sourceCache }), true);
    assert.equal(hasNonDeterministicTests(repoRelFuzzSrc, { filePath: repoRelFuzz, sourceCache }), false);

    const repoRelDet = join(nestedDir, 'RepoRelDet.t.sol');
    const repoRelDetSrc = 'import { DetBase } from "test/helpers/DetBase.sol";\ncontract RepoRelDet is DetBase {}\n';
    await writeFile(repoRelDet, repoRelDetSrc);
    assert.equal(hasDeterministicTests(repoRelDetSrc, { filePath: repoRelDet, root: scratch, sourceCache }), true);

    const repoRelBad = join(nestedDir, 'RepoRelBad.t.sol');
    await symlink(outsideFile, join(helpersDir, 'LinkedOutside.sol'));
    const repoRelBadSrc = [
      'import "test/../../ava-outside-secret.sol";',
      'import "test/helpers\\FuzzLeaf.sol";',
      'import "test/helpers/FuzzLeaf.sol\0.sol";',
      'import "test/helpers/LinkedOutside.sol";',
      'contract RepoRelBad {}',
    ].join('\n');
    await writeFile(repoRelBad, repoRelBadSrc);
    assert.equal(hasNonDeterministicTests(repoRelBadSrc, { filePath: repoRelBad, root: scratch, sourceCache }), false);
    assert.equal(hasDeterministicTests(repoRelBadSrc, { filePath: repoRelBad, root: scratch, sourceCache }), false);
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
});

test('buildShardPlan guards empty shards, skips pass-2 when 0 fuzz/invariant files exist, and avoids running deterministic suites twice', () => {
  const emptyPlan = buildShardPlan({
    selected: [],
    skipped: ['test/A.t.sol'],
    shardIndex: 5,
    checkGas: true,
    snapFile: null,
  });
  assert.deepEqual(emptyPlan.commands, []);

  // Shard with 0 non-invariant fuzz/invariant tests skips pass-2 forge test altogether.
  const detOnlyPlan = buildShardPlan({
    selected: ['test/A.t.sol', 'test/B.t.sol'],
    skipped: ['test/C.t.sol'],
    shardIndex: 0,
    checkGas: true,
    snapFile: '/tmp/shard.gas-snapshot',
    nonInvariantFuzzFiles: [],
  });
  assert.equal(detOnlyPlan.commands.length, 1);
  assert.equal(detOnlyPlan.commands[0][0], 'snapshot');
  assert.ok(detOnlyPlan.commands[0].includes('^(testFuzz|invariant)'));
  assert.equal(detOnlyPlan.commands[0].includes('--dynamic-test-linking'), false);

  // Shard with both invariants and a non-invariant fuzz file runs each bucket once.
  const gasPlan = buildShardPlan({
    selected: ['test/A.t.sol', 'test/B.t.sol', 'test/invariant/Inv.t.sol'],
    skipped: ['test/C.t.sol'],
    shardIndex: 1,
    checkGas: true,
    snapFile: '/tmp/shard.gas-snapshot',
    nonInvariantFuzzFiles: ['test/B.t.sol'],
  });
  assert.equal(gasPlan.commands.length, 3);
  assert.equal(gasPlan.commands[0][0], 'test');
  assert.ok(gasPlan.commands[0].includes('test/invariant/Inv.t.sol'));
  assert.equal(gasPlan.commands[1][0], 'snapshot');
  assert.ok(gasPlan.commands[1].includes('--no-match-test'));
  assert.ok(gasPlan.commands[1].includes('^(testFuzz|invariant)'));
  assert.ok(gasPlan.commands[1].includes('{test/A.t.sol,test/B.t.sol}'));
  assert.equal(gasPlan.commands[2][0], 'test');
  assert.ok(gasPlan.commands[2].includes('--match-test'));
  assert.ok(gasPlan.commands[2].includes('^(testFuzz|invariant)'));
  assert.ok(gasPlan.commands[2].includes('test/B.t.sol'));
  assert.ok(!gasPlan.commands[2].includes('test/A.t.sol'));

  // Fuzz-only non-invariant shards skip the 0-test forge snapshot pass.
  const fuzzOnlyPlan = buildShardPlan({
    selected: ['test/FuzzOnly.t.sol'],
    skipped: ['test/A.t.sol'],
    shardIndex: 2,
    checkGas: true,
    snapFile: null,
    nonInvariantFuzzFiles: ['test/FuzzOnly.t.sol'],
    nonInvariantHasDeterministic: false,
  });
  assert.equal(fuzzOnlyPlan.commands.length, 1);
  assert.equal(fuzzOnlyPlan.commands[0][0], 'test');
  assert.ok(fuzzOnlyPlan.commands[0].includes('--match-test'));
  assert.ok(fuzzOnlyPlan.commands[0].includes('^(testFuzz|invariant)'));
  assert.ok(fuzzOnlyPlan.commands[0].includes('test/FuzzOnly.t.sol'));

  // gasSnapshotOnly mode (used by npm run test:sol:gas / gas:snapshot) runs only deterministic snapshot pass.
  const snapOnlyPlan = buildShardPlan({
    selected: ['test/A.t.sol', 'test/B.t.sol', 'test/invariant/Inv.t.sol'],
    skipped: ['test/C.t.sol'],
    shardIndex: 1,
    checkGas: true,
    snapFile: '/tmp/shard.gas-snapshot',
    nonInvariantFuzzFiles: ['test/B.t.sol'],
    nonInvariantHasDeterministic: true,
    gasSnapshotOnly: true,
  });
  assert.equal(snapOnlyPlan.commands.length, 1);
  assert.equal(snapOnlyPlan.commands[0][0], 'snapshot');
  assert.ok(snapOnlyPlan.commands[0].includes('{test/A.t.sol,test/B.t.sol}'));
  assert.ok(snapOnlyPlan.commands[0].includes('--skip'));
  assert.ok(snapOnlyPlan.commands[0].includes('test/C.t.sol'));

  // Non-invariant files with neither deterministic nor fuzz tests emit no forge passes.
  const emptyNonInvPlan = buildShardPlan({
    selected: ['test/Empty.t.sol'],
    skipped: [],
    shardIndex: 3,
    checkGas: true,
    snapFile: null,
    nonInvariantFuzzFiles: [],
    nonInvariantHasDeterministic: false,
  });
  assert.deepEqual(emptyNonInvPlan.commands, []);

  // Custom threads option overrides default --threads 0 without altering legacy behavior.
  const defaultThreadIdx = detOnlyPlan.commands[0].indexOf('--threads');
  assert.equal(detOnlyPlan.commands[0][defaultThreadIdx + 1], '0');
  const tunedPlan = buildShardPlan({
    selected: ['test/A.t.sol'],
    skipped: ['test/B.t.sol'],
    shardIndex: 0,
    checkGas: false,
    snapFile: null,
    threads: 4,
  });
  const tunedThreadIdx = tunedPlan.commands[0].indexOf('--threads');
  assert.equal(tunedPlan.commands[0][tunedThreadIdx + 1], '4');
});

test('assignShard applies 2-pass LPT to spread invariant suites evenly across 6 shards', async () => {
  const synthetic = [
    ...Array.from({ length: 12 }, (_, i) => ({
      file: `test/invariant/Inv${String(i).padStart(2, '0')}.t.sol`,
      size: 1000 + (i % 3) * 100,
    })),
    ...Array.from({ length: 6 }, (_, i) => ({
      file: `test/Huge${i}.t.sol`,
      size: 20_000,
    })),
    ...Array.from({ length: 18 }, (_, i) => ({
      file: `test/Regular${i}.t.sol`,
      size: 500 + i * 50,
    })),
  ];
  const reversed = [...synthetic].reverse();
  const invCounts = [];
  for (let i = 0; i < 6; i++) {
    const a = assignShard(synthetic, i, 6);
    const b = assignShard(reversed, i, 6);
    assert.deepEqual(a, b, '2-pass LPT must be independent of input ordering');
    invCounts.push(a.selected.filter((f) => f.startsWith('test/invariant/')).length);
  }
  assert.deepEqual(invCounts, [2, 2, 2, 2, 2, 2]);

  // Verify the repository's actual test/invariant/*.t.sol suites spread across all 6 shards without overloading the largest suite.
  const repoFiles = await discoverSolidityTests(repoRoot);
  const sizeByFile = new Map(repoFiles.map((item) => [item.file, item.size]));
  const totalInvs = repoFiles.filter((item) => item.file.startsWith('test/invariant/')).length;
  const maxInvSize = Math.max(...repoFiles.filter((item) => item.file.startsWith('test/invariant/')).map((item) => item.size));
  const repoInvCounts = [];
  const repoInvBytes = [];
  for (let i = 0; i < 6; i++) {
    const invs = assignShard(repoFiles, i, 6).selected.filter((f) => f.startsWith('test/invariant/'));
    repoInvCounts.push(invs.length);
    repoInvBytes.push(invs.reduce((acc, f) => acc + sizeByFile.get(f), 0));
  }
  assert.equal(repoInvCounts.reduce((acc, n) => acc + n, 0), totalInvs);
  assert.ok(Math.min(...repoInvCounts) >= 1, `Expected every shard to receive at least 1 invariant suite: ${repoInvCounts.join(',')}`);
  const maxInvShardIdx = repoInvBytes.indexOf(Math.max(...repoInvBytes));
  if (maxInvSize === repoInvBytes[maxInvShardIdx]) {
    assert.equal(repoInvCounts[maxInvShardIdx], 1, 'Largest invariant suite must not be paired with another when it already dominates invBytes');
  }
});

function makeCacheEntry(contractName, relArtifactPath, buildId, contentHash) {
  return {
    lastModificationDate: 1,
    contentHash,
    interfaceReprHash: null,
    sourceName: contractName,
    imports: [],
    versionRequirement: '^0.8.26',
    artifacts: {
      [contractName]: {
        '0.8.26': {
          default: { path: relArtifactPath, build_id: buildId },
        },
      },
    },
    seenByCompiler: true,
  };
}

function makeFoundryCache({ outDir, files, builds, format = '', profileRuns = 200 }) {
  return {
    _format: format,
    paths: {
      artifacts: outDir,
      build_infos: `${outDir}/build-info`,
      sources: 'src',
      tests: 'test',
      scripts: 'script',
      libraries: [],
    },
    files,
    builds,
    profiles: { default: { solc: { optimizer: { enabled: true, runs: profileRuns } } } },
    preprocessed: false,
    mocks: [],
  };
}

async function writeCacheArtifact(outDirAbs, relArtifactPath, buildId, content) {
  const artAbs = resolve(outDirAbs, relArtifactPath);
  await mkdir(dirname(artAbs), { recursive: true });
  await writeFile(artAbs, content);
  const bidAbs = resolve(outDirAbs, 'build-info', `${buildId}.json`);
  await mkdir(dirname(bidAbs), { recursive: true });
  await writeFile(bidAbs, JSON.stringify({ id: buildId }));
}

test('collectArtifactRefs and mergeShardProductionCache enforce non-test filtering, profile checks, and path safety', () => {
  const prodCache = makeFoundryCache({
    outDir: '.build/sol-prod-out',
    files: {
      'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core-v2', 'core-v2'),
      'script/Deploy.sol': makeCacheEntry('Deploy', 'Deploy.sol/Deploy.json', 'bid-deploy', 'deploy-v1'),
      // Foundry 1.5.1 still includes test/helpers/* under --skip test; must never leak into shards.
      'test/helpers/Helper.sol': makeCacheEntry('Helper', 'Helper.sol/Helper.json', 'bid-prod-helper', 'helper-prod'),
    },
    builds: ['bid-core-v2', 'bid-deploy', 'bid-prod-helper'],
  });
  const shardCache = makeFoundryCache({
    outDir: '.build/out-shard-0',
    files: {
      'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core-v1', 'core-v1'),
      'src/Deleted.sol': makeCacheEntry('Deleted', 'nested/Deleted.sol/Deleted.json', 'bid-deleted', 'deleted-v1'),
      'test/helpers/Helper.sol': makeCacheEntry('Helper', 'Helper.sol/Helper.json', 'bid-shard-helper', 'helper-shard'),
      'test/Suite.t.sol': makeCacheEntry('SuiteTest', 'Suite.t.sol/SuiteTest.json', 'bid-suite', 'suite-v1'),
    },
    builds: ['bid-core-v1', 'bid-deleted', 'bid-shard-helper', 'bid-suite', 'bid-orphan'],
  });

  const merged = mergeShardProductionCache({ prodCache, shardCache, targetOutDir: '.build/out-shard-0' });
  assert.equal(merged.fastSkipEligible, false);
  assert.deepEqual([...merged.prodRefs.artifactPaths].sort(), ['Core.sol/Core.json', 'Deploy.sol/Deploy.json']);
  assert.deepEqual([...merged.prodRefs.buildIds].sort(), ['bid-core-v2', 'bid-deploy']);
  assert.deepEqual([...merged.changedRefs.artifactPaths].sort(), ['Core.sol/Core.json', 'Deploy.sol/Deploy.json']);
  assert.equal(merged.mergedCache.files['test/helpers/Helper.sol'].contentHash, 'helper-shard');
  assert.equal(merged.mergedCache.files['test/Suite.t.sol'].contentHash, 'suite-v1');
  assert.equal('src/Deleted.sol' in merged.mergedCache.files, false);
  assert.deepEqual(merged.staleArtifacts, ['nested/Deleted.sol/Deleted.json']);
  assert.deepEqual(merged.staleBuildIds, ['bid-core-v1', 'bid-deleted', 'bid-orphan']);
  assert.deepEqual(merged.mergedCache.builds, ['bid-core-v2', 'bid-deploy', 'bid-shard-helper', 'bid-suite']);
  assert.equal(merged.mergedCache.paths.artifacts, '.build/out-shard-0');
  assert.equal(merged.mergedCache.paths.build_infos, '.build/out-shard-0/build-info');

  // Profile mismatch drops kept test entries and marks old test artifacts stale.
  const mismatchedProd = makeFoundryCache({
    outDir: '.build/sol-prod-out',
    files: { 'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core-v2', 'core-v2') },
    builds: ['bid-core-v2'],
    profileRuns: 999,
  });
  const dropped = mergeShardProductionCache({ prodCache: mismatchedProd, shardCache, targetOutDir: '.build/out-shard-0' });
  assert.deepEqual(dropped.keptTest, {});
  assert.equal('test/Suite.t.sol' in dropped.mergedCache.files, false);
  assert.ok(dropped.staleArtifacts.includes('Suite.t.sol/SuiteTest.json'));
  assert.ok(dropped.staleArtifacts.includes('Helper.sol/Helper.json'));

  // Non-profile metadata drift (preprocessed / mocks) must drop kept tests and extra non-test entries.
  const extraShardCache = makeFoundryCache({
    outDir: '.build/out-shard-0',
    files: {
      'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core-v1', 'core-v1'),
      'src/core/Extra.sol': makeCacheEntry('Extra', 'Extra.sol/Extra.json', 'bid-extra', 'extra-v1'),
      'test/Suite.t.sol': {
        ...makeCacheEntry('SuiteTest', 'Suite.t.sol/SuiteTest.json', 'bid-suite', 'suite-v1'),
        imports: ['src/core/Extra.sol'],
      },
    },
    builds: ['bid-core-v1', 'bid-extra', 'bid-suite'],
  });
  for (const patch of [{ preprocessed: true }, { mocks: ['MockA'] }]) {
    const metaDriftProd = {
      ...makeFoundryCache({
        outDir: '.build/sol-prod-out',
        files: { 'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core-v1', 'core-v1') },
        builds: ['bid-core-v1'],
      }),
      ...patch,
    };
    const metaDropped = mergeShardProductionCache({
      prodCache: metaDriftProd,
      shardCache: extraShardCache,
      targetOutDir: '.build/out-shard-0',
      retainedExtraNonTestKeys: new Set(['src/core/Extra.sol']),
    });
    assert.deepEqual(metaDropped.keptTest, {});
    assert.deepEqual(metaDropped.keptExtraNonTest, {});
    assert.equal('test/Suite.t.sol' in metaDropped.mergedCache.files, false);
    assert.equal('src/core/Extra.sol' in metaDropped.mergedCache.files, false);
    assert.ok(metaDropped.staleArtifacts.includes('Suite.t.sol/SuiteTest.json'));
    assert.ok(metaDropped.staleArtifacts.includes('Extra.sol/Extra.json'));
    assert.ok(metaDropped.staleBuildIds.includes('bid-suite'));
    assert.ok(metaDropped.staleBuildIds.includes('bid-extra'));
  }

  // Traversal paths and unsafe build_ids fail closed.
  for (const badPath of ['../escape.json', '/abs/escape.json', 'dir\\escape.json', 'dir/a\0b.json', 'dir//a.json', 'dir/./a.json']) {
    assert.throws(
      () => collectArtifactRefs({ 'src/Bad.sol': makeCacheEntry('Bad', badPath, 'bid-ok', 'h') }),
      /Unsafe artifact path/,
    );
  }
  assert.throws(
    () => collectArtifactRefs({ 'src/Bad.sol': makeCacheEntry('Bad', 'Bad.sol/Bad.json', '../evil', 'h') }),
    /Unsafe build_id/,
  );
  assert.throws(
    () => mergeShardProductionCache({
      prodCache,
      shardCache: makeFoundryCache({
        outDir: '.build/out-shard-0',
        files: { 'test/Bad.t.sol': makeCacheEntry('Bad', '../../secret.json', 'bid-bad', 'h') },
        builds: ['bid-bad'],
      }),
      targetOutDir: '.build/out-shard-0',
    }),
    /Unsafe artifact path/,
  );
});

async function seedProdProject(scratch, { srcFiles = { 'src/Core.sol': 'contract Core {}\n' }, scriptFiles = {} } = {}) {
  const toml = '[profile.default]\nsolc_version = "0.8.26"\n';
  await writeFile(resolve(scratch, 'foundry.toml'), toml);
  for (const [rel, body] of Object.entries(srcFiles)) {
    const abs = resolve(scratch, rel);
    await mkdir(dirname(abs), { recursive: true });
    await writeFile(abs, body);
  }
  for (const [rel, body] of Object.entries(scriptFiles)) {
    const abs = resolve(scratch, rel);
    await mkdir(dirname(abs), { recursive: true });
    await writeFile(abs, body);
  }
}

function makeProdMeta(scratch, cache, { foundryVersion = 'forge-test-1.5.1', includeScripts = true } = {}) {
  const outDirAbs = resolve(scratch, cache.paths.artifacts);
  const srcDigests = collectSolDigestsSync(scratch, 'src');
  const scriptDigests = includeScripts ? collectSolDigestsSync(scratch, 'script') : null;
  const collectMeta = (digests) => {
    const hashes = {};
    const artifacts = {};
    const artifactDigests = {};
    for (const rel of Object.keys(digests)) {
      const entry = cache.files[rel];
      hashes[rel] = entry?.contentHash ?? null;
      artifacts[rel] = entry?.artifacts ?? null;
      if (entry) {
        const refs = collectArtifactRefs({ [rel]: entry });
        for (const relArt of refs.artifactPaths) {
          artifactDigests[relArt] = createHash('sha256').update(readFileSync(resolve(outDirAbs, relArt))).digest('hex');
        }
      }
    }
    return { hashes, artifacts, artifactDigests };
  };
  const srcMeta = collectMeta(srcDigests);
  const scriptMeta = includeScripts ? collectMeta(scriptDigests) : null;
  return {
    version: 2,
    foundryVersion,
    foundryConfigHash: createHash('sha256').update(readFileSync(resolve(scratch, 'foundry.toml'))).digest('hex'),
    foundryEnv: collectFoundryEnv(process.env),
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
}

test('syncShardProductionBuilds syncs, GCs, fast-skips, bootstraps verified caches, wipes corrupt/unverified caches, and fails closed', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-sync-test-'));
  try {
    const foundryVersion = 'forge-test-1.5.1';
    const prodOutDir = '.build/sol-prod-out';
    const prodCacheDir = '.build/sol-prod-cache';
    const shardOutDir = '.build/out-shard-0';
    const shardCacheDir = '.build/cache-shard-0';
    const target = { outDir: shardOutDir, cacheDir: shardCacheDir };

    await seedProdProject(scratch, { srcFiles: { 'src/Core.sol': 'contract Core { uint256 x = 1; }\n' } });

    // 1. Seed initial shard with UNVERIFIED (poisoned/no prod.json) src/Core.sol, src/Deleted.sol, test/helpers/Helper.sol, test/Suite.t.sol.
    await writeCacheArtifact(resolve(scratch, shardOutDir), 'Core.sol/Core.json', 'bid-core-v1', '{"v":"poisoned"}');
    await writeCacheArtifact(resolve(scratch, shardOutDir), 'nested/Deleted.sol/Deleted.json', 'bid-del', '{"del":true}');
    await writeCacheArtifact(resolve(scratch, shardOutDir), 'Helper.sol/Helper.json', 'bid-shard-helper', '{"helper":"shard"}');
    await writeCacheArtifact(resolve(scratch, shardOutDir), 'Suite.t.sol/SuiteTest.json', 'bid-suite', '{"suite":true}');
    await mkdir(resolve(scratch, shardCacheDir), { recursive: true });
    await writeFile(
      resolve(scratch, shardCacheDir, 'solidity-files-cache.json'),
      JSON.stringify(makeFoundryCache({
        outDir: shardOutDir,
        files: {
          'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core-v1', 'core-v1'),
          'src/Deleted.sol': makeCacheEntry('Deleted', 'nested/Deleted.sol/Deleted.json', 'bid-del', 'del-v1'),
          'test/helpers/Helper.sol': makeCacheEntry('Helper', 'Helper.sol/Helper.json', 'bid-shard-helper', 'helper-shard'),
          'test/Suite.t.sol': makeCacheEntry('SuiteTest', 'Suite.t.sol/SuiteTest.json', 'bid-suite', 'suite-v1'),
        },
        builds: ['bid-core-v1', 'bid-del', 'bid-shard-helper', 'bid-suite'],
      })),
    );

    // 2. First call MUST refuse unverified bootstrap from shard-0, build canonical src cleanly, overwrite poisoned shard
    //    artifacts, drop unverified test artifacts, and write solidity-files-cache.prod.json to both prod and shard caches.
    const buildInvocations = [];
    const synced1 = await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async (root, args) => {
        buildInvocations.push(args);
        assert.ok(args.includes('src'), `expected atomic src build, got ${args.join(' ')}`);
        // Unverified shard must NOT have been bootstrapped into prod cache.
        await assert.rejects(() => stat(resolve(root, prodCacheDir, 'solidity-files-cache.json')));
        await writeCacheArtifact(resolve(root, prodOutDir), 'Core.sol/Core.json', 'bid-core-v2', '{"v":2}');
        await writeFile(
          resolve(root, prodCacheDir, 'solidity-files-cache.json'),
          JSON.stringify(makeFoundryCache({
            outDir: prodOutDir,
            files: {
              'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core-v2', 'core-v2'),
            },
            builds: ['bid-core-v2'],
          })),
        );
      },
    });
    assert.equal(buildInvocations.length, 1);
    assert.deepEqual([...synced1], [shardCacheDir]);
    assert.equal(await readFile(resolve(scratch, shardOutDir, 'Core.sol/Core.json'), 'utf8'), '{"v":2}');
    // Unverified shard's stale src/test artifacts, empty parent dirs, and build-infos are garbage-collected.
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'nested/Deleted.sol/Deleted.json')));
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'nested')));
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'Suite.t.sol/SuiteTest.json')));
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'Helper.sol/Helper.json')));
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'build-info/bid-del.json')));
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'build-info/bid-core-v1.json')));
    assert.ok(JSON.parse(await readFile(resolve(scratch, shardCacheDir, 'solidity-files-cache.prod.json'), 'utf8')).version === 2);

    // 3. Second call with unchanged prod cache fast-skips with 0 forge calls and without touching shard cache mtime.
    const shardCachePath = resolve(scratch, shardCacheDir, 'solidity-files-cache.json');
    const oldTime = new Date(1_700_000_000_000);
    utimesSync(shardCachePath, oldTime, oldTime);
    let secondBuildCalls = 0;
    const synced2 = await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => { secondBuildCalls += 1; },
    });
    assert.equal(secondBuildCalls, 0);
    assert.deepEqual([...synced2], [shardCacheDir]);
    assert.equal((await stat(shardCachePath)).mtimeMs, oldTime.getTime());

    // 4. Corrupt prod cache is wiped and recovered via verified bootstrap from shard-0 (0 forge calls!).
    await writeFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.json'), '{not-json');
    await writeFile(resolve(scratch, prodOutDir, 'stale.txt'), 'remove-me');
    let recoverBuildCalls = 0;
    await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => { recoverBuildCalls += 1; },
    });
    assert.equal(recoverBuildCalls, 0, 'verified shard-0 should bootstrap corrupt prod cache without rebuilding');
    await assert.rejects(() => stat(resolve(scratch, prodOutDir, 'stale.txt')));

    // 5. Missing non-test artifact in shard triggers repair copy instead of fast-skip.
    await rm(resolve(scratch, shardOutDir, 'Core.sol/Core.json'));
    await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => {},
    });
    assert.equal(await readFile(resolve(scratch, shardOutDir, 'Core.sol/Core.json'), 'utf8'), '{"v":2}');

    // 6. Missing production artifact triggers fail-closed rebuild error when build produces nothing.
    await rm(resolve(scratch, prodOutDir, 'Core.sol/Core.json'));
    await rm(resolve(scratch, shardCacheDir, 'solidity-files-cache.prod.json'));
    await assert.rejects(
      () => syncShardProductionBuilds(scratch, [target], {
        prodOutDir,
        prodCacheDir,
        foundryVersion,
        runProdBuild: async () => {},
      }),
      /Production Foundry cache missing after src build/,
    );
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('bootstrapProdCacheFromShards only accepts verified prod metadata, refuses unverified caches, and prefers fresh src+script', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-bootstrap-clean-'));
  try {
    const foundryVersion = 'forge-test-1.5.1';
    const prodOutDir = '.build/sol-prod-out';
    const prodCacheDir = '.build/sol-prod-cache';
    const unverifiedShard = { outDir: '.build/out-shard-4', cacheDir: '.build/cache-shard-4' };
    const verifiedShard = { outDir: '.build/out-shard-0', cacheDir: '.build/cache-shard-0' };

    await seedProdProject(scratch, {
      srcFiles: { 'src/Core.sol': 'contract Core {}\n' },
      scriptFiles: { 'script/Deploy.s.sol': 'contract Deploy {}\n' },
    });

    // 1. Seed unverified shard (no prod.json, listed first) and verified shard (with fresh prod.json, listed second).
    await writeCacheArtifact(resolve(scratch, unverifiedShard.outDir), 'Core.sol/Core.json', 'bid-unverified', '{"core":"unverified"}');
    await writeCacheArtifact(resolve(scratch, unverifiedShard.outDir), 'Deploy.s.sol/Deploy.json', 'bid-dep-u', '{"dep":"u"}');
    await mkdir(resolve(scratch, unverifiedShard.cacheDir), { recursive: true });
    await writeFile(
      resolve(scratch, unverifiedShard.cacheDir, 'solidity-files-cache.json'),
      JSON.stringify(makeFoundryCache({
        outDir: unverifiedShard.outDir,
        files: {
          'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-unverified', 'core-u'),
          'script/Deploy.s.sol': makeCacheEntry('Deploy', 'Deploy.s.sol/Deploy.json', 'bid-dep-u', 'dep-u'),
        },
        builds: ['bid-dep-u', 'bid-unverified'],
      })),
    );

    const verifiedCache = makeFoundryCache({
      outDir: verifiedShard.outDir,
      files: {
        'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-clean', 'core-clean'),
        'script/Deploy.s.sol': makeCacheEntry('Deploy', 'Deploy.s.sol/Deploy.json', 'bid-dep', 'dep-clean'),
        'test/Suite.t.sol': makeCacheEntry('Suite', 'Suite.t.sol/Suite.json', 'bid-test', 'test-v1'),
      },
      builds: ['bid-clean', 'bid-dep', 'bid-test'],
    });
    await writeCacheArtifact(resolve(scratch, verifiedShard.outDir), 'Core.sol/Core.json', 'bid-clean', '{"core":"clean"}');
    await writeCacheArtifact(resolve(scratch, verifiedShard.outDir), 'Deploy.s.sol/Deploy.json', 'bid-dep', '{"dep":"clean"}');
    await writeCacheArtifact(resolve(scratch, verifiedShard.outDir), 'Suite.t.sol/Suite.json', 'bid-test', '{"test":true}');
    await mkdir(resolve(scratch, verifiedShard.cacheDir), { recursive: true });
    await writeFile(resolve(scratch, verifiedShard.cacheDir, 'solidity-files-cache.json'), JSON.stringify(verifiedCache));
    await writeFile(
      resolve(scratch, verifiedShard.cacheDir, 'solidity-files-cache.prod.json'),
      JSON.stringify(makeProdMeta(scratch, verifiedCache, { foundryVersion })),
    );

    // Corrupt prod cache recovers cleanly via verifiedShard with 0 forge calls and copies only src+script (no test/).
    await mkdir(resolve(scratch, prodCacheDir), { recursive: true });
    await mkdir(resolve(scratch, prodOutDir), { recursive: true });
    await writeFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.json'), '{corrupt');
    await writeFile(resolve(scratch, prodOutDir, 'stale.txt'), 'stale');
    let forgeCalls = 0;
    await syncShardProductionBuilds(scratch, [unverifiedShard, verifiedShard], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => { forgeCalls += 1; },
    });
    assert.equal(forgeCalls, 0);
    await assert.rejects(() => stat(resolve(scratch, prodOutDir, 'stale.txt')));
    const recoveredCache = JSON.parse(await readFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.deepEqual(Object.keys(recoveredCache.files).sort(), ['script/Deploy.s.sol', 'src/Core.sol']);
    assert.equal(await readFile(resolve(scratch, prodOutDir, 'Core.sol/Core.json'), 'utf8'), '{"core":"clean"}');
    // Unverified shard also gets overwritten with verified canonical artifacts!
    assert.equal(await readFile(resolve(scratch, unverifiedShard.outDir, 'Core.sol/Core.json'), 'utf8'), '{"core":"clean"}');

    // 2. When only an unverified shard exists (after removing verifiedShard), bootstrap MUST refuse and rebuild from scratch.
    await rm(resolve(scratch, prodOutDir), { recursive: true, force: true });
    await rm(resolve(scratch, prodCacheDir), { recursive: true, force: true });
    await rm(resolve(scratch, unverifiedShard.cacheDir, 'solidity-files-cache.prod.json'));
    const rebuiltArgs = [];
    await syncShardProductionBuilds(scratch, [unverifiedShard], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async (root, args) => {
        rebuiltArgs.push(args);
        if (args.includes('src')) {
          await writeCacheArtifact(resolve(root, prodOutDir), 'Core.sol/Core.json', 'bid-fresh', '{"core":"fresh"}');
          await writeFile(
            resolve(root, prodCacheDir, 'solidity-files-cache.json'),
            JSON.stringify(makeFoundryCache({
              outDir: prodOutDir,
              files: { 'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-fresh', 'core-fresh') },
              builds: ['bid-fresh'],
            })),
          );
        } else if (args.includes('script')) {
          const cur = JSON.parse(await readFile(resolve(root, prodCacheDir, 'solidity-files-cache.json'), 'utf8'));
          await writeCacheArtifact(resolve(root, prodOutDir), 'Deploy.s.sol/Deploy.json', 'bid-dep-fresh', '{"dep":"fresh"}');
          cur.files['script/Deploy.s.sol'] = makeCacheEntry('Deploy', 'Deploy.s.sol/Deploy.json', 'bid-dep-fresh', 'dep-fresh');
          cur.builds = ['bid-dep-fresh', 'bid-fresh'];
          await writeFile(resolve(root, prodCacheDir, 'solidity-files-cache.json'), JSON.stringify(cur));
        }
      },
    });
    assert.equal(rebuiltArgs.length, 2);
    assert.ok(rebuiltArgs[0].includes('src'));
    assert.ok(rebuiltArgs[1].includes('script'));
    assert.equal(await readFile(resolve(scratch, prodOutDir, 'Core.sol/Core.json'), 'utf8'), '{"core":"fresh"}');
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('syncShardProductionBuilds retains digest-verified extra non-test libraries and drops them when edited or deleted', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-extra-nontest-'));
  try {
    const foundryVersion = 'forge-test-1.5.1';
    const prodOutDir = '.build/sol-prod-out';
    const prodCacheDir = '.build/sol-prod-cache';
    const shardOutDir = '.build/out-shard-3';
    const shardCacheDir = '.build/cache-shard-3';
    const target = { outDir: shardOutDir, cacheDir: shardCacheDir };

    await seedProdProject(scratch, { srcFiles: { 'src/Core.sol': 'contract Core {}\n' } });
    const extraSrcPath = resolve(scratch, 'extra/ExtraLib.sol');
    await mkdir(dirname(extraSrcPath), { recursive: true });
    const extraContent = 'library ExtraLib {}\n';
    await writeFile(extraSrcPath, extraContent);
    const extraSha = createHash('sha256').update(extraContent).digest('hex');

    const prodCache = makeFoundryCache({
      outDir: prodOutDir,
      files: { 'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core', 'core-v1') },
      builds: ['bid-core'],
    });
    await writeCacheArtifact(resolve(scratch, prodOutDir), 'Core.sol/Core.json', 'bid-core', '{"core":true}');
    const prodMeta = makeProdMeta(scratch, prodCache, { foundryVersion });
    await mkdir(resolve(scratch, prodCacheDir), { recursive: true });
    await writeFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.json'), JSON.stringify(prodCache));
    await writeFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.prod.json'), JSON.stringify(prodMeta));

    await writeCacheArtifact(resolve(scratch, shardOutDir), 'Core.sol/Core.json', 'bid-core', '{"core":true}');
    await writeCacheArtifact(resolve(scratch, shardOutDir), 'ExtraLib.sol/ExtraLib.json', 'bid-extra', '{"extra":true}');
    await writeCacheArtifact(resolve(scratch, shardOutDir), 'ExtraTest.t.sol/ExtraTest.json', 'bid-test', '{"test":true}');
    await mkdir(resolve(scratch, shardCacheDir), { recursive: true });
    const testEntry = {
      ...makeCacheEntry('ExtraTest', 'ExtraTest.t.sol/ExtraTest.json', 'bid-test', 'test-v1'),
      imports: ['extra/ExtraLib.sol'],
    };
    const shardCachePath = resolve(scratch, shardCacheDir, 'solidity-files-cache.json');
    await writeFile(
      shardCachePath,
      JSON.stringify(makeFoundryCache({
        outDir: shardOutDir,
        files: {
          'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core', 'core-v1'),
          'extra/ExtraLib.sol': makeCacheEntry('ExtraLib', 'ExtraLib.sol/ExtraLib.json', 'bid-extra', 'extra-v1'),
          'test/ExtraTest.t.sol': testEntry,
        },
        builds: ['bid-core', 'bid-extra', 'bid-test'],
      })),
    );
    await writeFile(resolve(scratch, shardCacheDir, 'solidity-files-cache.prod.json'), JSON.stringify(prodMeta));
    await writeFile(
      resolve(scratch, shardCacheDir, 'solidity-files-cache.shard.json'),
      JSON.stringify({
        version: 3,
        extraNonTestDigests: { 'extra/ExtraLib.sol': { sha256: extraSha } },
      }),
    );

    // Warm sync fast-skips and keeps extra/ExtraLib.sol + its artifact intact.
    const oldTime = new Date(1_700_000_000_000);
    utimesSync(shardCachePath, oldTime, oldTime);
    await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => {},
    });
    assert.equal((await stat(shardCachePath)).mtimeMs, oldTime.getTime());
    assert.equal(await readFile(resolve(scratch, shardOutDir, 'ExtraLib.sol/ExtraLib.json'), 'utf8'), '{"extra":true}');

    // Editing extra/ExtraLib.sol invalidates retention and GCs the stale artifact so shard recompiles cleanly.
    await writeFile(extraSrcPath, 'library ExtraLib { uint256 constant X = 1; }\n');
    await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => {},
    });
    const updatedShardCache = JSON.parse(await readFile(shardCachePath, 'utf8'));
    assert.equal('extra/ExtraLib.sol' in updatedShardCache.files, false);
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'ExtraLib.sol/ExtraLib.json')));
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'build-info/bid-extra.json')));
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('syncShardProductionBuilds falls back to verified .build/out and .build/cache when shard caches are missing', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-bootstrap-default-'));
  try {
    const foundryVersion = 'forge-test-1.5.1';
    const prodOutDir = '.build/sol-prod-out';
    const prodCacheDir = '.build/sol-prod-cache';
    const defaultOutDir = '.build/out';
    const defaultCacheDir = '.build/cache';
    const target = { outDir: '.build/out-shard-0', cacheDir: '.build/cache-shard-0' };

    await seedProdProject(scratch, { srcFiles: { 'src/Core.sol': 'contract Core {}\n' } });
    const defaultCache = makeFoundryCache({
      outDir: defaultOutDir,
      files: {
        'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-default', 'core-default'),
        'test/Suite.t.sol': makeCacheEntry('SuiteTest', 'Suite.t.sol/SuiteTest.json', 'bid-test', 'test-default'),
      },
      builds: ['bid-default', 'bid-test'],
    });
    await writeCacheArtifact(resolve(scratch, defaultOutDir), 'Core.sol/Core.json', 'bid-default', '{"core":"default"}');
    await mkdir(resolve(scratch, defaultCacheDir), { recursive: true });
    await writeFile(resolve(scratch, defaultCacheDir, 'solidity-files-cache.json'), JSON.stringify(defaultCache));
    await writeFile(
      resolve(scratch, defaultCacheDir, 'solidity-files-cache.prod.json'),
      JSON.stringify(makeProdMeta(scratch, defaultCache, { foundryVersion })),
    );

    let forgeCalls = 0;
    await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => { forgeCalls += 1; },
    });
    assert.equal(forgeCalls, 0, 'verified .build/cache should bootstrap without invoking forge');
    const bootCache = JSON.parse(await readFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.deepEqual(Object.keys(bootCache.files), ['src/Core.sol']);
    assert.equal(await readFile(resolve(scratch, prodOutDir, 'Core.sol/Core.json'), 'utf8'), '{"core":"default"}');
    assert.equal(await readFile(resolve(scratch, target.outDir, 'Core.sol/Core.json'), 'utf8'), '{"core":"default"}');

    // Calling with prodOutDir === .build/out and a distinct missing prod cache skips self-bootstrap and fails closed if build produces nothing.
    const selfScratch = await mkdtemp(join(tmpdir(), 'ava-sol-bootstrap-self-'));
    try {
      await seedProdProject(selfScratch, { srcFiles: { 'src/Core.sol': 'contract Core {}\n' } });
      const selfCache = makeFoundryCache({
        outDir: defaultOutDir,
        files: {
          'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-self', 'core-self'),
        },
        builds: ['bid-self'],
      });
      await writeCacheArtifact(resolve(selfScratch, defaultOutDir), 'Core.sol/Core.json', 'bid-self', '{"core":"self"}');
      await mkdir(resolve(selfScratch, defaultCacheDir), { recursive: true });
      await writeFile(resolve(selfScratch, defaultCacheDir, 'solidity-files-cache.json'), JSON.stringify(selfCache));
      await writeFile(
        resolve(selfScratch, defaultCacheDir, 'solidity-files-cache.prod.json'),
        JSON.stringify(makeProdMeta(selfScratch, selfCache, { foundryVersion })),
      );
      await assert.rejects(
        () => syncShardProductionBuilds(selfScratch, [target], {
          prodOutDir: defaultOutDir,
          prodCacheDir,
          foundryVersion,
          runProdBuild: async () => {},
        }),
        /Production Foundry cache missing after src build/,
      );
    } finally {
      await rm(selfScratch, { recursive: true, force: true });
    }
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('mergeShardProductionCache and syncShardProductionBuilds recopy string-form and build_id-less artifacts on profile or metadata change', async () => {
  const makeStringAndIdlessFiles = () => ({
    'src/Core.sol': {
      ...makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-ignored', 'core-same'),
      artifacts: { Core: { '0.8.26': { default: 'Core.sol/Core.json' } } },
    },
    'src/Lib.sol': {
      ...makeCacheEntry('Lib', 'Lib.sol/Lib.json', 'bid-ignored', 'lib-same'),
      artifacts: { Lib: { '0.8.26': { default: { path: 'Lib.sol/Lib.json' } } } },
    },
  });

  // 1. Profile change (optimizer runs) must mark string-form and build_id-less artifacts changed.
  const shardCache = makeFoundryCache({
    outDir: '.build/out-shard-0',
    files: makeStringAndIdlessFiles(),
    builds: [],
    profileRuns: 200,
  });
  const profileProdCache = makeFoundryCache({
    outDir: '.build/sol-prod-out',
    files: makeStringAndIdlessFiles(),
    builds: [],
    profileRuns: 999,
  });
  const profileMerged = mergeShardProductionCache({
    prodCache: profileProdCache,
    shardCache,
    targetOutDir: '.build/out-shard-0',
  });
  assert.equal(profileMerged.fastSkipEligible, false);
  assert.deepEqual(
    [...profileMerged.changedRefs.artifactPaths].sort(),
    ['Core.sol/Core.json', 'Lib.sol/Lib.json'],
  );

  // 2. Non-profile metadata change (preprocessed/mocks) must also mark them changed.
  const metaProdCache = {
    ...makeFoundryCache({
      outDir: '.build/sol-prod-out',
      files: makeStringAndIdlessFiles(),
      builds: [],
      profileRuns: 200,
    }),
    preprocessed: true,
  };
  const metaMerged = mergeShardProductionCache({
    prodCache: metaProdCache,
    shardCache,
    targetOutDir: '.build/out-shard-0',
  });
  assert.equal(metaMerged.fastSkipEligible, false);
  assert.deepEqual(
    [...metaMerged.changedRefs.artifactPaths].sort(),
    ['Core.sol/Core.json', 'Lib.sol/Lib.json'],
  );

  // 3. End-to-end syncShardProductionBuilds must overwrite stale-profile artifacts on disk.
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-profile-recopy-'));
  try {
    const prodOutDir = '.build/sol-prod-out';
    const prodCacheDir = '.build/sol-prod-cache';
    const shardOutDir = '.build/out-shard-0';
    const shardCacheDir = '.build/cache-shard-0';
    const target = { outDir: shardOutDir, cacheDir: shardCacheDir };

    await seedProdProject(scratch, {
      srcFiles: {
        'src/Core.sol': 'contract Core {}\n',
        'src/Lib.sol': 'library Lib {}\n',
      },
    });

    await mkdir(resolve(scratch, shardOutDir, 'Core.sol'), { recursive: true });
    await mkdir(resolve(scratch, shardOutDir, 'Lib.sol'), { recursive: true });
    await writeFile(resolve(scratch, shardOutDir, 'Core.sol/Core.json'), '{"profile":200}');
    await writeFile(resolve(scratch, shardOutDir, 'Lib.sol/Lib.json'), '{"profile":200}');
    await mkdir(resolve(scratch, shardCacheDir), { recursive: true });
    await writeFile(
      resolve(scratch, shardCacheDir, 'solidity-files-cache.json'),
      JSON.stringify(shardCache),
    );
    await writeFile(
      resolve(scratch, shardCacheDir, 'solidity-files-cache.prod.json'),
      JSON.stringify(makeProdMeta(scratch, shardCache, { foundryVersion: 'forge-test-1.5.1' })),
    );

    await mkdir(resolve(scratch, prodOutDir, 'Core.sol'), { recursive: true });
    await mkdir(resolve(scratch, prodOutDir, 'Lib.sol'), { recursive: true });
    await writeFile(resolve(scratch, prodOutDir, 'Core.sol/Core.json'), '{"profile":999}');
    await writeFile(resolve(scratch, prodOutDir, 'Lib.sol/Lib.json'), '{"profile":999}');
    await mkdir(resolve(scratch, prodCacheDir), { recursive: true });
    await writeFile(
      resolve(scratch, prodCacheDir, 'solidity-files-cache.json'),
      JSON.stringify(profileProdCache),
    );
    await writeFile(
      resolve(scratch, prodCacheDir, 'solidity-files-cache.prod.json'),
      JSON.stringify(makeProdMeta(scratch, profileProdCache, { foundryVersion: 'forge-test-1.5.1' })),
    );

    await syncShardProductionBuilds(scratch, [target], {
      prodOutDir,
      prodCacheDir,
      foundryVersion: 'forge-test-1.5.1',
      runProdBuild: async () => {},
    });

    assert.equal(await readFile(resolve(scratch, shardOutDir, 'Core.sol/Core.json'), 'utf8'), '{"profile":999}');
    assert.equal(await readFile(resolve(scratch, shardOutDir, 'Lib.sol/Lib.json'), 'utf8'), '{"profile":999}');
    const updatedCache = JSON.parse(await readFile(resolve(scratch, shardCacheDir, 'solidity-files-cache.json'), 'utf8'));
    assert.equal(updatedCache.profiles.default.solc.optimizer.runs, 999);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('mergeShardProductionCache transitively retains diamond and cyclic test-only non-test imports while ignoring missing/external imports', () => {
  const prodCache = makeFoundryCache({
    outDir: '.build/sol-prod-out',
    files: {
      'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core', 'core-v1'),
    },
    builds: ['bid-core'],
  });
  const shardCache = makeFoundryCache({
    outDir: '.build/out-shard-0',
    files: {
      'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core', 'core-v1'),
      'src/core/ExtraA.sol': {
        ...makeCacheEntry('ExtraA', 'ExtraA.sol/ExtraA.json', 'bid-a', 'a-v1'),
        imports: ['src/core/ExtraB.sol', 'src/core/ExtraDiamond.sol', 'src/core/Missing.sol', 'forge-std/Test.sol'],
      },
      'src/core/ExtraB.sol': {
        ...makeCacheEntry('ExtraB', 'ExtraB.sol/ExtraB.json', 'bid-b', 'b-v1'),
        // Cycle back to ExtraA plus diamond edge to ExtraDiamond must terminate cleanly.
        imports: ['src/core/ExtraA.sol', 'src/core/ExtraDiamond.sol', ''],
      },
      'src/core/ExtraDiamond.sol': {
        ...makeCacheEntry('ExtraDiamond', 'ExtraDiamond.sol/ExtraDiamond.json', 'bid-diamond', 'd-v1'),
        imports: ['src/core/Missing.sol', 'forge-std/Vm.sol'],
      },
      'test/Suite.t.sol': {
        ...makeCacheEntry('SuiteTest', 'Suite.t.sol/SuiteTest.json', 'bid-suite', 'suite-v1'),
        imports: ['src/core/ExtraA.sol', 'src/core/ExtraB.sol', 'forge-std/Test.sol'],
      },
    },
    builds: ['bid-a', 'bid-b', 'bid-core', 'bid-diamond', 'bid-suite'].sort(),
  });

  const merged = mergeShardProductionCache({
    prodCache,
    shardCache,
    targetOutDir: '.build/out-shard-0',
    retainedExtraNonTestKeys: new Set(['src/core/ExtraA.sol', 'src/core/ExtraB.sol', 'src/core/ExtraDiamond.sol']),
  });
  assert.deepEqual(
    Object.keys(merged.keptExtraNonTest).sort(),
    ['src/core/ExtraA.sol', 'src/core/ExtraB.sol', 'src/core/ExtraDiamond.sol'],
  );
  assert.equal(merged.fastSkipEligible, true);
  assert.deepEqual(merged.staleArtifacts, []);
  assert.deepEqual(merged.staleBuildIds, []);

  // Unreachable extra non-test entry must still be evicted even if listed in retainedExtraNonTestKeys.
  const shardWithUnreachable = makeFoundryCache({
    outDir: '.build/out-shard-0',
    files: {
      ...shardCache.files,
      'src/core/Unreachable.sol': makeCacheEntry('Unreachable', 'Unreachable.sol/Unreachable.json', 'bid-u', 'u-v1'),
    },
    builds: ['bid-a', 'bid-b', 'bid-core', 'bid-diamond', 'bid-suite', 'bid-u'],
  });
  const evicted = mergeShardProductionCache({
    prodCache,
    shardCache: shardWithUnreachable,
    targetOutDir: '.build/out-shard-0',
    retainedExtraNonTestKeys: new Set(['src/core/ExtraA.sol', 'src/core/ExtraB.sol', 'src/core/ExtraDiamond.sol', 'src/core/Unreachable.sol']),
  });
  assert.deepEqual(
    Object.keys(evicted.keptExtraNonTest).sort(),
    ['src/core/ExtraA.sol', 'src/core/ExtraB.sol', 'src/core/ExtraDiamond.sol'],
  );
  assert.equal(evicted.fastSkipEligible, false);
  assert.deepEqual(evicted.staleArtifacts, ['Unreachable.sol/Unreachable.json']);
  assert.deepEqual(evicted.staleBuildIds, ['bid-u']);
});

test('compileShardAtomic keeps all verified src/script entries, rejects unverified --skip-prod-build, and prunes extra non-test entries', async () => {
  const foundryVersion = 'forge-test-1.5.1';
  for (const metaMode of ['missing', 'corrupt']) {
    const scratch = await mkdtemp(join(tmpdir(), `ava-sol-compile-meta-${metaMode}-`));
    try {
      const outDir = '.build/out-shard-0';
      const cacheDir = '.build/cache-shard-0';
      await seedProdProject(scratch, {
        srcFiles: {
          'src/canonical/Surface.sol': 'contract Surface {}\n',
          'src/core/Used.sol': 'library Used {}\n',
          'src/core/Continuation.sol': 'contract Continuation {}\n',
        },
        scriptFiles: { 'script/Deploy.s.sol': 'contract Deploy {}\n' },
      });
      await mkdir(resolve(scratch, 'extra'), { recursive: true });
      await mkdir(resolve(scratch, 'test'), { recursive: true });
      await mkdir(resolve(scratch, cacheDir), { recursive: true });
      await writeFile(resolve(scratch, 'extra/ExtraLib.sol'), 'library ExtraLib {}\n');
      await writeFile(resolve(scratch, 'test/Suite.t.sol'), 'contract Suite {}\n');

      const cachePath = resolve(scratch, cacheDir, 'solidity-files-cache.json');
      const prodMetaPath = resolve(scratch, cacheDir, 'solidity-files-cache.prod.json');
      const shardMetaPath = resolve(scratch, cacheDir, 'solidity-files-cache.shard.json');
      await writeCacheArtifact(resolve(scratch, outDir), 'Surface.sol/Surface.json', 'bid-surf', '{"s":1}');
      await writeCacheArtifact(resolve(scratch, outDir), 'Used.sol/Used.json', 'bid-used', '{"u":1}');
      await writeCacheArtifact(resolve(scratch, outDir), 'Continuation.sol/Continuation.json', 'bid-cont', '{"c":1}');
      await writeCacheArtifact(resolve(scratch, outDir), 'Deploy.s.sol/Deploy.json', 'bid-dep', '{"d":1}');
      await writeCacheArtifact(resolve(scratch, outDir), 'ExtraLib.sol/ExtraLib.json', 'bid-extra', '{"e":1}');
      await writeCacheArtifact(resolve(scratch, outDir), 'Suite.t.sol/Suite.json', 'bid-suite', '{"t":1}');

      const seededCache = makeFoundryCache({
        outDir,
        files: {
          'src/canonical/Surface.sol': {
            ...makeCacheEntry('Surface', 'Surface.sol/Surface.json', 'bid-surf', 'surf-v1'),
            imports: ['src/core/Used.sol'],
          },
          'src/core/Used.sol': makeCacheEntry('Used', 'Used.sol/Used.json', 'bid-used', 'used-v1'),
          'src/core/Continuation.sol': makeCacheEntry('Continuation', 'Continuation.sol/Continuation.json', 'bid-cont', 'cont-v1'),
          'script/Deploy.s.sol': makeCacheEntry('Deploy', 'Deploy.s.sol/Deploy.json', 'bid-dep', 'dep-v1'),
          'extra/ExtraLib.sol': makeCacheEntry('ExtraLib', 'ExtraLib.sol/ExtraLib.json', 'bid-extra', 'extra-v1'),
          'test/Suite.t.sol': makeCacheEntry('Suite', 'Suite.t.sol/Suite.json', 'bid-suite', 'suite-v1'),
        },
        builds: ['bid-cont', 'bid-dep', 'bid-extra', 'bid-suite', 'bid-surf', 'bid-used'],
      });
      await writeFile(cachePath, JSON.stringify(seededCache));

      // Without solidity-files-cache.prod.json, --skip-prod-build MUST fail closed.
      await assert.rejects(
        () => compileShardAtomic(scratch, {
          outDir,
          cacheDir,
          selected: ['test/Suite.t.sol'],
          skipped: [],
          skipInitialProdBuild: true,
          foundryVersion,
          runForgeFn: async () => {},
        }),
        /--skip-prod-build requires a verified canonical production build/,
      );

      // Write verified prod metadata; shard compile keeps ALL src/ (including Continuation.sol) and script/, pruning only test/ + extra/.
      await writeFile(prodMetaPath, JSON.stringify(makeProdMeta(scratch, seededCache, { foundryVersion })));
      if (metaMode === 'corrupt') {
        await writeFile(shardMetaPath, '{corrupt-meta');
      }

      let prunedFilesBeforeBuild = null;
      await compileShardAtomic(scratch, {
        outDir,
        cacheDir,
        selected: ['test/Suite.t.sol'],
        skipped: [],
        skipInitialProdBuild: true,
        prodNonTestKeys: null,
        foundryVersion,
        runForgeFn: async (root, args) => {
          assert.equal(args[0], 'build');
          const afterPrune = JSON.parse(await readFile(cachePath, 'utf8'));
          prunedFilesBeforeBuild = Object.keys(afterPrune.files).sort();
          await writeFile(cachePath, JSON.stringify(seededCache));
        },
      });

      assert.deepEqual(
        prunedFilesBeforeBuild,
        ['script/Deploy.s.sol', 'src/canonical/Surface.sol', 'src/core/Continuation.sol', 'src/core/Used.sol'],
        `${metaMode} .shard.json must keep all verified src/ + script/ entries and drop extra non-test entries`,
      );
      const writtenMeta = JSON.parse(await readFile(shardMetaPath, 'utf8'));
      assert.equal(writtenMeta.version, 3);
      assert.equal(writtenMeta.foundryVersion, foundryVersion);
      assert.equal(typeof writtenMeta.prodBuildDigest, 'string');
      assert.deepEqual(Object.keys(writtenMeta.extraNonTestDigests), ['extra/ExtraLib.sol']);
    } finally {
      await rm(scratch, { recursive: true, force: true });
    }
  }
});

test('compileProductionAtomic separates src and script layers, wipes partial/stale src caches, preserves frozen src on script edit, and fails closed on drift', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-prod-atomic-'));
  try {
    const outDir = '.build/out';
    const cacheDir = '.build/cache';
    const foundryVersion = 'forge-test-1.5.1';
    await seedProdProject(scratch, {
      srcFiles: {
        'src/Core.sol': 'contract Core { uint256 v = 1; }\n',
        'src/Support.sol': 'contract Support {}\n',
      },
      scriptFiles: {
        'script/Deploy.s.sol': 'contract Deploy { uint256 s = 1; }\n',
      },
    });

    const invocations = [];
    let buildSeq = 0;
    const mockForge = async (root, args) => {
      invocations.push(args);
      buildSeq += 1;
      const cachePath = resolve(root, cacheDir, 'solidity-files-cache.json');
      if (args.includes('src')) {
        // Must start from a clean wiped cache when rebuilding src.
        await assert.rejects(() => stat(cachePath));
        const bid = `bid-src-${buildSeq}`;
        await writeCacheArtifact(resolve(root, outDir), 'Core.sol/Core.json', bid, `{"srcBuild":${buildSeq}}`);
        await writeCacheArtifact(resolve(root, outDir), 'Support.sol/Support.json', bid, `{"srcBuild":${buildSeq}}`);
        await writeFile(
          cachePath,
          JSON.stringify(makeFoundryCache({
            outDir,
            files: {
              'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', bid, `core-${buildSeq}`),
              'src/Support.sol': makeCacheEntry('Support', 'Support.sol/Support.json', bid, `support-${buildSeq}`),
            },
            builds: [bid],
          })),
        );
      } else if (args.includes('script')) {
        const cur = JSON.parse(await readFile(cachePath, 'utf8'));
        const bid = `bid-script-${buildSeq}`;
        await writeCacheArtifact(resolve(root, outDir), 'Deploy.s.sol/Deploy.json', bid, `{"scriptBuild":${buildSeq}}`);
        cur.files['script/Deploy.s.sol'] = makeCacheEntry('Deploy', 'Deploy.s.sol/Deploy.json', bid, `deploy-${buildSeq}`);
        cur.builds = [...new Set([...cur.builds, bid])].sort();
        await writeFile(cachePath, JSON.stringify(cur));
      }
    };

    // 1. Cold build runs src then script atomically.
    const r1 = await compileProductionAtomic(scratch, { outDir, cacheDir, foundryVersion, runForgeFn: mockForge });
    assert.equal(r1.rebuiltSrc, true);
    assert.equal(r1.rebuiltScripts, true);
    assert.equal(invocations.length, 2);
    assert.deepEqual(invocations[0], ['build', '--offline', 'src', '--out', outDir, '--cache-path', cacheDir]);
    assert.deepEqual(invocations[1], ['build', '--offline', 'script', '--out', outDir, '--cache-path', cacheDir]);
    const srcArtifactAfterCold = await readFile(resolve(scratch, outDir, 'Core.sol/Core.json'), 'utf8');

    // 2. Warm rerun with identical inputs performs 0 forge calls.
    const r2 = await compileProductionAtomic(scratch, { outDir, cacheDir, foundryVersion, runForgeFn: mockForge });
    assert.equal(r2.rebuiltSrc, false);
    assert.equal(r2.rebuiltScripts, false);
    assert.equal(invocations.length, 2);

    // 3. Editing ONLY script/ preserves frozen src/ and runs ONLY Layer 2 (script).
    await writeFile(resolve(scratch, 'script/Deploy.s.sol'), 'contract Deploy { uint256 s = 2; }\n');
    const r3 = await compileProductionAtomic(scratch, { outDir, cacheDir, foundryVersion, runForgeFn: mockForge });
    assert.equal(r3.rebuiltSrc, false);
    assert.equal(r3.rebuiltScripts, true);
    assert.equal(invocations.length, 3);
    assert.deepEqual(invocations[2], ['build', '--offline', 'script', '--out', outDir, '--cache-path', cacheDir]);
    assert.equal(await readFile(resolve(scratch, outDir, 'Core.sol/Core.json'), 'utf8'), srcArtifactAfterCold);

    // 4. Editing ONE src/ file (partial cache) wipes outDir + cacheDir and rebuilds BOTH layers from scratch.
    await writeFile(resolve(scratch, outDir, 'stale-marker.txt'), 'must-be-wiped');
    await writeFile(resolve(scratch, 'src/Core.sol'), 'contract Core { uint256 v = 2; }\n');
    const r4 = await compileProductionAtomic(scratch, { outDir, cacheDir, foundryVersion, runForgeFn: mockForge });
    assert.equal(r4.rebuiltSrc, true);
    assert.equal(r4.rebuiltScripts, true);
    assert.equal(invocations.length, 5);
    await assert.rejects(() => stat(resolve(scratch, outDir, 'stale-marker.txt')));

    // 5. Toolchain version change invalidates and rebuilds atomically.
    const r5 = await compileProductionAtomic(scratch, { outDir, cacheDir, foundryVersion: 'forge-test-1.6.0', runForgeFn: mockForge });
    assert.equal(r5.rebuiltSrc, true);
    assert.equal(invocations.length, 7);

    // 6. Fail closed if Layer 2 unexpectedly mutates a frozen src/ entry.
    await writeFile(resolve(scratch, 'script/Deploy.s.sol'), 'contract Deploy { uint256 s = 3; }\n');
    await assert.rejects(
      () => compileProductionAtomic(scratch, {
        outDir,
        cacheDir,
        foundryVersion: 'forge-test-1.6.0',
        runForgeFn: async (root, args) => {
          assert.ok(args.includes('script'));
          const cachePath = resolve(root, cacheDir, 'solidity-files-cache.json');
          const cur = JSON.parse(await readFile(cachePath, 'utf8'));
          cur.files['src/Core.sol'] = makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-mutated', 'mutated');
          await writeFile(cachePath, JSON.stringify(cur));
        },
      }),
      /Unexpected mutation of frozen src cache entry/,
    );

    // 7. Out-of-band build_id mutation (same contentHash + valid new build-info), on-disk artifact tampering,
    //    cache.paths drift, and missing build-info ALL invalidate isProdCacheFresh and force clean rebuild.
    const r6 = await compileProductionAtomic(scratch, { outDir, cacheDir, foundryVersion: 'forge-test-1.6.0', runForgeFn: mockForge });
    const d1 = computeProdBuildDigest({ foundryVersion: 'forge-test-1.6.0', prodMeta: r6.prodMeta, cache: r6.cache });
    const mutatedCache = structuredClone(r6.cache);
    mutatedCache.files['src/Core.sol'].artifacts.Core['0.8.26'].default.build_id = 'bid-other';
    const d2 = computeProdBuildDigest({ foundryVersion: 'forge-test-1.6.0', prodMeta: r6.prodMeta, cache: mutatedCache });
    assert.notEqual(d1, d2, 'prodBuildDigest must change when a compiled artifact build_id changes');

    // Out-of-band mixed build rewriting build_id with valid new build-info file and unchanged contentHash.
    await writeFile(resolve(scratch, outDir, 'build-info', 'bid-other.json'), '{"id":"bid-other"}');
    assert.equal(
      isProdCacheFresh({
        root: scratch,
        outDir,
        outDirAbs: resolve(scratch, outDir),
        cache: mutatedCache,
        prevMeta: r6.prodMeta,
        foundryVersion: 'forge-test-1.6.0',
        foundryConfigHash: r6.prodMeta.foundryConfigHash,
        foundryEnv: r6.prodMeta.foundryEnv,
        srcDigests: r6.prodMeta.srcDigests,
        scriptDigests: r6.prodMeta.scriptDigests,
        includeScripts: true,
      }).fresh,
      false,
      'out-of-band build_id change must invalidate prod freshness even when contentHash is unchanged',
    );

    // Mismatched cache.paths.artifacts or cache.paths.root must invalidate freshness.
    const wrongPathsCache = structuredClone(r6.cache);
    wrongPathsCache.paths.artifacts = '.build/out-other';
    assert.equal(
      isProdCacheFresh({
        root: scratch,
        outDir,
        outDirAbs: resolve(scratch, outDir),
        cache: wrongPathsCache,
        prevMeta: r6.prodMeta,
        foundryVersion: 'forge-test-1.6.0',
        foundryConfigHash: r6.prodMeta.foundryConfigHash,
        foundryEnv: r6.prodMeta.foundryEnv,
        srcDigests: r6.prodMeta.srcDigests,
        scriptDigests: r6.prodMeta.scriptDigests,
        includeScripts: true,
      }).fresh,
      false,
    );
    const wrongRootCache = structuredClone(r6.cache);
    wrongRootCache.paths.root = resolve(scratch, 'other-checkout');
    assert.equal(
      isProdCacheFresh({
        root: scratch,
        outDir,
        outDirAbs: resolve(scratch, outDir),
        cache: wrongRootCache,
        prevMeta: r6.prodMeta,
        foundryVersion: 'forge-test-1.6.0',
        foundryConfigHash: r6.prodMeta.foundryConfigHash,
        foundryEnv: r6.prodMeta.foundryEnv,
        srcDigests: r6.prodMeta.srcDigests,
        scriptDigests: r6.prodMeta.scriptDigests,
        includeScripts: true,
      }).fresh,
      false,
    );

    // On-disk artifact JSON tampering (same filename/cache/build_id) must invalidate freshness and trigger rebuild.
    await writeFile(resolve(scratch, outDir, 'Core.sol/Core.json'), '{"tampered":true}');
    const callsBeforeTamper = invocations.length;
    const r7 = await compileProductionAtomic(scratch, { outDir, cacheDir, foundryVersion: 'forge-test-1.6.0', runForgeFn: mockForge });
    assert.equal(r7.rebuiltSrc, true);
    assert.equal(invocations.length, callsBeforeTamper + 2);

    // 8. --online with fresh .build/ cache still warms missing pinned solc in a throwaway temp dir without touching outDir/cacheDir.
    const warmCalls = [];
    const r8 = await compileProductionAtomic(scratch, {
      outDir,
      cacheDir,
      offline: false,
      foundryVersion: 'forge-test-1.6.0',
      isSolcInstalledFn: () => false,
      runForgeFn: async (root, args) => {
        warmCalls.push(args);
        assert.equal(args.includes('--offline'), false, 'solc warm call must run online');
        const outIdx = args.indexOf('--out');
        assert.notEqual(args[outIdx + 1], outDir, 'solc warm call must not write into target outDir');
      },
    });
    assert.equal(r8.rebuiltSrc, false);
    assert.equal(r8.rebuiltScripts, false);
    assert.equal(warmCalls.length, 1, 'fresh cache with missing pinned solc under --online must warm solc');
    const remainingWarmDirs = (await readdir(resolve(scratch, '.build'))).filter((n) => n.startsWith('.solc-warm-'));
    assert.deepEqual(remainingWarmDirs, [], 'throwaway solc warm directories must be cleaned up');

    // When pinned solc is already installed, --online fast-skips with 0 forge calls.
    let installedCalls = 0;
    await compileProductionAtomic(scratch, {
      outDir,
      cacheDir,
      offline: false,
      foundryVersion: 'forge-test-1.6.0',
      isSolcInstalledFn: () => true,
      runForgeFn: async () => { installedCalls += 1; },
    });
    assert.equal(installedCalls, 0);

    // Missing build-info still invalidates freshness.
    const coreBid = r7.cache.files['src/Core.sol'].artifacts.Core['0.8.26'].default.build_id;
    await rm(resolve(scratch, outDir, 'build-info', `${coreBid}.json`));
    const freshAfterMissingBid = isProdCacheFresh({
      root: scratch,
      outDir,
      outDirAbs: resolve(scratch, outDir),
      cache: r7.cache,
      prevMeta: r7.prodMeta,
      foundryVersion: 'forge-test-1.6.0',
      foundryConfigHash: r7.prodMeta.foundryConfigHash,
      foundryEnv: r7.prodMeta.foundryEnv,
      srcDigests: r7.prodMeta.srcDigests,
      scriptDigests: r7.prodMeta.scriptDigests,
      includeScripts: true,
    });
    assert.equal(freshAfterMissingBid.fresh, false);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});

test('assertSafeBuildTargetPath, compileProductionAtomic, and syncShardProductionBuilds reject unsafe targets, overlapping dirs, symlinks, and out-of-band shard tampering', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'ava-sol-safety-'));
  const outside = await mkdtemp(join(tmpdir(), 'ava-sol-outside-'));
  try {
    await seedProdProject(scratch, { srcFiles: { 'src/Core.sol': 'contract Core {}\n' } });
    // Reject non-.build targets, .build root itself, and traversal.
    for (const bad of ['src', '.git', 'test', '.build', '../escape', '/abs/path', '.build/../src']) {
      assert.throws(() => assertSafeBuildTargetPath(scratch, bad, 'output'));
    }
    // Reject overlapping or nested outDir/cacheDir.
    for (const [o, c] of [['.build/same', '.build/same'], ['.build/a', '.build/a/cache'], ['.build/a/out', '.build/a']]) {
      await assert.rejects(
        () => compileProductionAtomic(scratch, { outDir: o, cacheDir: c, foundryVersion: 'v1', runForgeFn: async () => {} }),
        /must be disjoint/,
      );
    }

    // Out-of-band shard artifact tampering (while prod.json matches!) must invalidate shardProdVerified,
    // overwrite the poisoned shard artifact, and drop unverified keptTest entries.
    const foundryVersion = 'forge-test-1.5.1';
    const prodOutDir = '.build/sol-prod-out';
    const prodCacheDir = '.build/sol-prod-cache';
    const shardOutDir = '.build/out-shard-0';
    const shardCacheDir = '.build/cache-shard-0';
    const prodCache = makeFoundryCache({
      outDir: prodOutDir,
      files: { 'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core', 'core-v1') },
      builds: ['bid-core'],
    });
    await writeCacheArtifact(resolve(scratch, prodOutDir), 'Core.sol/Core.json', 'bid-core', '{"canonical":true}');
    await mkdir(resolve(scratch, prodCacheDir), { recursive: true });
    await writeFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.json'), JSON.stringify(prodCache));
    const prodMeta = makeProdMeta(scratch, prodCache, { foundryVersion });
    await writeFile(resolve(scratch, prodCacheDir, 'solidity-files-cache.prod.json'), JSON.stringify(prodMeta));

    await writeCacheArtifact(resolve(scratch, shardOutDir), 'Core.sol/Core.json', 'bid-core', '{"poisoned":true}');
    await writeCacheArtifact(resolve(scratch, shardOutDir), 'Suite.t.sol/Suite.json', 'bid-suite', '{"staleTest":true}');
    await mkdir(resolve(scratch, shardCacheDir), { recursive: true });
    await writeFile(
      resolve(scratch, shardCacheDir, 'solidity-files-cache.json'),
      JSON.stringify(makeFoundryCache({
        outDir: shardOutDir,
        files: {
          'src/Core.sol': makeCacheEntry('Core', 'Core.sol/Core.json', 'bid-core', 'core-v1'),
          'test/Suite.t.sol': makeCacheEntry('Suite', 'Suite.t.sol/Suite.json', 'bid-suite', 'suite-v1'),
        },
        builds: ['bid-core', 'bid-suite'],
      })),
    );
    await writeFile(resolve(scratch, shardCacheDir, 'solidity-files-cache.prod.json'), JSON.stringify(prodMeta));

    await syncShardProductionBuilds(scratch, [{ outDir: shardOutDir, cacheDir: shardCacheDir }], {
      prodOutDir,
      prodCacheDir,
      foundryVersion,
      runProdBuild: async () => {},
    });
    assert.equal(await readFile(resolve(scratch, shardOutDir, 'Core.sol/Core.json'), 'utf8'), '{"canonical":true}');
    await assert.rejects(() => stat(resolve(scratch, shardOutDir, 'Suite.t.sol/Suite.json')));

    // Symlinked .build target must fail closed before rmSync can touch anything outside.
    const symlinkScratch = await mkdtemp(join(tmpdir(), 'ava-sol-symlink-'));
    try {
      await seedProdProject(symlinkScratch, { srcFiles: { 'src/Core.sol': 'contract Core {}\n' } });
      await symlink(outside, resolve(symlinkScratch, '.build'));
      assert.throws(() => assertSafeBuildTargetPath(symlinkScratch, '.build/out', 'output'), /symlink/);
      await assert.rejects(
        () => compileProductionAtomic(symlinkScratch, { outDir: '.build/out', cacheDir: '.build/cache', foundryVersion, runForgeFn: async () => {} }),
        /symlink/,
      );
    } finally {
      await rm(symlinkScratch, { recursive: true, force: true });
    }
  } finally {
    await rm(scratch, { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
});

test('CI solc_version parser scopes to [profile.default] with matching quotes and semver validation', async () => {
  const ciText = await readFile(resolve(repoRoot, '.github/workflows/ci.yml'), 'utf8');
  const stepMatch = ciText.match(/Ensure pinned solc is cached for offline consumer builds\n\s+run: \|\n((?:[ ]{10}.*\n?)+)/);
  assert.ok(stepMatch, 'Expected Ensure pinned solc step in .github/workflows/ci.yml');
  const scriptLines = stepMatch[1]
    .split('\n')
    .filter(Boolean)
    .map((line) => line.replace(/^[ ]{10}/, ''));
  const cutIdx = scriptLines.findIndex((line) => line.startsWith('if [ ! -x '));
  assert.ok(cutIdx > 0, 'Expected solc cache existence check after parsing');
  const parseSnippet = ['set -euo pipefail', ...scriptLines.slice(0, cutIdx), 'printf "%s" "$SOLC_VERSION"'].join('\n');

  const scratch = await mkdtemp(join(tmpdir(), 'ava-ci-solc-parse-'));
  try {
    const runSnippet = async (toml) => {
      await writeFile(join(scratch, 'foundry.toml'), toml);
      try {
        const stdout = execFileSync('bash', ['-c', parseSnippet], {
          cwd: scratch,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        return { ok: true, stdout };
      } catch (error) {
        return { ok: false, stderr: error.stderr?.toString() ?? '' };
      }
    };

    assert.deepEqual(await runSnippet('[profile.default]\nsolc_version = "0.8.26"\n'), { ok: true, stdout: '0.8.26' });
    assert.deepEqual(await runSnippet("[profile.default]\nsolc_version = '0.8.26'\n"), { ok: true, stdout: '0.8.26' });
    assert.deepEqual(
      await runSnippet('[profile.default]\nsolc_version = "0.8.26" # pinned compiler\n'),
      { ok: true, stdout: '0.8.26' },
    );
    assert.deepEqual(
      await runSnippet('[profile.other]\nsolc_version = "0.8.24"\n[profile.default]\nsolc_version = \'0.8.26\'\n[profile.ci]\nsolc_version = "0.8.25"\n'),
      { ok: true, stdout: '0.8.26' },
    );
    assert.equal((await runSnippet('[profile.other]\nsolc_version = "0.8.26"\n[profile.default.fuzz]\nruns = 128\n')).ok, false);
    assert.equal((await runSnippet('[profile.default]\nsolc_version = "0.8.26\'\n')).ok, false);
    assert.equal((await runSnippet("[profile.default]\nsolc_version = '0.8.26\"\n")).ok, false);
    assert.equal((await runSnippet('[profile.default]\nsolc_version = "0.8.26" extra\n')).ok, false);
    assert.equal((await runSnippet('[profile.default]\nsolc_version = "0.8"\n')).ok, false);
    assert.equal((await runSnippet('[profile.default]\n# solc_version = "0.8.26"\n[profile.ci]\nsolc_version = "0.8.26"\n')).ok, false);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
});
