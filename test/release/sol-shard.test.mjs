import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { statSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { collectSolidityImportSpecifiers } from '../../scripts/script-helpers.mjs';
import {
  allEntryArtifactsPresent,
  assignShard,
  buildShardPlan,
  collectDeclaredContracts,
  collectFoundryEnv,
  DEFAULT_GAS_SHARDS,
  discoverSolidityTests,
  extractDeclaredContracts,
  hasDeterministicTests,
  hasNonDeterministicTests,
  isShardCacheFresh,
  mergeGasSnapshots,
  parseShardArgs,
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
  assert.deepEqual(parseShardArgs(['0', '6']), { shardIndex: 0, shardTotal: 6, checkGas: false });
  assert.deepEqual(parseShardArgs(['2', '6', '--check-gas']), { shardIndex: 2, shardTotal: 6, checkGas: true });
  assert.deepEqual(parseShardArgs(['--check-gas']), { shardIndex: null, shardTotal: null, checkGas: true, snap: false, fullSuite: true });
  assert.deepEqual(parseShardArgs(['--snap']), { shardIndex: null, shardTotal: null, checkGas: false, snap: true, fullSuite: true });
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
  assert.match(ciText, new RegExp(`node scripts/run_sol_shard\\.mjs \\$\\{\\{ matrix\\.shard \\}\\} ${DEFAULT_GAS_SHARDS} --check-gas`));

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
    const testPath = join(scratch, 'test', 'A.t.sol');
    const artifactPath = join(outDirAbs, 'A.t.sol', 'ATest.json');
    await writeFile(testPath, 'contract ATest {}\n');
    await writeFile(artifactPath, '{}');

    const sha = createHash('sha256').update(await readFile(testPath)).digest('hex');
    const mtimeSec = Math.floor(statSync(testPath).mtimeMs / 1000);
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
      version: 2,
      foundryConfigHash: 'cfg-1',
      foundryEnv: { FOUNDRY_OFFLINE: 'true' },
      cacheFormat: 'hh-sol-cache-2',
      selected: ['test/A.t.sol'],
      skipped: ['test/B.t.sol'],
      testSupportFiles: ['test/helpers/H.sol', 'test/mocks/M.sol'],
      nonTestHashes: { 'src/Core.sol': 'src-hash-1' },
      testFileDigests: { 'test/A.t.sol': { sha256: sha, mtimeSec } },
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
      foundryConfigHash: 'cfg-1',
      foundryEnv: { FOUNDRY_OFFLINE: 'true' },
      selected: ['test/A.t.sol'],
      skipped: ['test/B.t.sol'],
      testSupportFiles: ['test/helpers/H.sol', 'test/mocks/M.sol'],
    };
    assert.equal(isShardCacheFresh(baseArgs), true);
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

    // Modifying the test file invalidates freshness.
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
});
