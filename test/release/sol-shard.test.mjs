import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  assignShard,
  collectDeclaredContracts,
  discoverSolidityTests,
  extractDeclaredContracts,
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
