import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { existsSync } from 'node:fs';
import { readFile, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import * as buildRuntimeModule from '../../scripts/build_runtime.mjs';
import {
  assertConsumerSpecifier,
  assertNotSymlink,
  assertNotSymlinkSync,
  collectSolidityImportSpecifiers,
  collectTsImportSpecifiers,
  inspectConsumerDirectory,
  isSafeContractsSpecifier,
  parseConsumerArgs,
  runManagedCommand,
  runParallelFailFast,
  signalProcessGroup,
} from '../../scripts/check_contract_app.mjs';
import {
  collectSolidityImportSpecifiers as sharedCollectSolidityImportSpecifiers,
  createBoundedTextCollector,
  formatTarballName,
  installSignalAbort,
  isPathWithin,
  parseGasSnapshot,
  runParallelFailFast as sharedRunParallelFailFast,
  sleepAbortable,
  stopProcessGroupWithEscalation,
  throwIfAborted,
} from '../../scripts/script-helpers.mjs';
import {
  assertIndependentSdkImports,
  collectTsImportSpecifiers as sharedCollectTsImportSpecifiers,
} from '../../scripts/consumer-imports.ts';
import * as localCoreHarness from '../../scripts/local-core-harness.mjs';
import * as runSolShard from '../../scripts/run_sol_shard.mjs';
import { stopChild } from '../../scripts/local-core-harness.mjs';
import { runCommandCapture } from '../../deploy/trust-tiers/trust-tier-helpers.mjs';

const execFileAsync = promisify(execFile);
const root = fileURLToPath(new URL('../..', import.meta.url));

test('generate_sdk_abi falls back to repository root when CWD lacks .build/out', async () => {
  const scriptPath = resolve(root, 'scripts/generate_sdk_abi.mjs');
  if (!existsSync(resolve(root, '.build/out/AVAGovernanceKernel.sol/AVAGovernanceKernel.json'))) {
    await assert.rejects(
      execFileAsync(process.execPath, [scriptPath, '--check'], { cwd: tmpdir() }),
      error => String(error).includes(resolve(root, '.build/out')),
    );
    return;
  }
  const { stdout } = await execFileAsync(process.execPath, [scriptPath, '--check'], { cwd: tmpdir() });
  assert.match(stdout, /SDK ABI/);
});

test('stopChild returns immediately for missing pid or falsy kill return', async () => {
  const noPid = Object.assign(new EventEmitter(), {
    pid: undefined,
    exitCode: null,
    signalCode: null,
    kill() {
      throw new Error('kill must not be called when pid is missing');
    },
  });
  await stopChild(noPid);

  let kills = 0;
  const unkillable = Object.assign(new EventEmitter(), {
    pid: 123456,
    exitCode: null,
    signalCode: null,
    kill() {
      kills += 1;
      return false;
    },
  });
  const started = Date.now();
  await stopChild(unkillable);
  assert.equal(kills, 1);
  assert.ok(Date.now() - started < 1_000, 'stopChild must not hang waiting for exit timeout');
  assert.equal(unkillable.listenerCount('exit'), 0);
});

test('assertIndependentSdkImports checks require() calls inside TypeScript files', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-consumer-imports-'));
  try {
    await writeFile(resolve(dir, 'app.ts'), "const cp = require('child_process');\nexport { cp };\n");
    await assert.rejects(assertIndependentSdkImports(dir), /Unsupported consumer import: app\.ts: child_process/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('check_contract_app import scanners use shared TS AST helper and ignore Solidity strings/comments', () => {
  assert.equal(collectTsImportSpecifiers, sharedCollectTsImportSpecifiers);
  assert.equal(collectSolidityImportSpecifiers, sharedCollectSolidityImportSpecifiers);
  const tsSource = `
    // import "ignored-line-comment";
    /* from "ignored-block-comment" */
    const sample = 'from "ignored-string"';
    import { AvaSdk } from '@ava-protocol/sdk';
    export { helper } from './local.js';
    type Foo = import('type-pkg').Foo;
    type Bar = import(\`tpl-type-pkg\`).Bar;
    async function load() {
      const dyn = await import('dyn-pkg');
      const dynTpl = await import(\`tpl-dyn-pkg\`);
      const req = require('req-pkg');
      const reqTpl = require(\`tpl-req-pkg\`);
      return [sample, dyn, dynTpl, req, reqTpl, AvaSdk] as unknown as Foo & Bar;
    }
  `;
  assert.deepEqual(collectTsImportSpecifiers('check.ts', tsSource), [
    '@ava-protocol/sdk',
    './local.js',
    'type-pkg',
    'tpl-type-pkg',
    'dyn-pkg',
    'tpl-dyn-pkg',
    'req-pkg',
    'tpl-req-pkg',
  ]);

  const solSource = `
    // import "ignored.sol";
    /*
      import { Bad } from "also-ignored.sol";
    */
    pragma solidity ^0.8.24;
    import "./Local.sol";
    import {
      /* from "comment-in-import.sol" */
      AVAGovernanceKernel
    } from "@ava-protocol/contracts/src/core/AVAGovernanceKernel.sol";
    import * as Helpers from './Helpers.sol';
    import "./Aliased.sol" as Aliased;
    string constant NOTE = "from 'not-an-import'";
    string constant FAKE_DOUBLE = "import \\"evil-double.sol\\"";
    string constant FAKE_SINGLE = 'import "evil-single.sol"';
    string constant FAKE_BRACE = "import { X } from 'evil-brace.sol';";
  `;
  assert.deepEqual(collectSolidityImportSpecifiers(solSource), [
    './Local.sol',
    '@ava-protocol/contracts/src/core/AVAGovernanceKernel.sol',
    './Helpers.sol',
    './Aliased.sol',
  ]);

  // Missing pid must be a safe no-op rather than throwing ERR_INVALID_ARG_TYPE for -undefined.
  signalProcessGroup({ pid: undefined }, 'SIGTERM');
});

test('check_contract_app rejects contracts path traversal and symlinks', async () => {
  const consumer = await mkdtemp(resolve(tmpdir(), 'ava-contract-check-'));
  try {
    const filePath = resolve(consumer, 'src/App.sol');
    assert.equal(isSafeContractsSpecifier('@ava-protocol/contracts/src/core/AVAGovernanceKernel.sol'), true);
    assertConsumerSpecifier(consumer, filePath, '@ava-protocol/contracts/src/core/AVAGovernanceKernel.sol');
    assertConsumerSpecifier(consumer, filePath, './Local.sol');
    assert.throws(() => assertConsumerSpecifier(consumer, filePath, '../../secret.sol'), /Import escapes consumer/);
    for (const unsafeRelative of [
      './\\x2e\\x2e/secret.sol',
      './..\\secret.sol',
      './A.sol\0.txt',
      ...collectSolidityImportSpecifiers('import "./\\x2e\\x2e/\\x2e\\x2e/secret.sol";'),
    ]) {
      assert.throws(
        () => assertConsumerSpecifier(consumer, filePath, unsafeRelative),
        /Unsafe relative import specifier/,
        `Expected unsafe relative specifier to fail: ${JSON.stringify(unsafeRelative)}`,
      );
    }
    for (const unsafe of [
      '@ava-protocol/contracts/',
      '@ava-protocol/contracts/../secret.sol',
      '@ava-protocol/contracts/src/../../secret.sol',
      '@ava-protocol/contracts/src/./A.sol',
      '@ava-protocol/contracts/src//A.sol',
      '@ava-protocol/contracts//A.sol',
      '@ava-protocol/contracts/src\\..\\secret.sol',
      '@ava-protocol/contracts/src/A.sol\0.txt',
    ]) {
      assert.equal(isSafeContractsSpecifier(unsafe), false, `Expected unsafe specifier to fail: ${JSON.stringify(unsafe)}`);
      assert.throws(() => assertConsumerSpecifier(consumer, filePath, unsafe), /Unsafe contracts import specifier/);
    }

    const target = resolve(consumer, 'target.txt');
    const link = resolve(consumer, 'link.txt');
    await writeFile(target, 'ok\n');
    await symlink(target, link);
    assertNotSymlinkSync(target);
    await assertNotSymlink(target);
    assert.throws(() => assertNotSymlinkSync(link), /must not contain symlinks/);
    await assert.rejects(() => assertNotSymlink(link), /must not contain symlinks/);
  } finally {
    await rm(consumer, { recursive: true, force: true });
  }
});

test('package gas scripts align with run_sol_shard filter, fuzz-only guard, and cleaned exports', async () => {
  const pkg = JSON.parse(await readFile(resolve(root, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['test:sol:gas'], 'node scripts/run_sol_shard.mjs --check-gas');
  assert.equal(pkg.scripts['gas:snapshot'], 'node scripts/run_sol_shard.mjs --snap');
  assert.equal(pkg.scripts['test:smoke:tiers'], 'node deploy/trust-tiers/smoke-trust-tiers.mjs');
  assert.equal(pkg.scripts['pretypecheck'], 'npm run build:runtime -- --ts-only');
  assert.equal(pkg.scripts['pretest:smoke:tiers'], 'npm run build:runtime -- --ts-only');
  const commands = pkg.scripts['test:all'].split('&&').map(command => command.trim());
  for (const required of [
    'npm run test:sol',
    'npm run test:sol:gas',
    'forge build --sizes --offline src',
    'npm run abi -- --check',
    'npm run typecheck',
    'npm test',
    'npm run test:smoke:tiers',
    'npm run test:rust',
  ]) {
    assert.ok(commands.includes(required), `test:all must include "${required}" to match CI`);
  }
  const gasPlan = runSolShard.buildShardPlan({
    selected: ['test/A.t.sol'],
    skipped: ['test/B.t.sol'],
    shardIndex: 0,
    checkGas: true,
    snapFile: '/tmp/shard.gas-snapshot',
    nonInvariantHasDeterministic: true,
    gasSnapshotOnly: true,
  });
  assert.equal(gasPlan.commands.length, 1);
  assert.ok(gasPlan.commands[0].includes('--no-match-test'));
  assert.ok(gasPlan.commands[0].includes('^(testFuzz|invariant)'));
  assert.ok(gasPlan.commands[0].includes('--no-match-path'));
  assert.ok(gasPlan.commands[0].includes('test/invariant/*'));

  const fuzzOnly = 'contract FuzzOnly { function testFuzzBounds(uint8 x) public {} function invariantZero() public {} }';
  assert.equal(runSolShard.hasNonDeterministicTests(fuzzOnly), true);
  assert.equal(runSolShard.hasDeterministicTests(fuzzOnly), false);
  const withDet = 'contract Mixed { // function testComment() public {}\n function testDet() public {} }';
  assert.equal(runSolShard.hasDeterministicTests(withDet), true);

  assert.equal('formatMatchGlob' in runSolShard, false);
  assert.equal('CORE_ARTIFACT_SPECS' in localCoreHarness, false);
  assert.equal('waitForRpc' in localCoreHarness, false);
  assert.equal('loadArtifact' in localCoreHarness, false);
  assert.equal(typeof buildRuntimeModule.withBuildLock, 'function');
  assert.equal(typeof buildRuntimeModule.buildRuntimeUnlocked, 'function');
});

test('shared script helpers format tarball names and parse gas snapshots', () => {
  assert.equal(formatTarballName({ name: '@ava-protocol/sdk', version: '0.2.0' }), 'ava-protocol-sdk-0.2.0.tgz');
  assert.throws(() => formatTarballName({ name: '', version: '0.2.0' }, 'pkg.json'), /pkg\.json must declare a name/);
  assert.throws(() => formatTarballName({ name: 'foo', version: '' }, 'pkg.json'), /pkg\.json must declare a version/);

  const parsed = parseGasSnapshot('SuiteA:testOne() (gas: 1234)\nSuiteB:testTwo(uint256) (gas: 5678)\n');
  assert.deepEqual([...parsed.entries()], [
    ['SuiteA:testOne()', '1234'],
    ['SuiteB:testTwo(uint256)', '5678'],
  ]);
  assert.throws(() => parseGasSnapshot('malformed line'), /Unexpected gas snapshot line/);

  const collector = createBoundedTextCollector(8);
  collector.push('');
  assert.equal(collector.bytes, 0);
  assert.equal(collector.truncated, false);
  collector.push('abcd');
  collector.push(Buffer.from('efgh'));
  assert.equal(collector.bytes, 8);
  assert.equal(collector.truncated, false);
  assert.equal(collector.text(), 'abcdefgh');
  collector.push('');
  assert.equal(collector.truncated, false);
  collector.push('overflow-ignored');
  assert.equal(collector.bytes, 8);
  assert.equal(collector.truncated, true);
  assert.equal(collector.text(), 'abcdefgh\n...(truncated)');
  collector.clear();
  assert.equal(collector.bytes, 0);
  assert.equal(collector.truncated, false);
  assert.equal(collector.text(), '');
  collector.push('0123456789');
  assert.equal(collector.bytes, 8);
  assert.equal(collector.truncated, true);
  assert.equal(collector.text(), '01234567\n...(truncated)');
  // Multi-byte UTF-8 boundary truncation must drop incomplete trailing sequence instead of emitting U+FFFD.
  for (const cap of [5, 6, 7]) {
    const utf8Collector = createBoundedTextCollector(cap);
    utf8Collector.push('abcd😀tail');
    assert.equal(utf8Collector.bytes, cap);
    assert.equal(utf8Collector.truncated, true);
    assert.equal(utf8Collector.text(), 'abcd\n...(truncated)');
    assert.equal(utf8Collector.text().includes('\uFFFD'), false);
  }
  const emojiOnly = createBoundedTextCollector(2);
  emojiOnly.push('😀');
  assert.equal(emojiOnly.text(), '...(truncated)');
  // Truncated Buffer slice must not retain or alias the caller's oversized backing Buffer.
  const huge = Buffer.alloc(64 * 1024, 0x41);
  const detachedCollector = createBoundedTextCollector(8);
  detachedCollector.push(huge);
  huge.fill(0x5a);
  assert.equal(detachedCollector.text(), 'AAAAAAAA\n...(truncated)');
  assert.throws(() => createBoundedTextCollector(-1), /maxBytes must be a nonnegative safe integer/);
});

test('shared path, abortable sleep, and fail-fast parallel helpers behave safely', async () => {
  assert.equal(runParallelFailFast, sharedRunParallelFailFast);
  assert.equal(isPathWithin('/repo', '/repo'), true);
  assert.equal(isPathWithin('/repo', '/repo/src/A.sol'), true);
  assert.equal(isPathWithin('/repo', '/repo-other/A.sol'), false);
  assert.equal(isPathWithin('/repo', '/etc/passwd'), false);
  assert.equal(isPathWithin(null, '/anywhere'), false);
  assert.equal(isPathWithin(undefined, '/anywhere'), false);
  assert.equal(isPathWithin('', '/anywhere'), false);
  assert.equal(isPathWithin('/repo', ''), false);

  const values = await sharedRunParallelFailFast([
    async () => {
      await sleepAbortable(10);
      return 'first';
    },
    async () => 'second',
  ]);
  assert.deepEqual(values, ['first', 'second']);

  const ac = new AbortController();
  const started = Date.now();
  const sleeping = sleepAbortable(5_000, ac.signal);
  setTimeout(() => ac.abort(new Error('wake')), 15);
  await sleeping;
  assert.ok(Date.now() - started < 1_000, 'sleepAbortable must exit immediately on abort');

  const dir = await mkdtemp(resolve(tmpdir(), 'ava-consumer-nested-artifacts-'));
  try {
    const { mkdir } = await import('node:fs/promises');
    await mkdir(resolve(dir, 'artifacts'), { recursive: true });
    await writeFile(resolve(dir, 'artifacts/ignored.js'), "import 'forbidden';\n");
    await mkdir(resolve(dir, 'src/artifacts'), { recursive: true });
    await writeFile(resolve(dir, 'src/artifacts/bad.js'), "import 'forbidden';\n");
    await assert.rejects(
      () => inspectConsumerDirectory(dir),
      /Unexpected dependency: forbidden/,
      'only top-level artifacts/ may be skipped during consumer inspection',
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('shared signal helpers abort once, report repeat signals, and escalate stuck children to SIGKILL', async () => {
  const controller = new AbortController();
  const seen = [];
  const signals = installSignalAbort(controller, (sig, isFirst) => seen.push([sig, isFirst]));
  try {
    process.emit('SIGTERM', 'SIGTERM');
    assert.equal(controller.signal.aborted, true);
    assert.equal(controller.signal.reason.signal, 'SIGTERM');
    assert.equal(signals.signal, 'SIGTERM');
    process.emit('SIGINT', 'SIGINT');
    assert.equal(signals.signal, 'SIGTERM');
    assert.deepEqual(seen, [['SIGTERM', true], ['SIGINT', false]]);
  } finally {
    signals.dispose();
  }

  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const child = spawn(
    process.execPath,
    ['-e', 'process.on("SIGTERM", () => {}); process.stdout.write("ready\\n"); setInterval(() => {}, 1000);'],
    { stdio: ['ignore', 'pipe', 'ignore'], detached: true },
  );
  await once(child.stdout, 'data');
  const closed = once(child, 'close');
  const cancel = stopProcessGroupWithEscalation(child, 'SIGTERM', 100);
  const [, exitSignal] = await closed;
  cancel();
  assert.equal(exitSignal, 'SIGKILL');
});

async function assertProcessReaped(pid, label) {
  const deadline = Date.now() + 500;
  while (Date.now() <= deadline) {
    try {
      process.kill(pid, 0);
    } catch (error) {
      if (error?.code === 'ESRCH') return;
      throw error;
    }
    await new Promise(done => setTimeout(done, 10));
  }
  assert.fail(`expected ${label} pid ${pid} to be reaped (ESRCH)`);
}

test('stopProcessGroupWithEscalation escalates to SIGKILL when a grandchild keeps stdio open after parent exits', async () => {
  const { spawn } = await import('node:child_process');
  const { once } = await import('node:events');
  const child = spawn(
    process.execPath,
    [
      '-e',
      `const { spawn } = require('node:child_process');
       const gc = spawn(process.execPath, ['-e', 'process.on("SIGTERM", () => {}); console.log(process.pid); setInterval(() => {}, 1000);'], { stdio: ['ignore', 'inherit', 'inherit'] });
       process.on('SIGTERM', () => process.exit(0));
       setInterval(() => {}, 1000);`,
    ],
    { stdio: ['ignore', 'pipe', 'pipe'], detached: true },
  );
  let output = '';
  const grandchildReady = new Promise((resolveReady, rejectReady) => {
    child.stdout.on('data', chunk => {
      output += chunk.toString('utf8');
      if (!output.includes('\n')) return;
      const line = output.split('\n')[0]?.trim();
      if (line && /^\d+$/.test(line)) resolveReady(Number(line));
    });
    child.once('error', rejectReady);
    child.once('close', () => rejectReady(new Error('child closed before grandchild printed pid')));
  });
  child.stderr.resume();
  try {
    const grandchildPid = await grandchildReady;
    const closed = once(child, 'close');
    const started = Date.now();
    const cancel = stopProcessGroupWithEscalation(child, 'SIGTERM', 100);
    let timeoutHandle;
    const timeoutPromise = new Promise((_, reject) => {
      timeoutHandle = setTimeout(() => reject(new Error('close timed out waiting for SIGKILL escalation')), 3_000);
      timeoutHandle.unref?.();
    });
    let exitCode;
    try {
      [exitCode] = await Promise.race([closed, timeoutPromise]);
    } finally {
      clearTimeout(timeoutHandle);
      cancel();
    }
    assert.equal(exitCode, 0, 'parent should have exited on SIGTERM before SIGKILL escalated to grandchild');
    assert.ok(Date.now() - started < 2_500, 'close should resolve shortly after escalation');
    await assertProcessReaped(grandchildPid, 'grandchild');
  } finally {
    signalProcessGroup(child, 'SIGKILL');
  }
});

test('consumer import audits inspect .js, .mjs, .cjs, .mts, and .cts files for forbidden imports', async () => {
  for (const [ext, relativeSource, monorepoSource] of [
    ['.js', "import x from '../../secret.js';\nexport { x };\n", "import x from '@ava-protocol/internal';\nexport { x };\n"],
    ['.mjs', "import x from '../../secret.mjs';\nexport { x };\n", "import x from '@ava-protocol/internal';\nexport { x };\n"],
    ['.cjs', "const x = require('../../secret.cjs');\nmodule.exports = x;\n", "const x = require('child_process');\nmodule.exports = x;\n"],
    ['.mts', "import x from '../../secret.mts';\nexport { x };\n", "import x from '@ava-protocol/internal';\nexport { x };\n"],
    ['.cts', "const x = require('../../secret.cts');\nexport { x };\n", "const x = require('child_process');\nexport { x };\n"],
  ]) {
    const relDir = await mkdtemp(resolve(tmpdir(), 'ava-consumer-rel-'));
    const pkgDir = await mkdtemp(resolve(tmpdir(), 'ava-consumer-pkg-'));
    try {
      await writeFile(resolve(relDir, `bad${ext}`), relativeSource);
      await writeFile(resolve(pkgDir, `bad${ext}`), monorepoSource);
      await assert.rejects(
        () => inspectConsumerDirectory(relDir),
        /Import escapes consumer/,
        `inspectConsumerDirectory must reject escaping relative import in ${ext}`,
      );
      await assert.rejects(
        () => inspectConsumerDirectory(pkgDir),
        /Unexpected dependency/,
        `inspectConsumerDirectory must reject forbidden package import in ${ext}`,
      );
      await assert.rejects(
        () => assertIndependentSdkImports(relDir),
        /Consumer relative import escapes its project/,
        `assertIndependentSdkImports must reject escaping relative import in ${ext}`,
      );
      await assert.rejects(
        () => assertIndependentSdkImports(pkgDir),
        /Unsupported consumer import/,
        `assertIndependentSdkImports must reject forbidden package import in ${ext}`,
      );
    } finally {
      await rm(relDir, { recursive: true, force: true });
      await rm(pkgDir, { recursive: true, force: true });
    }
  }
});

test('check_contract_app aborts sibling commands on first failure and respects AbortSignal', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-contract-abort-'));
  try {
    const marker = resolve(dir, 'sibling-stopped.txt');
    const siblingReady = resolve(dir, 'sibling-ready.txt');
    const siblingLog = resolve(dir, 'sibling.log');
    const failLog = resolve(dir, 'fail.log');
    let siblingPid;
    await assert.rejects(
      runParallelFailFast([
        signal => runManagedCommand(
          process.execPath,
          ['-e', `const fs = require("node:fs"); let tries = 0; const timer = setInterval(() => { if (!fs.existsSync(${JSON.stringify(siblingReady)}) && ++tries < 500) return; clearInterval(timer); console.error("boom"); process.exit(2); }, 10);`],
          { cwd: dir, logPath: failLog, signal },
        ),
        signal => runManagedCommand(
          process.execPath,
          ['-e', `const fs = require("node:fs"); process.on("SIGTERM", () => { fs.writeFileSync(${JSON.stringify(marker)}, "stopped"); process.exit(0); }); fs.writeSync(1, process.pid + "\\n"); fs.writeFileSync(${JSON.stringify(siblingReady)}, "ready"); setInterval(() => {}, 1000);`],
          { cwd: dir, logPath: siblingLog, signal },
        ),
      ]),
      error => String(error).includes(failLog),
    );
    assert.equal(existsSync(siblingReady), true, 'sibling must install SIGTERM handler before peer fails');
    assert.equal(await readFile(marker, 'utf8'), 'stopped');
    siblingPid = Number((await readFile(siblingLog, 'utf8')).trim());
    assert.ok(Number.isInteger(siblingPid) && siblingPid > 0);
    await assertProcessReaped(siblingPid, 'sibling');

    const externalAbort = new AbortController();
    const cancelMarker = resolve(dir, 'cancelled.txt');
    const cancelLog = resolve(dir, 'cancel.log');
    externalAbort.abort(new Error('Contract app check interrupted (SIGTERM)'));
    await assert.rejects(
      runManagedCommand(
        process.execPath,
        ['-e', `require("node:fs").writeFileSync(${JSON.stringify(cancelMarker)}, "ran");`],
        { cwd: dir, logPath: cancelLog, signal: externalAbort.signal },
      ),
      /Contract app check interrupted \(SIGTERM\)/,
    );
    assert.equal(existsSync(cancelMarker), false);
    assert.equal(existsSync(cancelLog), false);

    // Abort an in-flight command using the specified signal name.
    const liveAbort = new AbortController();
    const liveReady = resolve(dir, 'live-ready.txt');
    const liveStopped = resolve(dir, 'live-stopped.txt');
    const running = runManagedCommand(
      process.execPath,
      ['-e', `const fs = require("node:fs"); process.on("SIGINT", () => { fs.writeFileSync(${JSON.stringify(liveStopped)}, "sigint"); process.exit(0); }); fs.writeFileSync(${JSON.stringify(liveReady)}, "ready"); setInterval(() => {}, 1000);`],
      { cwd: dir, signal: liveAbort.signal, getSignalName: () => 'SIGINT' },
    );
    running.catch(() => {});
    try {
      for (let i = 0; i < 200 && !existsSync(liveReady); i += 1) {
        await new Promise(done => setTimeout(done, 10));
      }
      assert.equal(existsSync(liveReady), true, 'child must install SIGINT handler before abort');
      liveAbort.abort(new Error('Contract app check interrupted (SIGINT)'));
      await assert.rejects(running, /Contract app check interrupted \(SIGINT\)/);
      assert.equal(await readFile(liveStopped, 'utf8'), 'sigint');
    } finally {
      if (!liveAbort.signal.aborted) liveAbort.abort(new Error('test cleanup'));
      await running.catch(() => {});
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('loadCoreArtifacts reports accurate build hints for missing non-src fixtures', async () => {
  await assert.rejects(
    localCoreHarness.loadCoreArtifacts(['NonExistentFixtureForHintTest']),
    error => /Run "forge build" once/.test(error.message),
  );
  if (!existsSync(resolve(localCoreHarness.BUILD_OUT, 'PermissiveApplicationModule.sol/PermissiveApplicationModule.json'))) {
    await assert.rejects(
      localCoreHarness.loadCoreArtifacts(['PermissiveApplicationModule']),
      error => /Run "forge build src script test\/helpers\/PermissiveApplicationModule\.sol" once/.test(error.message),
    );
  }
});

test('withTempScope signal shutdown invokes process.exit before returning or rethrowing to caller', async () => {
  const parent = await mkdtemp(resolve(tmpdir(), 'ava-harness-exit-order-'));
  const origExit = process.exit;
  try {
    for (const [label, sig, expectedCode, extraOpts] of [
      ['clean-cleanup', 'SIGINT', 130, {}],
      ['failing-cleanup', 'SIGTERM', 143, {
        removeDir: async (dir, opts) => {
          await rm(dir, opts);
          throw new Error('synthetic removeDir failure');
        },
      }],
    ]) {
      const events = [];
      process.exit = (code) => {
        events.push(`exit:${code}`);
        return undefined;
      };
      const scopePromise = localCoreHarness.withTempScope(
        resolve(parent, label),
        async (_spawned, _runDir, signal) => {
          await new Promise((_resolve, reject) => {
            signal.addEventListener('abort', () => reject(signal.reason), { once: true });
            queueMicrotask(() => process.emit(sig, sig));
          });
        },
        extraOpts,
      );
      await scopePromise.then(
        () => events.push('caller:resolved'),
        () => events.push('caller:rejected'),
      );
      assert.deepEqual(events, [`exit:${expectedCode}`, 'caller:rejected'], `${label} must invoke process.exit before caller observes settlement`);
    }
  } finally {
    process.exit = origExit;
    await rm(parent, { recursive: true, force: true });
  }
});

test('rustc_remap_wrapper.sh prepends remap prefixes for both --crate-name and --crate-name=<name>', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-remap-wrapper-'));
  const echoRustc = resolve(dir, 'echo-rustc.sh');
  const wrapper = resolve(root, 'scripts/rustc_remap_wrapper.sh');
  try {
    const { chmod } = await import('node:fs/promises');
    await writeFile(echoRustc, '#!/bin/sh\nprintf "%s\\n" "$@"\n');
    await chmod(echoRustc, 0o755);
    const env = {
      ...process.env,
      AVA_REAL_RUSTC: echoRustc,
      AVA_RUST_REMAP_ARGS: '--remap-path-prefix=/a=/b\x1f--remap-path-prefix=/c=/d',
    };
    const split = await execFileAsync('sh', [wrapper, '--crate-name', 'ava_custody', '--edition', '2021'], { env });
    assert.deepEqual(split.stdout.trim().split('\n'), [
      '--remap-path-prefix=/a=/b',
      '--remap-path-prefix=/c=/d',
      '--crate-name',
      'ava_custody',
      '--edition',
      '2021',
    ]);
    const equalsForm = await execFileAsync('sh', [wrapper, '--crate-name=ava_custody', '--edition', '2021'], { env });
    assert.deepEqual(equalsForm.stdout.trim().split('\n'), [
      '--remap-path-prefix=/a=/b',
      '--remap-path-prefix=/c=/d',
      '--crate-name=ava_custody',
      '--edition',
      '2021',
    ]);
    const probe = await execFileAsync('sh', [wrapper, '--crate-name=ava_custody', '--print', 'cfg'], { env });
    assert.deepEqual(probe.stdout.trim().split('\n'), ['--crate-name=ava_custody', '--print', 'cfg']);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('runCommandCapture rejects on abort even when child exits with code 0', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-run-capture-abort-'));
  const readyFile = resolve(dir, 'ready');
  const controller = new AbortController();
  const spawned = [];
  const abortReason = new Error('aborted command capture');
  try {
    const running = runCommandCapture(
      process.execPath,
      [
        '-e',
        `const fs = require('node:fs');
         process.on('SIGTERM', () => process.exit(0));
         fs.writeFileSync(${JSON.stringify(readyFile)}, 'ready');
         setInterval(() => {}, 1000);`,
      ],
      { cwd: dir, signal: controller.signal, spawned },
    );
    running.catch(() => {});
    try {
      for (let i = 0; i < 200 && !existsSync(readyFile); i += 1) {
        await new Promise(done => setTimeout(done, 10));
      }
      assert.equal(existsSync(readyFile), true, 'child must install SIGTERM handler before abort');
      controller.abort(abortReason);
      await assert.rejects(running, err => err === abortReason);
      assert.equal(spawned.length, 0);
    } finally {
      if (!controller.signal.aborted) controller.abort(new Error('test cleanup'));
      await running.catch(() => {});
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('throwIfAborted and runParallelFailFast([], { signal }) reject pre-aborted signals', async () => {
  assert.doesNotThrow(() => throwIfAborted(undefined, 'fallback'));
  assert.doesNotThrow(() => throwIfAborted(new AbortController().signal, 'fallback'));

  const errReason = new Error('explicit reason');
  const errAc = new AbortController();
  errAc.abort(errReason);
  assert.throws(() => throwIfAborted(errAc.signal, 'fallback'), err => err === errReason);

  const strAc = new AbortController();
  strAc.abort('non-error reason');
  assert.throws(() => throwIfAborted(strAc.signal, 'fallback message'), err => err instanceof Error && err.message === 'fallback message');

  await assert.rejects(() => sharedRunParallelFailFast([], { signal: errAc.signal }), err => err === errReason);
  await assert.rejects(
    () => sharedRunParallelFailFast([], { signal: strAc.signal }),
    err => err instanceof Error && err.message === 'Parallel execution aborted',
  );
  assert.deepEqual(await sharedRunParallelFailFast([]), []);
});

test('parseConsumerArgs handles default, lifecycle, profiles, --all-modes, both, and conflicts', () => {
  assert.deepEqual(parseConsumerArgs([], {}), {
    allModes: false,
    profileMode: false,
    ruleLifecycleMode: false,
    includeRuleLifecycle: false,
  });
  assert.deepEqual(parseConsumerArgs([], { AVA_WORK_ORDER_RULE_LIFECYCLE: '1' }), {
    allModes: false,
    profileMode: false,
    ruleLifecycleMode: true,
    includeRuleLifecycle: true,
  });
  assert.deepEqual(parseConsumerArgs([], { AVA_WORK_ORDER_PROFILES: '1' }), {
    allModes: false,
    profileMode: true,
    ruleLifecycleMode: false,
    includeRuleLifecycle: false,
  });
  assert.deepEqual(parseConsumerArgs(['--all-modes'], {}), {
    allModes: true,
    profileMode: false,
    ruleLifecycleMode: false,
    includeRuleLifecycle: true,
  });
  assert.deepEqual(parseConsumerArgs(['--all-modes'], { AVA_WORK_ORDER_RULE_LIFECYCLE: 'both' }), {
    allModes: true,
    profileMode: false,
    ruleLifecycleMode: false,
    includeRuleLifecycle: true,
  });
  assert.deepEqual(parseConsumerArgs([], { AVA_WORK_ORDER_RULE_LIFECYCLE: 'both' }), {
    allModes: true,
    profileMode: false,
    ruleLifecycleMode: false,
    includeRuleLifecycle: true,
  });
  assert.throws(
    () => parseConsumerArgs(['--all-modes'], { AVA_WORK_ORDER_RULE_LIFECYCLE: '1' }),
    /--all-modes cannot be combined with AVA_WORK_ORDER_RULE_LIFECYCLE=1/,
  );
  assert.throws(
    () => parseConsumerArgs(['--all-modes'], { AVA_WORK_ORDER_RULE_LIFECYCLE: '0' }),
    /--all-modes cannot be combined with AVA_WORK_ORDER_RULE_LIFECYCLE=0/,
  );
  assert.throws(
    () => parseConsumerArgs(['--all-modes'], { AVA_WORK_ORDER_PROFILES: '1' }),
    /AVA_WORK_ORDER_PROFILES=1/,
  );
  assert.throws(
    () => parseConsumerArgs([], { AVA_WORK_ORDER_RULE_LIFECYCLE: 'both', AVA_WORK_ORDER_PROFILES: '1' }),
    /AVA_WORK_ORDER_PROFILES=1/,
  );
  assert.throws(
    () => parseConsumerArgs([], { AVA_WORK_ORDER_RULE_LIFECYCLE: '1', AVA_WORK_ORDER_PROFILES: '1' }),
    /AVA_WORK_ORDER_PROFILES=1/,
  );
  assert.throws(() => parseConsumerArgs(['--unknown'], {}), /Unknown option/);
  for (const badLifecycle of ['2', 'true', 'yes', ' 1', '0 ']) {
    assert.throws(
      () => parseConsumerArgs([], { AVA_WORK_ORDER_RULE_LIFECYCLE: badLifecycle }),
      /AVA_WORK_ORDER_RULE_LIFECYCLE/,
      `Expected invalid lifecycle env "${badLifecycle}" to fail closed`,
    );
  }
  for (const badProfiles of ['2', 'true', 'yes', ' 1', '0 ']) {
    assert.throws(
      () => parseConsumerArgs([], { AVA_WORK_ORDER_PROFILES: badProfiles }),
      /AVA_WORK_ORDER_PROFILES/,
      `Expected invalid profiles env "${badProfiles}" to fail closed`,
    );
  }
  assert.deepEqual(parseConsumerArgs([], { AVA_WORK_ORDER_RULE_LIFECYCLE: '0', AVA_WORK_ORDER_PROFILES: '0' }), {
    allModes: false,
    profileMode: false,
    ruleLifecycleMode: false,
    includeRuleLifecycle: false,
  });
});

test('runManagedCommand streams large output to logPath and supports omitted logPath', async () => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-managed-stream-'));
  try {
    const logPath = resolve(dir, 'stream.log');
    await runManagedCommand(
      process.execPath,
      ['-e', 'process.stdout.write("A".repeat(200000)); process.stderr.write("B".repeat(50000));'],
      { cwd: dir, logPath },
    );
    const written = await readFile(logPath, 'utf8');
    assert.equal(written.length, 250_000);
    assert.equal(written.includes('A'.repeat(100)), true);
    assert.equal(written.includes('B'.repeat(100)), true);

    // Omitted logPath drains stdio cleanly without throwing.
    await runManagedCommand(
      process.execPath,
      ['-e', 'process.stdout.write("C".repeat(200000)); process.stderr.write("D".repeat(50000));'],
      { cwd: dir },
    );

    // Failing command with logPath flushes stream before rejecting and reports logPath.
    const failLog = resolve(dir, 'fail-stream.log');
    await assert.rejects(
      runManagedCommand(
        process.execPath,
        ['-e', 'process.stderr.write("fatal-marker"); process.exit(3);'],
        { cwd: dir, logPath: failLog },
      ),
      err => String(err).includes(failLog),
    );
    assert.equal(await readFile(failLog, 'utf8'), 'fatal-marker');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('withTempScope merges processGroup=false before calling stopChild on duplicate child entries', async () => {
  const parent = await mkdtemp(resolve(tmpdir(), 'ava-harness-pg-merge-'));
  const origKill = process.kill;
  const killedPids = [];
  process.kill = (pid, sig) => {
    killedPids.push([pid, sig]);
    return true;
  };
  try {
    const fakeChild = Object.assign(new EventEmitter(), {
      pid: 424242,
      exitCode: null,
      signalCode: null,
      kill(sig) {
        killedPids.push([this.pid, sig]);
        this.exitCode = 0;
        queueMicrotask(() => this.emit('close', 0, null));
        return true;
      },
    });
    await localCoreHarness.withTempScope(resolve(parent, 'dup'), async spawned => {
      spawned.push({ child: fakeChild, processGroup: true });
      spawned.push({ child: fakeChild, processGroup: false });
    });
    assert.equal(killedPids.some(([pid]) => pid === -424242), false, 'must not signal negative pgid when merged processGroup is false');
    assert.equal(killedPids.some(([pid, sig]) => pid === 424242 && sig === 'SIGTERM'), true);
  } finally {
    process.kill = origKill;
    await rm(parent, { recursive: true, force: true });
  }
});
