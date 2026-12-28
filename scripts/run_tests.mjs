import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readdir, stat } from 'node:fs/promises';
import { availableParallelism } from 'node:os';
import { relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installSignalAbort, isMainModule, signalProcessGroup, stopProcessGroupWithEscalation } from './script-helpers.mjs';
import { beginTestArtifacts } from './test-artifacts.mjs';

const FLAGS_WITH_VALUE = new Set([
  '--test-name-pattern',
  '--test-skip-pattern',
  '--test-reporter',
  '--test-reporter-destination',
  '--test-shard',
  '--test-timeout',
  '--test-concurrency',
  '--test-coverage-branches',
  '--test-coverage-functions',
  '--test-coverage-lines',
  '--test-coverage-include',
  '--test-coverage-exclude',
  '--test-rerun-failures',
  '--test-isolation',
  '--test-global-setup',
  '--import',
  '--require',
  '-r',
  '--loader',
  '--conditions',
  '-C',
  '--env-file',
  '--env-file-if-exists',
]);

export function hasExplicitTestTargets(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--') return i + 1 < args.length;
    if (arg.startsWith('-')) {
      if (!arg.includes('=') && FLAGS_WITH_VALUE.has(arg)) i += 1;
      continue;
    }
    return true;
  }
  return false;
}

if (isMainModule(import.meta.url)) {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const artifactsRun = await beginTestArtifacts(root);
  const runnerAbort = new AbortController();
  let child = null;
  let cancelEscalation = null;
  const signals = installSignalAbort(runnerAbort, (sig, isFirst) => {
    if (!child) return;
    if (isFirst) {
      cancelEscalation = stopProcessGroupWithEscalation(child, sig, 3_000);
    } else {
      cancelEscalation?.();
      signalProcessGroup(child, 'SIGKILL');
    }
  });
  const output = artifactsRun.directory;
  let passed = false;
  try {
    console.log(`Disposable test deployments: ${output}`);
    const args = process.argv.slice(2);
    const selected = hasExplicitTestTargets(args);
    let orderedFiles = [];
    if (!selected) {
      const testDirs = ['packages/ava-sdk/test', 'packages/ava-agent-sdk/test', 'packages/ava-service/test', 'test/release'];
      const files = (await Promise.all(testDirs.map(async directory => {
        const dirPath = resolve(root, directory);
        const entries = await readdir(dirPath, { recursive: true, withFileTypes: true });
        return entries
          .filter(entry => entry.isFile() && /\.test\.(ts|mjs)$/.test(entry.name))
          .map(entry => {
            const full = resolve(entry.parentPath, entry.name);
            return { full, rel: relative(dirPath, full) };
          })
          .filter(({ rel }) => rel.split(sep).every(part => !part.startsWith('.')))
          .map(({ full }) => full);
      }))).flat();
      // Start the longest suites first in descending priority order so one late build does not hold up the rest of the run.
      const heavyOrder = [
        resolve(root, 'test/release/contracts-source-compat.test.mjs'),
        resolve(root, 'test/release/runtime-build.test.mjs'),
        resolve(root, 'test/release/runtime-build-remap-config.test.mjs'),
        resolve(root, 'test/release/runtime-build-cargo-include.test.mjs'),
        resolve(root, 'test/release/runtime-build-cargo-parity.test.mjs'),
        resolve(root, 'test/release/verify-public-testnet.test.mjs'),
        resolve(root, 'packages/ava-service/test/finality-and-service-hardening.test.ts'),
        resolve(root, 'test/release/decisions-agent-example.test.mjs'),
        resolve(root, 'packages/ava-service/test/custody.test.ts'),
        resolve(root, 'packages/ava-service/test/cli.test.ts'),
        resolve(root, 'packages/ava-service/test/hardening-regressions.test.ts'),
        resolve(root, 'test/release/test-artifacts.test.mjs'),
        resolve(root, 'packages/ava-sdk/test/explain.test.ts'),
        resolve(root, 'packages/ava-service/test/transactions.test.ts'),
        resolve(root, 'test/release/scripts-edge-cases.test.mjs'),
        resolve(root, 'packages/ava-service/test/explain-impact.test.ts'),
        resolve(root, 'test/release/test-runner.test.mjs'),
      ];
      const heavyPriority = new Map(heavyOrder.map((file, idx) => [file, heavyOrder.length - idx]));
      const sized = await Promise.all(files.map(async file => ({
        file,
        priority: heavyPriority.get(file) ?? 0,
        size: await stat(file).then(info => info.size, () => 0),
      })));
      sized.sort((a, b) => (b.priority - a.priority) || (b.size - a.size) || a.file.localeCompare(b.file));
      orderedFiles = sized.map(item => item.file);
    }
    if (runnerAbort.signal.aborted) {
      process.exitCode = signals.signal === 'SIGINT' ? 130 : 143;
    } else {
      const defaultConcurrency = String(Math.max(1, Math.min(8, availableParallelism())));
      child = spawn(
        process.execPath,
        ['--import', 'tsx', '--test', `--test-concurrency=${process.env.AVA_TEST_CONCURRENCY || defaultConcurrency}`, ...args, ...orderedFiles],
        { cwd: root, env: { ...process.env, AVA_TEST_OUTPUT_ROOT: output }, stdio: 'inherit', detached: true },
      );
      const [code] = await once(child, 'close');
      passed = code === 0 && !signals.signal;
      process.exitCode = signals.signal
        ? (signals.signal === 'SIGINT' ? 130 : 143)
        : (code ?? 1);
    }
  } finally {
    cancelEscalation?.();
    signals.dispose();
    await artifactsRun.finish(passed);
    if (passed) {
      console.log(artifactsRun.owned
        ? 'Disposable test deployments removed after the complete suite passed.'
        : `Checks completed in caller-owned artifacts: ${output}`);
    }
  }
}
