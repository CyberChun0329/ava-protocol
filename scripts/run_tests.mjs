import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, realpathSync } from 'node:fs';
import { readdir, stat } from 'node:fs/promises';
import { availableParallelism } from 'node:os';
import { relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { installSignalAbort, signalProcessGroup, stopProcessGroupWithEscalation } from './script-helpers.mjs';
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

if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const artifactsRun = await beginTestArtifacts(root);
  const output = artifactsRun.directory;
  console.log(`Disposable test deployments: ${output}`);
  let passed = false;
  try {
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
          .map(({ full }) => full)
          .sort();
      }))).flat();
      // Start the longest suites first so one late build does not hold up the rest of the run.
      const heavyFirst = new Set([
        resolve(root, 'test/release/runtime-build.test.mjs'),
        resolve(root, 'test/release/decisions-agent-example.test.mjs'),
        resolve(root, 'packages/ava-service/test/custody.test.ts'),
        resolve(root, 'packages/ava-service/test/offchain-service.test.ts'),
        resolve(root, 'packages/ava-service/test/delegation-anvil.test.ts'),
        resolve(root, 'packages/ava-service/test/query.test.ts'),
        resolve(root, 'packages/ava-service/test/custody-profile.test.ts'),
      ]);
      const sized = await Promise.all(files.map(async file => ({
        file,
        priority: heavyFirst.has(file) ? 1 : 0,
        size: await stat(file).then(info => info.size, () => 0),
      })));
      sized.sort((a, b) => (b.priority - a.priority) || (b.size - a.size) || a.file.localeCompare(b.file));
      orderedFiles = sized.map(item => item.file);
    }
    const defaultConcurrency = String(Math.max(1, Math.min(6, availableParallelism())));
    const child = spawn(
      process.execPath,
      ['--import', 'tsx', '--test', `--test-concurrency=${process.env.AVA_TEST_CONCURRENCY || defaultConcurrency}`, ...args, ...orderedFiles],
      { cwd: root, env: { ...process.env, AVA_TEST_OUTPUT_ROOT: output }, stdio: 'inherit', detached: true },
    );
    const runnerAbort = new AbortController();
    let cancelEscalation = null;
    const signals = installSignalAbort(runnerAbort, (sig, isFirst) => {
      if (isFirst) {
        cancelEscalation = stopProcessGroupWithEscalation(child, sig, 3_000);
      } else {
        cancelEscalation?.();
        signalProcessGroup(child, 'SIGKILL');
      }
    });
    try {
      const [code] = await once(child, 'close');
      passed = code === 0 && !signals.signal;
      process.exitCode = signals.signal
        ? (signals.signal === 'SIGINT' ? 130 : 143)
        : (code ?? 1);
    } finally {
      cancelEscalation?.();
      signals.dispose();
    }
  } finally {
    await artifactsRun.finish(passed);
    if (passed) {
      console.log(artifactsRun.owned
        ? 'Disposable test deployments removed after the complete suite passed.'
        : `Checks completed in caller-owned artifacts: ${output}`);
    }
  }
}
