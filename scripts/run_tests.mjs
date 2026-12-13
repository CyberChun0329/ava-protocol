import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readdir, stat } from 'node:fs/promises';
import { availableParallelism } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beginTestArtifacts } from './test-artifacts.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const artifactsRun = await beginTestArtifacts(root);
const output = artifactsRun.directory;
console.log(`Disposable test deployments: ${output}`);
let passed = false;
try {
  const args = process.argv.slice(2);
  const selected = args.some(arg => !arg.startsWith('-') && /\.test\.(ts|mjs)$/.test(arg));
  let orderedFiles = [];
  if (!selected) {
    const testDirs = ['packages/ava-sdk/test', 'packages/ava-agent-sdk/test', 'packages/ava-service/test', 'test/release'];
    const files = (await Promise.all(testDirs.map(async directory =>
      (await readdir(resolve(root, directory)))
        .filter(name => /\.test\.(ts|mjs)$/.test(name))
        .sort()
        .map(name => resolve(root, directory, name))))).flat();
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
  let interrupted = false;
  const stop = signal => {
    interrupted = true;
    try { process.kill(-child.pid, signal); } catch (error) { if (error.code !== 'ESRCH') throw error; }
  };
  const interrupt = () => stop('SIGINT');
  const terminate = () => stop('SIGTERM');
  process.once('SIGINT', interrupt);
  process.once('SIGTERM', terminate);
  try {
    const [code] = await once(child, 'close');
    passed = code === 0 && !interrupted;
    process.exitCode = interrupted ? 130 : code ?? 1;
  } finally {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', terminate);
  }
} finally {
  await artifactsRun.finish(passed);
  if (passed) {
    console.log(artifactsRun.owned
      ? 'Disposable test deployments removed after the complete suite passed.'
      : `Checks completed in caller-owned artifacts: ${output}`);
  }
}
