import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { cp, mkdir } from 'node:fs/promises';
import { basename, resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildRuntimeUnlocked, killActiveToolChildren, withBuildLock, WORKSPACE_PACKAGES } from './build_runtime.mjs';
import {
  assertNotSymlinkSync,
  createBoundedTextCollector,
  formatTarballName,
  installSignalAbort,
  runParallelFailFast,
  signalProcessGroup,
  stopProcessGroupWithEscalation,
} from './script-helpers.mjs';
import { assertArtifactCapacity } from './test-artifacts.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const destination = resolve(root, '.local/sdk-artifacts');
const tarballName = dir => {
  const pkg = JSON.parse(readFileSync(resolve(root, 'packages', dir, 'package.json'), 'utf8'));
  return formatTarballName(pkg, `packages/${dir}/package.json`);
};
const packages = WORKSPACE_PACKAGES;
const expected = [...packages, 'ava-contracts'].map(tarballName);
const abortController = new AbortController();
const activePackChildren = new Set();
let staging = null;
let promoted = false;
const cleanupStagingSync = () => {
  if (!promoted && staging) {
    try { rmSync(staging, { recursive: true, force: true }); } catch {}
  }
};
const destinationExists = () => {
  try {
    const destStat = lstatSync(destination);
    if (destStat.isSymbolicLink() || !destStat.isDirectory()) {
      throw new Error(`SDK artifact destination must be a regular directory (not a symlink or file): ${destination}`);
    }
    return true;
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
};
async function runPackCommand(args, { cwd, env, signal }) {
  if (signal?.aborted) throw signal.reason ?? new Error('SDK packaging aborted');
  const child = spawn('npm', args, {
    cwd,
    env,
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  activePackChildren.add(child);
  const stdout = [];
  const stderr = createBoundedTextCollector(16_384);
  child.stdout.on('data', chunk => stdout.push(chunk));
  child.stderr.on('data', chunk => stderr.push(chunk));
  let cancelEscalation = null;
  const onAbort = () => {
    const sig = signal?.reason?.signal === 'SIGINT' ? 'SIGINT' : 'SIGTERM';
    cancelEscalation = stopProcessGroupWithEscalation(child, sig, 3_000);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  let status;
  let exitSignal;
  try {
    [status, exitSignal] = await once(child, 'close');
  } catch (error) {
    throw new Error(`npm pack failed to execute: ${error.message}`, { cause: error });
  } finally {
    cancelEscalation?.();
    signal?.removeEventListener('abort', onAbort);
    activePackChildren.delete(child);
  }
  if (signal?.aborted) throw signal.reason ?? new Error('SDK packaging aborted');
  if (status !== 0) {
    const reason = exitSignal ? `signal ${exitSignal}` : `exit ${status}`;
    const detail = stderr.text().trim();
    throw new Error(`npm pack failed (${reason}${detail ? `: ${detail}` : ''})`);
  }
  return Buffer.concat(stdout).toString('utf8');
}
const signals = installSignalAbort(abortController, (_sig, isFirst) => {
  if (!isFirst) {
    killActiveToolChildren('SIGKILL');
    for (const child of activePackChildren) signalProcessGroup(child, 'SIGKILL');
  }
});
try {
  // Hold the runtime build lock across capacity checks, build, packing, and destination promotion.
  await withBuildLock(root, async () => {
    await assertArtifactCapacity(root);
    mkdirSync(resolve(root, '.local'), { recursive: true });
    if (destinationExists()) {
      const files = readdirSync(destination);
      if (files.some(file => !expected.includes(file))) {
        throw new Error('Preserve unexpected files in the SDK artifact directory before replacing the generated set');
      }
    }
    staging = mkdtempSync(resolve(root, '.local/sdk-artifacts-stage-'));
    const previous = `${staging}-previous`;
    const packDir = async (cwd, cacheKey, signal = abortController.signal) => {
      const stdout = await runPackCommand(['pack', '--ignore-scripts', '--json', '--pack-destination', staging], {
        cwd,
        signal,
        env: { ...process.env, npm_config_cache: resolve(root, '.tmp/npm-cache', cacheKey) },
      });
      return JSON.parse(stdout).map(({ filename, size, integrity }) => ({ filename, size, integrity }));
    };
    try {
      // Package the checked-out Solidity sources in parallel with the runtime build.
      const contracts = resolve(staging, 'contracts');
      const assertNoSymlink = path => assertNotSymlinkSync(path, 'Contract source distribution');
      const stageContracts = async (signal) => {
        await cp(resolve(root, 'packages/ava-contracts'), contracts, {
          recursive: true,
          filter: path => {
            assertNoSymlink(path);
            return true;
          },
        });
        const sources = resolve(root, 'src');
        const scriptDir = resolve(root, 'script');
        assertNoSymlink(scriptDir);
        await Promise.all([
          cp(sources, resolve(contracts, 'src'), {
            recursive: true,
            filter: path => {
              if (relative(sources, path).split(sep)[0] === 'apps') return false;
              const entry = assertNoSymlink(path);
              return entry.isDirectory() || path.endsWith('.sol') || ['LICENSE', 'NOTICE', 'README.md'].includes(basename(path));
            },
          }),
          mkdir(resolve(contracts, 'script'), { recursive: true }).then(() => Promise.all(
            ['DeployAVACore.s.sol', 'AVADefaultBindings.sol', 'AVADefaultPolicies.sol'].map(name => {
              const srcPath = resolve(scriptDir, name);
              assertNoSymlink(srcPath);
              return cp(srcPath, resolve(contracts, 'script', name));
            }),
          )),
        ]);
        return packDir(contracts, 'ava-contracts', signal);
      };
      const [build, contractsSummary] = await runParallelFailFast([
        signal => buildRuntimeUnlocked(root, { signal }),
        signal => stageContracts(signal),
      ], { signal: abortController.signal });
      console.log(`Runtime ${build.status}: ${build.inputHash}`);
      const packageSummaries = await runParallelFailFast(
        packages.map(name => signal => packDir(resolve(root, 'packages', name), name, signal)),
        { signal: abortController.signal },
      );
      for (const summary of [...packageSummaries, contractsSummary]) console.log(JSON.stringify(summary));
      rmSync(contracts, { recursive: true });
      if (readdirSync(staging).length !== expected.length || !expected.every(file => existsSync(resolve(staging, file)))) {
        throw new Error('Packaging did not produce the expected artifact set');
      }
      if (abortController.signal.aborted) throw abortController.signal.reason;
      let movedPrevious = false;
      if (destinationExists()) {
        renameSync(destination, previous);
        movedPrevious = true;
      }
      try {
        renameSync(staging, destination);
        promoted = true;
      } catch (error) {
        if (movedPrevious && existsSync(previous)) {
          try {
            renameSync(previous, destination);
            movedPrevious = false;
          } catch (rollbackError) {
            if (existsSync(destination)) {
              try { rmSync(previous, { recursive: true, force: true }); } catch {}
              throw error;
            }
            throw new AggregateError(
              [error, rollbackError],
              `Failed to promote staged SDK artifacts and restore previous artifacts from ${previous}`,
            );
          }
        }
        throw error;
      } finally {
        if (promoted && movedPrevious) {
          rmSync(previous, { recursive: true, force: true });
        }
      }
    } finally {
      cleanupStagingSync();
    }
  }, { signal: abortController.signal });
} catch (error) {
  if (signals.signal) {
    process.exitCode = signals.signal === 'SIGINT' ? 130 : 143;
  } else {
    throw error;
  }
} finally {
  signals.dispose();
}
