import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { cp, mkdir } from 'node:fs/promises';
import { basename, resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { buildRuntimeUnlocked, withBuildLock, WORKSPACE_PACKAGES } from './build_runtime.mjs';
import { assertNotSymlinkSync, formatTarballName, installSignalAbort, runParallelFailFast } from './script-helpers.mjs';
import { assertArtifactCapacity } from './test-artifacts.mjs';

const execFileAsync = promisify(execFile);
const root = fileURLToPath(new URL('..', import.meta.url));
await assertArtifactCapacity(root);
const destination = resolve(root, '.local/sdk-artifacts');
const tarballName = dir => {
  const pkg = JSON.parse(readFileSync(resolve(root, 'packages', dir, 'package.json'), 'utf8'));
  return formatTarballName(pkg, `packages/${dir}/package.json`);
};
const packages = WORKSPACE_PACKAGES;
const expected = [...packages, 'ava-contracts'].map(tarballName);
const abortController = new AbortController();
let staging = null;
let promoted = false;
const cleanupStagingSync = () => {
  if (!promoted && staging) {
    try { rmSync(staging, { recursive: true, force: true }); } catch {}
  }
};
const signals = installSignalAbort(abortController, (sig, isFirst) => {
  if (!isFirst) {
    cleanupStagingSync();
    process.exit(sig === 'SIGINT' ? 130 : 143);
  }
});
try {
  // Hold the runtime build lock across build, packing, and destination promotion.
  await withBuildLock(root, async () => {
    mkdirSync(resolve(root, '.local'), { recursive: true });
    if (existsSync(destination)) {
      const files = readdirSync(destination);
      if (files.some(file => !expected.includes(file))) {
        throw new Error('Preserve unexpected files in the SDK artifact directory before replacing the generated set');
      }
    }
    staging = mkdtempSync(resolve(root, '.local/sdk-artifacts-stage-'));
    const previous = `${staging}-previous`;
    const packDir = async (cwd, cacheKey, signal = abortController.signal) => {
      const { stdout } = await execFileAsync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', staging], {
        cwd,
        encoding: 'utf8',
        signal,
        env: { ...process.env, npm_config_cache: resolve(root, '.tmp/npm-cache', cacheKey) },
      });
      return JSON.parse(stdout).map(({ filename, size, integrity }) => ({ filename, size, integrity }));
    };
    try {
      const build = await buildRuntimeUnlocked(root, { signal: abortController.signal });
      console.log(`Runtime ${build.status}: ${build.inputHash}`);
      // Package the checked-out Solidity sources directly.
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
          mkdir(resolve(contracts, 'script')).then(() => Promise.all(
            ['DeployAVACore.s.sol', 'AVADefaultBindings.sol', 'AVADefaultPolicies.sol'].map(name => {
              const srcPath = resolve(scriptDir, name);
              assertNoSymlink(srcPath);
              return cp(srcPath, resolve(contracts, 'script', name));
            }),
          )),
        ]);
        return packDir(contracts, 'ava-contracts', signal);
      };
      const results = await runParallelFailFast([
        ...packages.map(name => signal => packDir(resolve(root, 'packages', name), name, signal)),
        signal => stageContracts(signal),
      ], { signal: abortController.signal });
      for (const summary of results) console.log(JSON.stringify(summary));
      rmSync(contracts, { recursive: true });
      if (readdirSync(staging).length !== expected.length || !expected.every(file => existsSync(resolve(staging, file)))) {
        throw new Error('Packaging did not produce the expected artifact set');
      }
      if (abortController.signal.aborted) throw abortController.signal.reason;
      let movedPrevious = false;
      if (existsSync(destination)) {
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
