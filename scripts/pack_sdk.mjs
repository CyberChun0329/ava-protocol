import { execFile } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { cp, mkdir } from 'node:fs/promises';
import { basename, resolve, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { buildRuntime } from './build_runtime.mjs';
import { assertArtifactCapacity } from './test-artifacts.mjs';

const execFileAsync = promisify(execFile);
const root = fileURLToPath(new URL('..', import.meta.url));
await assertArtifactCapacity(root);
const destination = resolve(root, '.local/sdk-artifacts');
const tarballName = dir => {
  const pkg = JSON.parse(readFileSync(resolve(root, 'packages', dir, 'package.json'), 'utf8'));
  return `${pkg.name.replace(/^@/, '').replaceAll('/', '-')}-${pkg.version}.tgz`;
};
const packages = ['ava-sdk', 'ava-agent-sdk', 'ava-service'];
const expected = [...packages, 'ava-contracts'].map(tarballName);
mkdirSync(resolve(root, '.local'), { recursive: true });
if (existsSync(destination)) {
  const files = readdirSync(destination);
  if (files.length > 0 && (![2, 3, 4].includes(files.length) || !expected.slice(0, 2).every(file => files.includes(file))
      || files.some(file => !expected.includes(file)))) {
    throw new Error('Preserve unexpected files in the SDK artifact directory before replacing the generated set');
  }
}
const staging = mkdtempSync(resolve(root, '.local/sdk-artifacts-stage-'));
const previous = `${staging}-previous`;
const packDir = async (cwd, cacheKey) => {
  const { stdout } = await execFileAsync('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', staging], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, npm_config_cache: resolve(root, '.tmp/npm-cache', cacheKey) },
  });
  return JSON.parse(stdout).map(({ filename, size, integrity }) => ({ filename, size, integrity }));
};
try {
  const build = await buildRuntime(root);
  console.log(`Runtime ${build.status}: ${build.inputHash}`);
  // Package the checked-out Solidity sources directly.
  const contracts = resolve(staging, 'contracts');
  const stageContracts = async () => {
    await cp(resolve(root, 'packages/ava-contracts'), contracts, { recursive: true });
    const sources = resolve(root, 'src');
    await Promise.all([
      cp(sources, resolve(contracts, 'src'), {
        recursive: true,
        filter: path => {
          if (relative(sources, path).split(sep)[0] === 'apps') return false;
          const entry = lstatSync(path);
          if (entry.isSymbolicLink()) throw new Error('Contract source distribution must not contain symlinks');
          return entry.isDirectory() || path.endsWith('.sol') || ['LICENSE', 'NOTICE', 'README.md'].includes(basename(path));
        },
      }),
      mkdir(resolve(contracts, 'script')).then(() => Promise.all(
        ['DeployAVACore.s.sol', 'AVADefaultBindings.sol', 'AVADefaultPolicies.sol'].map(name =>
          cp(resolve(root, 'script', name), resolve(contracts, 'script', name))),
      )),
    ]);
    return packDir(contracts, 'ava-contracts');
  };
  const results = await Promise.all([
    ...packages.map(name => packDir(resolve(root, 'packages', name), name)),
    stageContracts(),
  ]);
  for (const summary of results) console.log(JSON.stringify(summary));
  rmSync(contracts, { recursive: true });
  if (readdirSync(staging).length !== expected.length || !expected.every(file => existsSync(resolve(staging, file)))) {
    throw new Error('Packaging did not produce the expected artifact set');
  }
  if (existsSync(destination)) renameSync(destination, previous);
  try { renameSync(staging, destination); }
  catch (error) { if (existsSync(previous)) renameSync(previous, destination); throw error; }
  rmSync(previous, { recursive: true, force: true });
} finally { rmSync(staging, { recursive: true, force: true }); }
