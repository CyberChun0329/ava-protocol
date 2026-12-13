import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { cp, lstat, mkdir, mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { dirname, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { beginTestArtifacts } from './test-artifacts.mjs';

const execFileAsync = promisify(execFile);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const IMPORT_RE = /(?:from\s+|import\s*)["']([^"']+)["']/g;
const ALLOWED_SPECIFIERS = new Set([
  '@ava-protocol/sdk', '@ava-protocol/sdk/deployment', '@ava-protocol/local-service/server',
  'viem', 'viem/accounts', 'viem/chains',
]);

const root = fileURLToPath(new URL('..', import.meta.url));
const artifactsRun = await beginTestArtifacts(root);
let passed = false;
try {
const consumer = await mkdtemp(resolve(artifactsRun.directory, 'contract-app-consumer-'));
const env = { ...process.env, NODE_PATH: '', npm_config_cache: resolve(root, '.tmp/npm-cache') };
const json = value => JSON.stringify(value, null, 2) + '\n';
const run = async (command, args, logName, extraEnv = {}) => {
  const child = spawn(command, args, { cwd: consumer, env: { ...env, ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'] });
  const chunks = [];
  child.stdout.on('data', chunk => chunks.push(chunk));
  child.stderr.on('data', chunk => chunks.push(chunk));
  const terminate = () => child.kill('SIGTERM');
  process.once('SIGINT', terminate);
  process.once('SIGTERM', terminate);
  let exit;
  try {
    [exit] = await once(child, 'close');
  } finally {
    process.off('SIGINT', terminate);
    process.off('SIGTERM', terminate);
  }
  await writeFile(resolve(consumer, logName), Buffer.concat(chunks));
  assert.equal(exit, 0, `${command} failed; inspect ${resolve(consumer, logName)}`);
};
await cp(resolve(root, 'examples/independent-app'), consumer, { recursive: true });
await mkdir(resolve(consumer, 'artifacts'));
const { version: sdkVersion } = JSON.parse(await readFile(resolve(root, 'packages/ava-sdk/package.json'), 'utf8'));
assert(typeof sdkVersion === 'string' && sdkVersion.length > 0, 'packages/ava-sdk/package.json must declare a version');
const packageNames = ['sdk', 'contracts', 'local-service'];
const packageHashes = Object.fromEntries(await Promise.all(packageNames.map(async name => {
  const filename = `ava-protocol-${name}-${sdkVersion}.tgz`;
  const bytes = await readFile(resolve(root, '.local/sdk-artifacts', filename));
  await writeFile(resolve(consumer, 'artifacts', filename), bytes);
  return [name, sha256(bytes)];
})));
await writeFile(resolve(consumer, 'package-hashes.json'), json(packageHashes));
const contractsArchive = resolve(consumer, `artifacts/ava-protocol-contracts-${sdkVersion}.tgz`);
const genericSources = [];
const collectGeneric = async directory => {
  await Promise.all((await readdir(resolve(root, directory), { withFileTypes: true })).map(async entry => {
    const path = `${directory}/${entry.name}`;
    if (path === 'src/apps') return;
    if (entry.isDirectory()) await collectGeneric(path);
    else if (entry.name.endsWith('.sol')) genericSources.push(path);
  }));
};
// The example may import only its own files and the installed public packages.
const fixtureHashes = {};
const inspect = async directory => {
  await Promise.all((await readdir(directory, { withFileTypes: true })).map(async entry => {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) { if (entry.name !== 'artifacts') await inspect(path); return; }
    const bytes = await readFile(path);
    fixtureHashes[relative(consumer, path)] = sha256(bytes);
    if (!/\.(?:ts|sol)$/.test(entry.name)) return;
    const source = bytes.toString('utf8');
    for (const match of source.matchAll(IMPORT_RE)) {
      const specifier = match[1];
      if (specifier.startsWith('.')) {
        assert(!relative(consumer, resolve(dirname(path), specifier)).split(sep).includes('..'),
          `Import escapes consumer: ${specifier}`);
      } else assert(specifier.startsWith('node:') || specifier.startsWith('@ava-protocol/contracts/')
        || ALLOWED_SPECIFIERS.has(specifier), `Unexpected dependency: ${specifier}`);
    }
  }));
};
const [{ stdout: tarListing }, , , runnerBytes] = await Promise.all([
  execFileAsync('tar', ['-tzf', contractsArchive], { encoding: 'utf8' }),
  collectGeneric('src'),
  inspect(consumer),
  readFile(fileURLToPath(import.meta.url)),
]);
const archived = tarListing.trim().split('\n');
const shippedSources = [...genericSources, 'script/DeployAVACore.s.sol', 'script/AVADefaultBindings.sol',
  'script/AVADefaultPolicies.sol', 'src/vendor/openzeppelin-v4.9.6/LICENSE',
  'src/vendor/openzeppelin-v4.9.6/README.md', 'LICENSE', 'NOTICE'];
assert.deepEqual(new Set(archived), new Set([...shippedSources, 'package.json', 'README.md'].map(path => `package/${path}`)),
  'Contracts archive contains exact generic sources and allowed support files; no apps, tests, builds or state');
await writeFile(resolve(consumer, 'fixture-hashes.json'), json({ files: fixtureHashes,
  runnerSha256: sha256(runnerBytes) }));
await run('npm', ['install', '--prefer-offline', '--ignore-scripts', '--no-audit', '--no-fund', '--workspaces=false'], 'install.log');
const lock = JSON.parse(await readFile(resolve(consumer, 'package-lock.json'), 'utf8'));
assert(Object.values(lock.packages).every(item => !item.link), 'Consumer has no workspace links');
await Promise.all(packageNames.map(async name => {
  assert(!(await lstat(resolve(consumer, 'node_modules/@ava-protocol', name))).isSymbolicLink());
}));
await Promise.all(shippedSources.map(async path => {
  const [installedBytes, sourceBytes] = await Promise.all([
    readFile(resolve(consumer, 'node_modules/@ava-protocol/contracts', path)),
    readFile(resolve(root, path)),
  ]);
  assert.deepEqual(installedBytes, sourceBytes, `Installed generic source/license identity: ${path}`);
}));
// Type-check the example while Forge builds the app and Core in separate directories.
const coreDeploySource = 'node_modules/@ava-protocol/contracts/script/DeployAVACore.s.sol';
const buildResults = await Promise.allSettled([
  run(process.execPath, ['node_modules/typescript/bin/tsc', '-p', 'tsconfig.json'], 'typecheck.log'),
  run('forge', ['build', '--offline', ...(env.AVA_WORK_ORDER_RULE_LIFECYCLE === '1' ? [] : ['--skip', 'InstallRuleLifecycle.s.sol'])],
    'compile-app.log', { RAYON_NUM_THREADS: '2' }),
  run('forge', ['build', '--offline', '--contracts', coreDeploySource, '--skip', 'script/*',
    '--out', 'out-core', '--cache-path', 'cache-core'], 'compile-core.log', { RAYON_NUM_THREADS: '2' }),
]);
for (const result of buildResults) {
  if (result.status === 'rejected') throw result.reason;
}
await run(process.execPath, ['build/check.js'], 'workflow.log');
const evidenceFile = env.AVA_WORK_ORDER_RULE_LIFECYCLE === '1' ? 'lifecycle-evidence.json' : 'evidence.json';
const evidence = JSON.parse(await readFile(resolve(consumer, evidenceFile), 'utf8'));
assert.deepEqual(evidence.packageHashes, packageHashes);
if (env.AVA_WORK_ORDER_PROFILES !== '1') {
  assert(evidence.deploymentVerification?.deterministicCreations > 0);
  assert.equal(evidence.installationDiagnostics?.wrongModule, 'mismatch');
  assert.equal(evidence.installationDiagnostics?.wrongSubject, 'mismatch');
  assert.equal(evidence.installationDiagnostics?.correctedDeclarationReady, true);
  assert.deepEqual(evidence.installationDiagnostics?.point, evidence.installation?.point);
  for (const check of ['changedCreationAddressRefused', 'swappedHashesRefused', 'usesRpcRegistrationLogs']) {
    assert.equal(evidence.deploymentVerification[check], true);
  }
}
if (env.AVA_WORK_ORDER_RULE_LIFECYCLE === '1') {
  assert(evidence.ruleLifecycle?.successorInstallation.ready && evidence.ruleLifecycle.oldInstallationRefused);
  assert(Object.keys(evidence.ruleLifecycle.checks).length && Object.values(evidence.ruleLifecycle.checks).every(Boolean));
  assert.equal(evidence.ruleLifecycle.checks.explicitRecovery, true);
  assert.equal(evidence.ruleLifecycle.transactionRecovery.accepted, 1);
}
console.log(json({ status: evidence.status, packageHashes, phases: evidence.phases,
  deploymentVerification: evidence.deploymentVerification, installationDiagnostics: evidence.installationDiagnostics,
  ...(evidence.ruleLifecycle ? { ruleLifecycle: evidence.ruleLifecycle } : {}),
  ...(artifactsRun.owned ? { temporaryFiles: 'scheduled for cleanup' } : { consumer, evidence: resolve(consumer, evidenceFile) }) }));
passed = true;
} finally {
  await artifactsRun.finish(passed);
}
