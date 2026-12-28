import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createWriteStream } from 'node:fs';
import { cp, lstat, mkdir, mkdtemp, readFile, readdir, rename, writeFile } from 'node:fs/promises';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { collectTsImportSpecifiers } from './consumer-imports.ts';
import {
  assertNotSymlink,
  assertNotSymlinkSync,
  collectSolidityImportSpecifiers,
  createBoundedTextCollector,
  formatTarballName,
  installSignalAbort,
  isMainModule,
  isPathWithin,
  runParallelFailFast,
  signalProcessGroup,
  stopProcessGroupWithEscalation,
  throwIfAborted,
} from './script-helpers.mjs';
import { beginTestArtifacts } from './test-artifacts.mjs';

export {
  assertNotSymlink,
  assertNotSymlinkSync,
  collectSolidityImportSpecifiers,
  collectTsImportSpecifiers,
  runParallelFailFast,
  signalProcessGroup,
};

const execFileAsync = promisify(execFile);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const CONTRACTS_PREFIX = '@ava-protocol/contracts/';
const ALLOWED_SPECIFIERS = new Set([
  '@ava-protocol/sdk', '@ava-protocol/sdk/deployment', '@ava-protocol/local-service/server',
  'viem', 'viem/accounts', 'viem/chains',
]);

export async function runManagedCommand(
  command,
  args,
  { cwd, env, logPath, signal, activeChildren, getSignalName } = {},
) {
  throwIfAborted(signal, `${command} aborted`);
  const logStream = logPath ? createWriteStream(logPath) : null;
  let logError = null;
  const onLogError = error => {
    logError ??= error;
  };
  logStream?.on('error', onLogError);
  const collector = logStream ? null : createBoundedTextCollector(16_384);
  const writeChunk = chunk => {
    if (logStream) {
      if (!logStream.destroyed && !logStream.writableEnded) logStream.write(chunk);
    } else {
      collector.push(chunk);
    }
  };
  const closeLogStream = async () => {
    if (!logStream) return;
    if (!logStream.destroyed && !logStream.writableEnded) {
      logStream.end();
    }
    if (!logStream.closed) {
      await once(logStream, 'close').catch(() => {});
    }
    logStream.off('error', onLogError);
  };
  let child;
  try {
    child = spawn(command, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    });
  } catch (error) {
    await closeLogStream();
    throw error;
  }
  activeChildren?.add(child);
  child.stdout?.on('data', writeChunk);
  child.stderr?.on('data', writeChunk);
  let clearEscalation = () => {};
  const onAbort = () => {
    clearEscalation = stopProcessGroupWithEscalation(child, getSignalName?.() ?? 'SIGTERM', 3_000);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  let exit;
  let exitSignal;
  try {
    [exit, exitSignal] = await once(child, 'close');
  } finally {
    clearEscalation();
    signal?.removeEventListener('abort', onAbort);
    activeChildren?.delete(child);
    await closeLogStream();
  }
  if (logError) throw logError;
  throwIfAborted(signal, `${command} aborted`);
  const detail = exitSignal ? `signal ${exitSignal}` : `exit ${exit}`;
  const outputTail = collector ? collector.text() : '';
  assert.equal(
    exit,
    0,
    logPath
      ? `${command} failed; inspect ${logPath} (${detail})`
      : `${command} failed (${detail})${outputTail ? `\n${outputTail}` : ''}`,
  );
}

export function isSafeContractsSpecifier(specifier) {
  if (!specifier.startsWith(CONTRACTS_PREFIX)) return false;
  const subPath = specifier.slice(CONTRACTS_PREFIX.length);
  if (!subPath || subPath.includes('\\') || subPath.includes('\0') || subPath.startsWith('/')) return false;
  return subPath.split('/').every(segment => segment !== '' && segment !== '.' && segment !== '..');
}

export function assertConsumerSpecifier(consumer, filePath, specifier) {
  if (/^\.\.?(?:\/|$)/.test(specifier)) {
    assert(!specifier.includes('\\') && !specifier.includes('\0'),
      `Unsafe relative import specifier: ${specifier}`);
    assert(isPathWithin(consumer, resolve(dirname(filePath), specifier)),
      `Import escapes consumer: ${specifier}`);
    return;
  }
  if (specifier.startsWith(CONTRACTS_PREFIX)) {
    assert(isSafeContractsSpecifier(specifier), `Unsafe contracts import specifier: ${specifier}`);
    return;
  }
  assert(specifier.startsWith('node:') || ALLOWED_SPECIFIERS.has(specifier), `Unexpected dependency: ${specifier}`);
}

export async function inspectConsumerDirectory(consumer, directory = consumer, fixtureHashes = {}) {
  await Promise.all((await readdir(directory, { withFileTypes: true })).map(async entry => {
    const path = resolve(directory, entry.name);
    await assertNotSymlink(path);
    if (entry.isDirectory()) {
      if (!(resolve(directory) === resolve(consumer) && entry.name === 'artifacts')) {
        await inspectConsumerDirectory(consumer, path, fixtureHashes);
      }
      return;
    }
    const bytes = await readFile(path);
    fixtureHashes[relative(consumer, path)] = sha256(bytes);
    if (!/\.(?:[cm]?[jt]s|sol)$/.test(entry.name)) return;
    const source = bytes.toString('utf8');
    const specifiers = entry.name.endsWith('.sol')
      ? collectSolidityImportSpecifiers(source)
      : collectTsImportSpecifiers(relative(consumer, path), source);
    for (const specifier of specifiers) {
      assertConsumerSpecifier(consumer, path, specifier);
    }
  }));
  return fixtureHashes;
}

const DEFAULT_MODE_RUNTIME_ENTRIES = [
  'service.sqlite',
  'service.sqlite-wal',
  'service.sqlite-shm',
  'service.sqlite-journal',
  'broadcast',
  'public-deployment.json',
  'anvil.log',
  'core-deploy.log',
  'work-order-fresh.log',
  'work-order-install.log',
];

export function parseConsumerArgs(argv = [], env = {}) {
  let allModesFlag = false;
  for (const arg of argv) {
    if (arg === '--all-modes') {
      allModesFlag = true;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  const lifecycleEnv = env.AVA_WORK_ORDER_RULE_LIFECYCLE;
  if (lifecycleEnv !== undefined && lifecycleEnv !== '' && lifecycleEnv !== '0' && lifecycleEnv !== '1' && lifecycleEnv !== 'both') {
    throw new Error(`Invalid AVA_WORK_ORDER_RULE_LIFECYCLE value: ${lifecycleEnv} (expected "", "0", "1", or "both")`);
  }
  const profilesEnv = env.AVA_WORK_ORDER_PROFILES;
  if (profilesEnv !== undefined && profilesEnv !== '' && profilesEnv !== '0' && profilesEnv !== '1') {
    throw new Error(`Invalid AVA_WORK_ORDER_PROFILES value: ${profilesEnv} (expected "", "0", or "1")`);
  }
  if (allModesFlag && lifecycleEnv !== undefined && lifecycleEnv !== '' && lifecycleEnv !== 'both') {
    throw new Error(`--all-modes cannot be combined with AVA_WORK_ORDER_RULE_LIFECYCLE=${lifecycleEnv}`);
  }
  const allModes = allModesFlag || lifecycleEnv === 'both';
  const profileMode = profilesEnv === '1';
  const ruleLifecycleMode = !allModes && lifecycleEnv === '1';
  if (profileMode && allModes) {
    throw new Error('AVA_WORK_ORDER_PROFILES=1 cannot be combined with --all-modes or AVA_WORK_ORDER_RULE_LIFECYCLE=both');
  }
  if (profileMode && ruleLifecycleMode) {
    throw new Error('AVA_WORK_ORDER_PROFILES=1 cannot be combined with AVA_WORK_ORDER_RULE_LIFECYCLE=1');
  }
  return {
    allModes,
    profileMode,
    ruleLifecycleMode,
    includeRuleLifecycle: allModes || ruleLifecycleMode,
  };
}

function validateEvidence(evidence, { packageHashes, profileMode, ruleLifecycleMode }) {
  assert.deepEqual(evidence.packageHashes, packageHashes);
  if (!profileMode) {
    assert(evidence.deploymentVerification?.deterministicCreations > 0);
    assert.equal(evidence.installationDiagnostics?.wrongModule, 'mismatch');
    assert.equal(evidence.installationDiagnostics?.wrongSubject, 'mismatch');
    assert.equal(evidence.installationDiagnostics?.correctedDeclarationReady, true);
    assert.deepEqual(evidence.installationDiagnostics?.point, evidence.installation?.point);
    for (const check of ['changedCreationAddressRefused', 'swappedHashesRefused', 'usesRpcRegistrationLogs']) {
      assert.equal(evidence.deploymentVerification[check], true);
    }
  }
  if (ruleLifecycleMode) {
    assert(evidence.ruleLifecycle?.successorInstallation.ready && evidence.ruleLifecycle.oldInstallationRefused);
    assert(Object.keys(evidence.ruleLifecycle.checks).length && Object.values(evidence.ruleLifecycle.checks).every(Boolean));
    assert.equal(evidence.ruleLifecycle.checks.explicitRecovery, true);
    assert.equal(evidence.ruleLifecycle.transactionRecovery.accepted, 1);
  }
}

async function archiveDefaultModeRuntimeFiles(consumer) {
  const archiveDir = resolve(consumer, 'run-default');
  await mkdir(archiveDir, { recursive: true });
  const existing = new Set(await readdir(consumer));
  const entries = [
    ...DEFAULT_MODE_RUNTIME_ENTRIES.filter(name => existing.has(name)),
    ...[...existing].filter(name => /^rejected-.*\.log$/.test(name)),
  ];
  await Promise.all(entries.map(name => rename(resolve(consumer, name), resolve(archiveDir, name))));
}

export async function main(argv = process.argv.slice(2), processEnv = process.env) {
  const modeOptions = parseConsumerArgs(argv, processEnv);
  const root = fileURLToPath(new URL('..', import.meta.url));
  const artifactsRun = await beginTestArtifacts(root);
  const abortController = new AbortController();
  const activeChildren = new Set();
  const signals = installSignalAbort(abortController, (_sig, isFirst) => {
    if (!isFirst) {
      for (const child of activeChildren) signalProcessGroup(child, 'SIGKILL');
    }
  });
  let passed = false;
  try {
    const consumer = await mkdtemp(resolve(artifactsRun.directory, 'contract-app-consumer-'));
    const env = { ...processEnv, NODE_PATH: '', npm_config_cache: resolve(root, '.tmp/npm-cache') };
    const json = value => JSON.stringify(value, null, 2) + '\n';
    const run = (command, args, logName, extraEnv = {}, signal = abortController.signal) =>
      runManagedCommand(command, args, {
        cwd: consumer,
        env: { ...env, ...extraEnv },
        logPath: resolve(consumer, logName),
        signal,
        activeChildren,
        getSignalName: () => signals.signal ?? 'SIGTERM',
      });
    await cp(resolve(root, 'examples/independent-app'), consumer, {
      recursive: true,
      filter: path => {
        assertNotSymlinkSync(path);
        return true;
      },
    });
    await mkdir(resolve(consumer, 'artifacts'));
    const CONSUMER_PACKAGES = [
      { key: 'sdk', depName: '@ava-protocol/sdk', dir: 'ava-sdk' },
      { key: 'contracts', depName: '@ava-protocol/contracts', dir: 'ava-contracts' },
      { key: 'local-service', depName: '@ava-protocol/local-service', dir: 'ava-service' },
    ];
    const resolvedPackages = await Promise.all(CONSUMER_PACKAGES.map(async spec => {
      const pkg = JSON.parse(await readFile(resolve(root, 'packages', spec.dir, 'package.json'), 'utf8'));
      const filename = formatTarballName(pkg, `packages/${spec.dir}/package.json`);
      const bytes = await readFile(resolve(root, '.local/sdk-artifacts', filename));
      await writeFile(resolve(consumer, 'artifacts', filename), bytes);
      return { ...spec, filename, sha256: sha256(bytes) };
    }));
    const packageHashes = Object.fromEntries(resolvedPackages.map(item => [item.key, item.sha256]));
    const packageNames = resolvedPackages.map(item => item.key);
    const consumerPkgPath = resolve(consumer, 'package.json');
    const consumerPkg = JSON.parse(await readFile(consumerPkgPath, 'utf8'));
    let consumerPkgUpdated = false;
    for (const item of resolvedPackages) {
      const expectedSpec = `file:artifacts/${item.filename}`;
      if (consumerPkg.dependencies?.[item.depName] !== expectedSpec) {
        consumerPkg.dependencies = { ...consumerPkg.dependencies, [item.depName]: expectedSpec };
        consumerPkgUpdated = true;
      }
    }
    if (consumerPkgUpdated) {
      await writeFile(consumerPkgPath, json(consumerPkg));
    }
    await writeFile(resolve(consumer, 'package-hashes.json'), json(packageHashes));
    const contractsArchive = resolve(consumer, 'artifacts', resolvedPackages.find(item => item.key === 'contracts').filename);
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
    const [{ stdout: tarListing }, , , runnerBytes] = await Promise.all([
      execFileAsync('tar', ['-tzf', contractsArchive], { encoding: 'utf8', signal: abortController.signal }),
      collectGeneric('src'),
      inspectConsumerDirectory(consumer, consumer, fixtureHashes),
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
    // Type-check the example while Forge builds the app, Core, and a minimal source-compatibility probe.
    const coreDeploySource = 'node_modules/@ava-protocol/contracts/script/DeployAVACore.s.sol';
    const compatDir = resolve(consumer, 'compat-probe');
    await mkdir(compatDir, { recursive: true });
    await writeFile(
      resolve(compatDir, 'SourceCompatProbe.sol'),
      [
        '// SPDX-License-Identifier: Apache-2.0',
        'pragma solidity ^0.8.26;',
        'import {AVACoreTypes} from "@ava-protocol/contracts/src/core/AVACoreTypes.sol";',
        'import {AVACapabilityKeys} from "@ava-protocol/contracts/src/core/AVACapabilityKeys.sol";',
        'import {IAVATransitionGuardWrapper} from "@ava-protocol/contracts/src/extensions/challenge/AVAChallengePolicyValidation.sol";',
        'contract SourceCompatProbe {',
        '    function action() external pure returns (bytes32) { return AVACoreTypes.ACTION_RECORD_REWARD; }',
        '    function cap() external pure returns (bytes32) { return AVACapabilityKeys.PRIVACY_PROOF; }',
        '    function wrapper(IAVATransitionGuardWrapper w) external view returns (address, bytes32) {',
        '        return (w.INNER_TRANSITION_GUARD(), w.INNER_TRANSITION_GUARD_IDENTITY());',
        '    }',
        '}',
        '',
      ].join('\n'),
    );
    await runParallelFailFast([
      signal => run(process.execPath, ['node_modules/typescript/bin/tsc', '-p', 'tsconfig.json'], 'typecheck.log', {}, signal),
      signal => run('forge', ['build', '--offline', ...(modeOptions.includeRuleLifecycle ? [] : ['--skip', 'InstallRuleLifecycle.s.sol'])],
        'compile-app.log', { RAYON_NUM_THREADS: '2' }, signal),
      signal => run('forge', ['build', '--offline', '--contracts', coreDeploySource, '--skip', 'script/*',
        '--out', 'out-core', '--cache-path', 'cache-core'], 'compile-core.log', { RAYON_NUM_THREADS: '2' }, signal),
      signal => run('forge', ['build', '--offline', '--contracts', 'compat-probe/SourceCompatProbe.sol', '--skip', 'script/*',
        '--out', 'out-compat', '--cache-path', 'cache-compat'], 'compile-compat.log', { RAYON_NUM_THREADS: '2' }, signal),
    ], { signal: abortController.signal });

    const summarizeEvidence = (evidence, evidenceFile) => ({
      status: evidence.status,
      phases: evidence.phases,
      deploymentVerification: evidence.deploymentVerification,
      installationDiagnostics: evidence.installationDiagnostics,
      ...(evidence.ruleLifecycle ? { ruleLifecycle: evidence.ruleLifecycle } : {}),
      ...(!artifactsRun.owned ? { evidence: resolve(consumer, evidenceFile) } : {}),
    });

    if (modeOptions.allModes) {
      await run(process.execPath, ['build/check.js'], 'workflow-default.log', { AVA_WORK_ORDER_RULE_LIFECYCLE: '0' });
      const defaultEvidence = JSON.parse(await readFile(resolve(consumer, 'evidence.json'), 'utf8'));
      validateEvidence(defaultEvidence, { packageHashes, profileMode: false, ruleLifecycleMode: false });
      await archiveDefaultModeRuntimeFiles(consumer);

      await run(process.execPath, ['build/check.js'], 'workflow-lifecycle.log', { AVA_WORK_ORDER_RULE_LIFECYCLE: '1' });
      const lifecycleEvidence = JSON.parse(await readFile(resolve(consumer, 'lifecycle-evidence.json'), 'utf8'));
      validateEvidence(lifecycleEvidence, { packageHashes, profileMode: false, ruleLifecycleMode: true });

      console.log(json({
        status: defaultEvidence.status === lifecycleEvidence.status
          ? defaultEvidence.status
          : `${defaultEvidence.status}/${lifecycleEvidence.status}`,
        packageHashes,
        modes: {
          default: summarizeEvidence(defaultEvidence, 'evidence.json'),
          ruleLifecycle: summarizeEvidence(lifecycleEvidence, 'lifecycle-evidence.json'),
        },
        ...(artifactsRun.owned ? { temporaryFiles: 'scheduled for cleanup' } : { consumer }),
      }));
    } else {
      await run(process.execPath, ['build/check.js'], 'workflow.log');
      const evidenceFile = modeOptions.ruleLifecycleMode ? 'lifecycle-evidence.json' : 'evidence.json';
      const evidence = JSON.parse(await readFile(resolve(consumer, evidenceFile), 'utf8'));
      validateEvidence(evidence, {
        packageHashes,
        profileMode: modeOptions.profileMode,
        ruleLifecycleMode: modeOptions.ruleLifecycleMode,
      });
      console.log(json({
        ...summarizeEvidence(evidence, evidenceFile),
        packageHashes,
        ...(artifactsRun.owned ? { temporaryFiles: 'scheduled for cleanup' } : { consumer }),
      }));
    }
    throwIfAborted(abortController.signal, 'Contract app check aborted');
    passed = true;
  } catch (error) {
    if (signals.signal) {
      process.exitCode = signals.signal === 'SIGINT' ? 130 : 143;
    } else {
      throw error;
    }
  } finally {
    signals.dispose();
    await artifactsRun.finish(passed);
  }
}

if (isMainModule(import.meta.url)) {
  await main();
}
