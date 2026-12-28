import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { createPublicClient, custom, decodeFunctionData, encodeAbiParameters, encodeFunctionData, keccak256, toHex,
  zeroAddress, type Abi, type Address, type Hex, type TransactionReceipt } from 'viem';
import { AvaExtensions, AvaReceiptError, AvaSdk, AvaServiceClient, AvaServiceError, RecognitionStatus,
  RequestChallengeTarget, RequestResolutionOutcome, Stage, avaAbis, avaExtensionAbis, localClient,
  type AvaCall, type InstallationExpectations } from '@ava-protocol/sdk';
import { exportPublicDeployment, foundryArtifactLoader, type FoundryBroadcast } from '@ava-protocol/sdk/deployment';
import { buildAvaService } from '@ava-protocol/local-service/server';
import { assertSimulationReverted, createLocalWallet, formatJson, submitAndConfirm } from './local-helpers.js';

const key = (text: string) => keccak256(toHex(text));
const APPLICATION_CAPABILITY = key('ava.capability.application.v1');
const EVENTS = {
  evidence: { source: 'evidence', eventName: 'EvidenceRegistered', idField: 'evidenceId' },
  object: { source: 'kernel', eventName: 'GovernedObjectRegistered', idField: 'id' },
  recognition: { source: 'kernel', eventName: 'RecognisedStateFormed', idField: 'id' },
  request: { source: 'requests', eventName: 'RequestCreated', idField: 'requestId' },
  challenge: { source: 'requests', eventName: 'RequestChallengeFiled', idField: 'challengeId' },
  ruleProposal: { source: 'ruleGovernance', eventName: 'RuleRevisionProposed', idField: 'proposalId' },
} as const;

const profileMode = process.env.AVA_WORK_ORDER_PROFILES === '1';
const ruleLifecycleMode = process.env.AVA_WORK_ORDER_RULE_LIFECYCLE === '1';
assert(!(profileMode && ruleLifecycleMode), 'Rule lifecycle and cost profiles use separate fixtures');

const server = createServer();
await new Promise<void>((accept, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', accept); });
const port = (server.address() as { port: number }).port;
await new Promise<void>((accept, reject) => server.close(error => error ? reject(error) : accept()));

const rpcUrl = `http://127.0.0.1:${port}`;
const client = localClient(rpcUrl);
// Sign SDK calls and install the contracts on the same temporary node.
const signers = Array.from({ length: 7 }, (_, i) => createLocalWallet(rpcUrl, i));
const accounts = signers.map(wallet => wallet.account.address);

const evmSnapshot = () => client.request({ method: 'evm_snapshot' } as never) as Promise<Hex>;
const evmRevert = async (id: Hex) => assert.equal(await client.request({ method: 'evm_revert', params: [id] } as never), true);
const findingStatuses = (report: { findings: { check: string; status: string }[] }) =>
  report.findings.map(finding => [finding.check, finding.status]);

const processes = new Set<ChildProcess>();
const logs: Promise<unknown>[] = [];
let service: Awaited<ReturnType<typeof buildAvaService>> | undefined;
let terminating = false;
const signalProcessGroup = (child: ChildProcess, signal: NodeJS.Signals) => {
  if (child.pid === undefined) return false;
  if (process.platform !== 'win32') {
    try {
      process.kill(-child.pid, signal);
      return true;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code !== 'ESRCH' && code !== 'EPERM') return false;
    }
  }
  if (child.exitCode === null && child.signalCode === null) {
    try { return Boolean(child.kill(signal)); } catch { return false; }
  }
  return false;
};
const terminate = (signal: NodeJS.Signals) => {
  const exitCode = signal === 'SIGINT' ? 130 : 143;
  if (terminating) {
    for (const child of [...processes]) signalProcessGroup(child, 'SIGKILL');
    process.exit(exitCode);
  }
  terminating = true;
  const activeService = service;
  service = undefined;
  void Promise.allSettled([
    ...(activeService ? [activeService.app.close()] : []),
    ...[...processes].reverse().map(stopChild),
  ]).finally(() => process.exit(exitCode));
};
process.on('SIGINT', terminate);
process.on('SIGTERM', terminate);

const stopChild = async (child: ChildProcess) => {
  if (child.pid === undefined || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise<void>(resolveExit => {
    let forceTimer: ReturnType<typeof setTimeout> | undefined;
    const done = () => {
      clearTimeout(killTimer);
      if (forceTimer !== undefined) clearTimeout(forceTimer);
      resolveExit();
    };
    const killTimer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        signalProcessGroup(child, 'SIGKILL');
        forceTimer = setTimeout(() => {
          child.off('exit', done);
          resolveExit();
        }, 1000);
        forceTimer.unref();
      } else {
        child.off('exit', done);
        resolveExit();
      }
    }, 3000);
    killTimer.unref();
    child.once('exit', done);
    if (!signalProcessGroup(child, 'SIGTERM')) {
      child.off('exit', done);
      done();
    }
  });
};

const start = (command: string, args: string[], logName: string, env: NodeJS.ProcessEnv = {}) => {
  const child = spawn(command, args, {
    env: { ...process.env, RAYON_NUM_THREADS: '2', ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: true,
  });
  const chunks: Buffer[] = [];
  child.stdout!.on('data', chunk => chunks.push(Buffer.from(chunk)));
  child.stderr!.on('data', chunk => chunks.push(Buffer.from(chunk)));
  processes.add(child);
  const done = new Promise<number | null>((accept, reject) => {
    let settled = false;
    const onError = (error: Error) => {
      if (settled) return;
      settled = true;
      processes.delete(child);
      child.off('close', onClose);
      reject(error);
    };
    const onClose = async (code: number | null) => {
      if (settled) return;
      settled = true;
      processes.delete(child);
      child.off('error', onError);
      try {
        await writeFile(logName, Buffer.concat(chunks));
        accept(code);
      } catch (error) {
        reject(error);
      }
    };
    child.once('error', onError);
    child.once('close', onClose);
  });
  done.catch(() => {});
  logs.push(done);
  return { child, done };
};

const runForge = async (target: string, signature: string, args: string[], logName: string, extraFlags: string[] = []) => {
  const { done } = start('forge', ['script', target, '--offline', ...extraFlags, '--sig', signature, ...args,
    '--rpc-url', rpcUrl, '--chain-id', '31337', '--sender', accounts[0], '--unlocked', '--broadcast', '--slow', '-vv'], logName);
  const exit = await done;
  assert.equal(exit, 0, `Forge failed; inspect ${resolve(logName)}`);
  const script = target.split('/').at(-1)!.split(':')[0];
  const entry = signature.slice(0, signature.indexOf('('));
  return JSON.parse(await readFile(`broadcast/${script}/31337/${entry}-latest.json`, 'utf8')) as FoundryBroadcast;
};

async function rehearseInstallRecovery(
  installed: FoundryBroadcast, checkpoint: Hex, extensions: AvaExtensions, expected: InstallationExpectations,
) {
  const { transactions: installTxs } = installed;
  const last = installTxs.at(-1)!;
  assert.equal(last.transaction.to?.toLowerCase(), extensions.sdk.deployment.addresses.authority.toLowerCase());
  assert.equal(decodeFunctionData({ abi: avaAbis.authority, data: last.transaction.input }).functionName, 'setPermissions');
  // Record the install transactions, restore the initial chain state and replay only the selected prefix.
  const envelopes = await Promise.all(installTxs.map(async tx => {
    const hash = tx.hash as Hex;
    const bytes = await client.request({ method: 'eth_getRawTransactionByHash', params: [hash] });
    assert(bytes && keccak256(bytes) === hash);
    return { hash, bytes, created: tx.transactionType === 'CREATE' ? tx.contractAddress?.toLowerCase() : undefined };
  }));
  await evmRevert(checkpoint);
  const receipts: FoundryBroadcast['receipts'][number][] = [];
  async function submitOriginal({ hash, bytes, created }: typeof envelopes[number]) {
    assert.equal(await client.request({ method: 'eth_sendRawTransaction', params: [bytes] }), hash);
    const receipt = await client.waitForTransactionReceipt({ hash });
    assert.equal(receipt.status, 'success');
    if (created) assert.equal(receipt.contractAddress?.toLowerCase(), created);
    receipts.push({ transactionHash: receipt.transactionHash, status: '0x1', logs: receipt.logs });
  }
  for (const envelope of envelopes.slice(0, -1)) await submitOriginal(envelope);
  const partial = await extensions.verifyInstallation(client, expected);
  assert.equal(partial.ready, false);
  const missingActions = expected.requiredSubjects!.flatMap(subject =>
    subject.actionKeys.map(action => `permission:${subject.subjectId}:${action}`));
  assert.equal(missingActions.length, 10, 'The independent app expects ten business grants');
  assert.deepEqual(findingStatuses(partial), missingActions.map(check => [check, 'missing']));
  const withheld = envelopes.at(-1)!;
  await submitOriginal(withheld);
  return { broadcast: { ...installed, receipts }, partial, resumedHash: withheld.hash };
}

type TxCost = { phase: string; operation: string; hash: Hex; gasUsed: bigint; gasPrice: bigint;
  feeWei: bigint; calldataBytes: number; transaction?: unknown; receipt?: unknown };
const transactions: TxCost[] = [];
const fetchCost = async (phase: string, operation: string, hash: Hex, existingReceipt?: TransactionReceipt): Promise<TxCost> => {
  const [receipt, tx] = await Promise.all([existingReceipt ?? client.getTransactionReceipt({ hash }), client.getTransaction({ hash })]);
  assert.equal(receipt.status, 'success');
  return { phase, operation, hash, gasUsed: receipt.gasUsed, gasPrice: receipt.effectiveGasPrice,
    feeWei: receipt.gasUsed * receipt.effectiveGasPrice, calldataBytes: (tx.input.length - 2) / 2,
    ...(profileMode ? { transaction: tx, receipt } : {}) };
};
const recordCost = async (phase: string, operation: string, hash: Hex, existingReceipt?: TransactionReceipt) => {
  transactions.push(await fetchCost(phase, operation, hash, existingReceipt));
};
const recordCosts = async (phase: string, broadcastTxs: FoundryBroadcast['transactions']) => {
  transactions.push(...await Promise.all(
    broadcastTxs.map(tx => fetchCost(phase, tx.contractName ?? tx.transactionType, tx.hash as Hex)),
  ));
};
const summarizePhases = (items: TxCost[], names: string[]) => Object.fromEntries(names.map(phase => {
  const selected = items.filter(tx => tx.phase === phase);
  return [phase, { transactions: selected.length, gasUsed: selected.reduce((sum, tx) => sum + tx.gasUsed, 0n),
    feeWei: selected.reduce((sum, tx) => sum + tx.feeWei, 0n), calldataBytes: selected.reduce((sum, tx) => sum + tx.calldataBytes, 0) }];
}));

let mainSucceeded = false;
try {
  // Start Anvil and compile the consumer project only if pre-compiled artifacts are not already present.
  const { child: node } = start('anvil', ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337', '--silent'], 'anvil.log');
  const expectedAppArtifacts = [
    'out/WorkOrder.sol/WorkOrderLedger.json',
    'out/WorkOrder.sol/WorkOrderModule.json',
    'out/InstallWorkOrder.s.sol/InstallWorkOrder.json',
    ...(ruleLifecycleMode
      ? [
          'out/InstallRuleLifecycle.s.sol/InstallRuleLifecycle.json',
          'out/InstallRuleLifecycle.s.sol/RetiredWorkOrderModule.json',
        ]
      : []),
  ];
  const needsAppBuild = expectedAppArtifacts.some(path => !existsSync(path));
  const buildExit: Promise<number | null> = needsAppBuild
    ? start('forge', ['build', '--offline', ...(ruleLifecycleMode ? [] : ['--skip', 'InstallRuleLifecycle.s.sol'])], 'compile.log').done
    : Promise.resolve(0);
  buildExit.catch(() => {});
  let ready = false;
  const readinessDeadline = Date.now() + 15_000;
  while (Date.now() < readinessDeadline) {
    const remainingMs = readinessDeadline - Date.now();
    if (remainingMs <= 0) break;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const chainId = await Promise.race([
      client.getChainId().catch(() => null),
      new Promise<null>(accept => {
        timer = setTimeout(() => accept(null), remainingMs);
        timer.unref?.();
      }),
    ]);
    if (timer !== undefined) clearTimeout(timer);
    if (chainId === 31337) { ready = true; break; }
    if (node.exitCode !== null || node.signalCode !== null) break;
    const sleepMs = Math.min(20, Math.max(0, readinessDeadline - Date.now()));
    if (sleepMs > 0) await new Promise(accept => setTimeout(accept, sleepMs));
  }
  assert(ready, 'Local Anvil starts');
  const coreDeploySource = 'node_modules/@ava-protocol/contracts/script/DeployAVACore.s.sol';
  const [buildCode, core] = await Promise.all([
    buildExit,
    runForge(`${coreDeploySource}:DeployAVACore`, 'run(address)', [accounts[0]], 'core-deploy.log',
      ['--contracts', coreDeploySource, '--skip', 'script/*', '--out', 'out-core', '--cache-path', 'cache-core']),
  ]);
  assert.equal(buildCode, 0, 'Consumer sources compile');
  const appArtifact = foundryArtifactLoader(resolve('out'));
  const coreArtifact = foundryArtifactLoader(resolve('out-core'));
  const artifact = async (name: string) => {
    try { return await appArtifact(name); } catch (error) {
      if (error instanceof Error && error.message === `Missing contract artifact: ${name}`) return coreArtifact(name);
      throw error;
    }
  };
  const verification = { client };
  const coreOnly = await exportPublicDeployment({ broadcasts: core, artifact, allowCoreOnly: true, verification });
  assert.equal(Object.keys(coreOnly.apps).length, 0);
  const deterministic = core.transactions.find(tx => tx.transactionType === 'CREATE2');
  assert(deterministic, 'Core fixture includes deterministic deployments');
  if (!profileMode) {
    await assert.rejects(exportPublicDeployment({ artifact, allowCoreOnly: true, verification,
      broadcasts: { ...core, transactions: core.transactions.map(tx => tx === deterministic ? { ...tx, contractAddress: accounts[1] } : tx) },
    }), error => error instanceof AvaReceiptError && error.code === 'receipt_mismatch');
  }
  const coreAddresses = coreOnly.deployment.addresses;
  await recordCosts('core', core.transactions);

  // Later installations can reuse these stateless policies.
  const policyNames = ['DefaultAVACorePolicyBundle', 'DefaultAVAExtensionPolicyModule'] as const;
  const compiledPolicies = await Promise.all(policyNames.map(name => artifact(name) as Promise<{ abi: Abi; bytecode: { object: Hex } }>));
  const sharedPolicies: Address[] = [];
  for (const [i, name] of policyNames.entries()) {
    const hash = await signers[0].deployContract({ abi: compiledPolicies[i].abi, bytecode: compiledPolicies[i].bytecode.object });
    const receipt = await client.waitForTransactionReceipt({ hash });
    assert(receipt.contractAddress);
    sharedPolicies.push(receipt.contractAddress);
    await recordCost('shared-policy-setup', name, hash, receipt);
  }
  const defaultPolicies = { corePolicy: sharedPolicies[0], extensionPolicy: sharedPolicies[1] };
  const installArgs = [accounts[0], coreAddresses.kernel, coreAddresses.requests, coreAddresses.challenges, ...accounts.slice(1, 4)];
  const freshSignature = 'run(address,address,address,address,address,address,address)';
  const reuseSignature = 'runWithPolicies(address,address,address,address,address,address,address,address,address)';

  let snapshot = await evmSnapshot();
  const profileExpiry = (await client.getBlock()).timestamp + 3600n;
  let freshElapsedMs = 0, reusedElapsedMs = 0;
  const rejectedPolicies: string[] = [];
  if (!profileMode) {
    const freshStart = performance.now();
    const fresh = await runForge('script/InstallWorkOrder.s.sol:InstallWorkOrder', freshSignature, installArgs, 'work-order-fresh.log');
    freshElapsedMs = performance.now() - freshStart;
    await recordCosts('fresh-install', fresh.transactions);
    await evmRevert(snapshot);
    const rejectedSpecs = [
      ['wrong-core', [accounts[4], defaultPolicies.extensionPolicy]],
      ['wrong-type', [defaultPolicies.extensionPolicy, defaultPolicies.corePolicy]],
      ['wrong-extension', [defaultPolicies.corePolicy, accounts[4]]],
    ] as const;
    await Promise.all(rejectedSpecs.map(async ([label, pair]) => {
      const { done } = start('forge', ['script', 'script/InstallWorkOrder.s.sol:InstallWorkOrder', '--offline',
        '--sig', reuseSignature, ...installArgs, ...pair, '--rpc-url', rpcUrl, '--sender', accounts[0], '-vv'], `rejected-${label}.log`);
      const exit = await done;
      assert.notEqual(exit, 0, `${label} cannot install`);
      // Only a rejection of the substituted policy counts as a passing test.
      assert.match(await readFile(`rejected-${label}.log`, 'utf8'), /InvalidDefaultPolicies/);
    }));
    rejectedPolicies.push(...rejectedSpecs.map(([label]) => label));
  }

  const profiles = profileMode ? [
    { name: 'fresh-split', reuse: false, split: true },
    { name: 'fresh-combined', reuse: false, split: false },
    { name: 'reused-combined', reuse: true, split: false },
  ] : [{ name: 'default', reuse: true, split: false }];
  const commonTransactions = transactions.filter(tx => tx.phase === 'core' || tx.phase === 'shared-policy-setup');
  const profileResults: { name: string; phases: ReturnType<typeof summarizePhases>; [key: string]: unknown }[] = [];
  const [packageHashes, fixtureHashes] = await Promise.all([
    readFile('package-hashes.json', 'utf8').then(text => JSON.parse(text)),
    readFile('fixture-hashes.json', 'utf8').then(text => JSON.parse(text)),
  ]);

  for (const [profileIndex, profile] of profiles.entries()) {
    const firstTransaction = transactions.length;
    const beforeInstall = profileMode ? undefined : await evmSnapshot();
    const reusedStart = performance.now();
    let installed = await runForge(
      'script/InstallWorkOrder.s.sol:InstallWorkOrder',
      profile.reuse ? reuseSignature : freshSignature,
      profile.reuse ? [...installArgs, ...sharedPolicies] : installArgs,
      profileMode ? `work-order-${profile.name}.log` : 'work-order-install.log',
    );
    const installElapsedMs = performance.now() - reusedStart;
    reusedElapsedMs = installElapsedMs;
    if (profile.reuse) {
      assert(!installed.transactions.some(tx => tx.transactionType === 'CREATE'
        && ['DefaultAVACorePolicyBundle', 'DefaultAVAExtensionPolicyModule'].includes(tx.contractName ?? '')),
        'Reuse creates no duplicate stateless policies');
    }

    const exportInstallation = (broadcast: FoundryBroadcast) => exportPublicDeployment({
      broadcasts: [core, broadcast], artifact, verification, ...(profile.reuse ? { defaultPolicies } : {}),
    });
    const declaration = await exportInstallation(installed);
    if (!profileMode) {
      const calls = installed.transactions.filter(tx => tx.transactionType === 'CALL');
      assert(calls.length >= 2, 'WorkOrder fixture includes distinct installation calls');
      const [first, second] = calls;
      const swapped = { ...installed, transactions: installed.transactions.map(tx =>
        tx === first ? { ...tx, hash: second.hash } : tx === second ? { ...tx, hash: first.hash } : tx) };
      const emptyLocalLogs = { ...installed, receipts: installed.receipts.map(receipt => ({ ...receipt, logs: [] })) };
      const [, fromEmptyLocalLogs] = await Promise.all([
        assert.rejects(exportInstallation(swapped), error => error instanceof AvaReceiptError && error.code === 'receipt_mismatch'),
        exportInstallation(emptyLocalLogs),
      ]);
      assert.deepEqual(fromEmptyLocalLogs, declaration, 'Verified IDs come from canonical receipt logs');
    }

    const appId = key('independent.work-order.app.v1');
    const app = declaration.apps[appId];
    assert(app, 'Exporter discovers the new app using its receipts');
    assert.equal(Object.keys(declaration.apps).length, 1);
    assert(app.contracts.WorkOrderLedger && app.contracts.WorkOrderModule);
    const sdk = new AvaSdk(declaration.deployment), extensions = new AvaExtensions(sdk, {});
    await sdk.verify(client);

    const roles = ['requester', 'inspector', 'manager'].map(role => key(`independent.work-order.role.${role}.v1`));
    const subjects = roles.map((role, i) => keccak256(encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'address' }], [appId, role, accounts[i + 1]])));
    const allocationAction = key('ava.extension.allocation.record.v1');
    const requiredActions = [
      ['ava.core.register-evidence.v1', 'ava.core.register-correction-evidence.v1', 'ava.core.register-governed-object.v1',
        'ava.extension.request.create.v1', 'ava.extension.request.challenge.file.v1'].map(key),
      ['ava.core.form-recognised-state.v1', 'ava.core.transition-recognised-state.v1', 'ava.core.vest-recognised-state.v1',
        'ava.extension.request.challenge.resolve.v1'].map(key),
      [allocationAction],
    ];
    const requiredSubjects = roles.map((roleKey, i) => ({
      account: accounts[i + 1], roleKey, subjectId: subjects[i], actionKeys: requiredActions[i],
    }));
    const applicationModule = { capabilityKey: APPLICATION_CAPABILITY, module: app.contracts.WorkOrderModule.address };
    const expectations: InstallationExpectations = {
      appId, workflowKey: app.workflowKey, activePackageId: BigInt(app.packageId),
      modules: [applicationModule, ...app.modules.filter(binding => binding.capabilityKey !== APPLICATION_CAPABILITY)],
      requiredSubjects,
      administration: { root: accounts[0], application: accounts[0], pendingRoot: zeroAddress, pendingApplication: zeroAddress },
      correctionOrigins: app.correctionOrigins, sourceCorrectionBindings: app.sourceCorrectionBindings,
      forbiddenPermissions: [
        { account: accounts[2], roleKey: roles[1], actionKey: allocationAction },
        { account: accounts[0], roleKey: key('independent.work-order.bootstrap.v1'), actionKey: key('ava.core.register-rule-package.v1') },
      ],
    };

    let installationRecovery: { partial: Awaited<ReturnType<AvaExtensions['verifyInstallation']>>; resumedHash: Hex } | undefined;
    if (beforeInstall) {
      const recovered = await rehearseInstallRecovery(installed, beforeInstall, extensions, expectations);
      installed = recovered.broadcast;
      installationRecovery = { partial: recovered.partial, resumedHash: recovered.resumedHash };
      assert.deepEqual(await exportInstallation(installed), declaration, 'Recovery preserves the public installation identity');
    }
    await recordCosts('install', installed.transactions);

    const deploymentFile = profileMode ? `public-deployment-${profile.name}.json` : 'public-deployment.json';
    const declarationJson = formatJson(declaration);
    const deploymentSha256 = createHash('sha256').update(declarationJson, 'utf8').digest('hex');
    const [, installation] = await Promise.all([
      writeFile(deploymentFile, declarationJson),
      extensions.verifyInstallation(client, expectations),
    ]);
    assert.equal(installation.ready, true, formatJson(installation.findings));

    let installationDiagnostics;
    if (!profileMode) {
      const [wrong, repaired] = await Promise.all([
        extensions.verifyInstallation(client, { ...expectations,
          modules: [{ ...applicationModule, module: app.contracts.WorkOrderLedger.address }],
          requiredSubjects: [{ ...requiredSubjects[0], subjectId: subjects[1] }],
        }, installation.point),
        extensions.verifyInstallation(client, expectations, installation.point),
      ]);
      const wrongModule = wrong.findings.find(f => f.check === `module:${expectations.activePackageId}:${APPLICATION_CAPABILITY}`)?.status;
      const wrongSubject = wrong.findings.find(f => f.check === `subject:${subjects[1]}:canonical`)?.status;
      assert.equal(wrong.ready, false);
      assert.equal(wrongModule, 'mismatch');
      assert.equal(wrongSubject, 'mismatch');
      assert.equal(repaired.ready, true, formatJson(repaired.findings));
      installationDiagnostics = { wrongModule, wrongSubject, correctedDeclarationReady: repaired.ready, point: repaired.point };
    }
    assert.equal(app.requiredSubjects.length, 3, 'Bootstrap publisher is deactivated');
    assert.equal(app.correctionOrigins.length, 1);
    assert.equal(app.sourceCorrectionBindings.length, 1);

    const ledger = app.contracts.WorkOrderLedger;
    let ruleGovernance: AvaExtensions | undefined, replacementModule: Address | undefined;
    if (ruleLifecycleMode) {
      const bootstrap = await runForge('script/InstallRuleLifecycle.s.sol:InstallRuleLifecycle',
        'run(address,address,address,address,address,address)',
        [accounts[0], coreAddresses.kernel, coreAddresses.challenges, ...accounts.slice(1, 4)], 'rule-bootstrap.log');
      const createdContract = (name: string) => {
        const matching = bootstrap.transactions.filter(tx => tx.transactionType === 'CREATE' && tx.contractName === name);
        assert.equal(matching.length, 1, name);
        assert(matching[0].contractAddress, name);
        return matching[0].contractAddress as Address;
      };
      ruleGovernance = new AvaExtensions(sdk, { ruleGovernance: createdContract('AVARecognisedRuleGovernance') });
      replacementModule = createdContract('RetiredWorkOrderModule');
      await recordCosts('rule-bootstrap', bootstrap.transactions);
    }

    const token = randomBytes(32).toString('base64url');
    let interruptedSend: { attempts: Hex[]; accepted: number } | undefined;
    const relayClient = ruleLifecycleMode ? {
      ...client,
      sendRawTransaction: async (request: Parameters<typeof client.sendRawTransaction>[0]) => {
        if (!interruptedSend) return client.sendRawTransaction(request);
        const send = interruptedSend;
        send.attempts.push(keccak256(request.serializedTransaction));
        if (send.attempts.length === 1) throw new Error('Synthetic interruption before node submission');
        await client.sendRawTransaction(request);
        send.accepted++;
        throw new Error('Synthetic interruption after node acceptance');
      },
    } : client;

    service = await buildAvaService({
      client: relayClient, sdk, token, extensions: ruleGovernance,
      databasePath: resolve(profileMode ? `service-${profile.name}.sqlite` : 'service.sqlite'),
      additionalSources: { workOrders: { address: ledger.address, abi: ledger.abi } },
    });
    await service.app.listen({ host: '127.0.0.1', port: 0 });
    const remote = new AvaServiceClient(service.app.listeningOrigin, token);
    assert.equal((await remote.health()).status, 'synced');

    const authority = (i: number) => ({ roleKey: roles[i], authorityId: subjects[i] });
    const setPermissionCall = (role: Hex, action: Hex, allowed: boolean): AvaCall => ({
      to: coreAddresses.authority,
      data: encodeFunctionData({ abi: avaAbis.authority, functionName: 'setPermission', args: [appId, role, action, allowed] }),
    });
    const readOrderReceipt = <T = { effectHash: Hex; orderId: Hex }>(id: bigint) =>
      client.readContract({ address: ledger.address, abi: ledger.abi, functionName: 'getReceipt', args: [id] }) as Promise<T>;

    let sequence = 0;
    const classifyPhase = (operation: string) =>
      operation.startsWith('rule-') ? 'rule-lifecycle'
      : operation.startsWith('handover-') ? 'installation-handover'
      : profileMode && (operation === 'revoke-manager' || operation === 'restore-manager') ? 'verification-permissions'
      : profileMode && ['correction-evidence', 'challenge-completed-effect', 'resolve-finite-correction'].includes(operation)
        ? 'correction' : 'business';
    const execute = async (actor: number, operation: string, call: AvaCall, abi: Abi = []) => {
      const { hash } = await submitAndConfirm(sdk, client, remote, signers[actor], `work-order:${++sequence}`, call, abi);
      await recordCost(classifyPhase(operation), operation, hash);
      return hash;
    };
    const refused = (actor: number, call: AvaCall, abi: Abi = [], expectedError?: string) =>
      assertSimulationReverted(sdk, client, signers[actor], call, abi, expectedError);
    const created = async (actor: number, operation: string, call: AvaCall, event: Parameters<AvaSdk['createdId']>[2]) =>
      (await sdk.createdId(client, await execute(actor, operation, call), event)).id;
    const contracts = sdk.contracts(client);

    // Check what the proposed and current administrators can do before and after acceptance.
    let handover: { overgrant: typeof installation; unavailable: typeof installation; repaired: typeof installation } | undefined;
    if (!profileMode) {
      const proposeAdmin = (account: Address): AvaCall => ({ to: coreAddresses.applications,
        data: encodeFunctionData({ abi: avaAbis.applications, functionName: 'proposeApplicationAdmin', args: [appId, account] }) });
      const acceptAdmin: AvaCall = { to: coreAddresses.applications,
        data: encodeFunctionData({ abi: avaAbis.applications, functionName: 'acceptApplicationAdmin', args: [appId] }) };
      const inspectorAllocation = (allowed: boolean) => setPermissionCall(roles[1], allocationAction, allowed);

      await execute(0, 'handover-nominate-initial', proposeAdmin(accounts[5]));
      await execute(5, 'handover-accept-initial', acceptAdmin);
      await execute(5, 'handover-overgrant-inspector', inspectorAllocation(true));
      const inspectorAllocationCheck = `permission:forbidden:${accounts[2]}:${roles[1]}:${allocationAction}`;
      const delegated = { ...expectations, administration: { ...expectations.administration, application: accounts[5] } };
      const overgrant = await extensions.verifyInstallation(client, delegated);
      assert.equal(overgrant.ready, false);
      assert.deepEqual(findingStatuses(overgrant), [[inspectorAllocationCheck, 'mismatch']]);

      await execute(5, 'handover-nominate-successor', proposeAdmin(accounts[6]));
      const [pending] = await Promise.all([extensions.verifyInstallation(client, delegated), refused(6, inspectorAllocation(false))]);
      assert.deepEqual(findingStatuses(pending), [
        ['administration:pendingApplication', 'mismatch'], [inspectorAllocationCheck, 'mismatch'],
      ]);
      await execute(6, 'handover-accept-successor', acceptAdmin);
      await refused(5, inspectorAllocation(false));
      await execute(6, 'handover-repair-inspector', inspectorAllocation(false));

      const successor = { ...expectations, administration: { ...expectations.administration, application: accounts[6] } };
      const inspectorPermissionRead = encodeFunctionData({ abi: avaAbis.authority, functionName: 'isAuthorised',
        args: [accounts[2], appId, roles[1], allocationAction] });
      const unavailableClient = createPublicClient({ transport: custom({ request: async request => {
        const [call] = Array.isArray(request.params) ? request.params : [];
        if (request.method === 'eth_call' && call?.data === inspectorPermissionRead) {
          throw { code: -32603, message: 'Synthetic permission read failure' };
        }
        return client.request(request as never);
      } }, { retryCount: 0 }) });
      const repaired = await extensions.verifyInstallation(client, successor);
      assert.equal(repaired.ready, true, formatJson(repaired.findings));
      const [unavailable, rechecked] = await Promise.all([
        extensions.verifyInstallation(unavailableClient, successor, repaired.point),
        extensions.verifyInstallation(client, successor, repaired.point),
      ]);
      assert.equal(unavailable.ready, false);
      assert.deepEqual(findingStatuses(unavailable), [[inspectorAllocationCheck, 'unavailable']]);
      assert.equal(rechecked.ready, true);
      handover = { overgrant, unavailable, repaired };
    }

    // Register the evidence and order, recognise completion, approve the request and close the order.
    const workflowKey = app.workflowKey, packageId = BigInt(app.packageId), disclosurePolicyId = BigInt(app.disclosurePolicyId);
    const responseClass = key('independent.work-order.response.close.v1'), burdenHash = key('independent.work-order.burden.inspection.v1');
    const expiry = profileMode ? profileExpiry : (await client.getBlock()).timestamp + 3600n;

    async function prepareOrder(orderId: Hex, completionHash: Hex, prefix = '') {
      const parametersHash = keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }], [orderId, completionHash]));
      const commitment = await contracts.requests.read.commitmentFor([appId, ledger.address, responseClass, parametersHash, burdenHash, expiry]);
      const evidence = { appId, workflowKey, packageId, ...authority(0), subjectId: subjects[0], commitment: completionHash,
        evidenceTypeHash: key('independent.work-order.evidence.inspection.v1'), disclosurePolicyId, uri: 'local:synthetic-inspection' };
      const evidenceId = await created(1, `${prefix}register-inspection`, sdk.registerEvidence(evidence), EVENTS.evidence);
      const objectId = await created(1, `${prefix}register-work-order`, sdk.registerObject({ ...evidence,
        objectTypeKey: key('independent.work-order.object.v1'), objectCommitment: commitment,
        parentObjectId: 0n, evidenceReceiptId: evidenceId, metadataHash: parametersHash }), EVENTS.object);
      const formationInput = { governedObjectId: objectId, ...authority(1), stage: Stage.Verification,
        status: RecognitionStatus.Provisional, reasonHash: key('Inspector observed synthetic completion'), reasonURI: 'local:inspection' };
      const formation = profile.split ? sdk.formRecognition(formationInput)
        : sdk.formChallengeable(formationInput, key('Synthetic inspection accepted'), 'local:inspection');
      if (!prefix) await refused(1, formation);
      const stateId = await created(2, `${prefix}inspector-recognition`, formation, EVENTS.recognition);
      const transition = { recognisedStateId: stateId, ...authority(1), reasonHash: key('Synthetic inspection accepted'), reasonURI: 'local:inspection' };
      if (profile.split) await execute(2, `${prefix}mark-challengeable`, sdk.transition({ ...transition, toStatus: RecognitionStatus.Challengeable }));
      await execute(2, `${prefix}vest`, sdk.vest({ ...transition, toStatus: RecognitionStatus.Vested }));
      const requestId = await created(1, `${prefix}request-close`, sdk.createRequest({ recognisedStateId: stateId,
        executor: ledger.address, responseClass, parametersHash, burdenHash, validUntil: expiry }, authority(0)), EVENTS.request);
      const close = (completion = completionHash): AvaCall => ({ to: ledger.address,
        data: encodeFunctionData({ abi: ledger.abi, functionName: 'closeOrder', args: [requestId, orderId, completion] }) });
      return { orderId, evidence, evidenceId, objectId, stateId, requestId, parametersHash, close };
    }

    const { orderId, evidence, evidenceId, objectId, stateId, requestId, parametersHash, close } = await prepareOrder(
      key('work-order:repair-pump-17'), key('Synthetic inspection report: pump 17 completed'));
    const allocation = sdk.allocate(requestId, authority(2));
    await Promise.all([refused(4, close(), ledger.abi), refused(1, allocation)]);
    await execute(3, 'allocate-close', allocation);

    const managerPermission = (enabled: boolean) => setPermissionCall(roles[2], allocationAction, enabled);
    await execute(0, 'revoke-manager', managerPermission(false));
    await refused(4, close(), ledger.abi);
    assert.equal((await sdk.request(client, requestId)).record.consumed, false);
    await execute(0, 'restore-manager', managerPermission(true));
    await refused(4, close(key('different inspection')), ledger.abi);
    await execute(4, 'close-work-order', close(), ledger.abi);

    const [, originalRecognition, originalRequestResp, originalReceipt] = await Promise.all([
      refused(4, close(), ledger.abi), sdk.recognition(client, stateId), sdk.request(client, requestId), readOrderReceipt(requestId),
    ]);
    const originalRequest = originalRequestResp.record;
    assert.equal(originalRequest.completed, true);
    assert.equal(originalReceipt.orderId, orderId);
    assert.equal(originalReceipt.effectHash, originalRequest.effectHash);

    // Change the intake rule, then finish a request approved under the previous package.
    let ruleLifecycle: { replacementPackageId: string; backlogRequestId: bigint; checks: Record<string, boolean> } | undefined;
    if (ruleGovernance && replacementModule) {
      const backlog = await prepareOrder(key('work-order:repair-pump-18'), key('Synthetic inspection report: pump 18 completed'), 'rule-backlog-');
      await execute(3, 'rule-backlog-allocate', sdk.allocate(backlog.requestId, authority(2)));

      const governor = ruleGovernance, controller = governor.ruleGovernance(client).address, successorModule = replacementModule;
      const governingWorkflowKey = key('independent.work-order.governance.v1');
      const [originalBacklogRecognition, approvedResp, governingPackageId, previous] = await Promise.all([
        sdk.recognition(client, backlog.stateId), sdk.request(client, backlog.requestId),
        contracts.packages.read.getActivePackageId([appId, governingWorkflowKey]), contracts.packages.read.getRulePackageById([packageId]),
      ]);
      const approved = approvedResp.record;
      assert.equal(approved.packageId, packageId);
      assert.equal(approved.allocator.toLowerCase(), accounts[3].toLowerCase());
      assert(approved.approvedAt > 0n && !approved.consumed && !approved.completed);

      const bindings = app.modules.map(b => b.capabilityKey === APPLICATION_CAPABILITY ? { ...b, module: successorModule } : b);
      assert.equal(bindings.filter(b => b.module === successorModule).length, 1);
      const proposed = { appId, workflowKey, ...authority(2), version: previous.version + 1n,
        compatibilityKey: previous.compatibilityKey, uri: 'local:work-order/close-intake' };
      const competingUri = 'local:work-order/competing-revision-2';

      async function propose(terms: typeof proposed) {
        const commitment = await contracts.packages.read.revisionCommitment([terms, packageId, bindings]);
        const revisionEvidence = { ...evidence, workflowKey: governingWorkflowKey, packageId: governingPackageId,
          commitment: key(`Synthetic proposal evidence ${terms.uri}`), uri: terms.uri };
        const revisionEvidenceId = await created(1, 'rule-evidence', sdk.registerEvidence(revisionEvidence), EVENTS.evidence);
        const revisionObject = await created(1, 'rule-object', sdk.registerObject({ ...revisionEvidence,
          objectTypeKey: key('ava.rule-revision.proposal.v1'), objectCommitment: commitment,
          metadataHash: commitment, parentObjectId: 0n, evidenceReceiptId: revisionEvidenceId }), EVENTS.object);
        const reasonHash = key('Synthetic revision terms verified'), reasonURI = 'local:rule-verification';
        const sourceStateId = await created(2, 'rule-recognise', sdk.formChallengeable({ governedObjectId: revisionObject,
          ...authority(1), stage: Stage.Verification, status: RecognitionStatus.Provisional, reasonHash, reasonURI }, reasonHash, reasonURI),
          EVENTS.recognition);
        await execute(2, 'rule-vest', sdk.vest({ recognisedStateId: sourceStateId, ...authority(1),
          toStatus: RecognitionStatus.Vested, reasonHash, reasonURI }));
        const { state } = await sdk.recognition(client, sourceStateId);
        const call = governor.registerRuleProposal({ sourceStateId, expectedSourceTransitionId: state.lastTransitionId,
          expectedTargetPackageId: packageId, correctionOfAppliedProposal: 0n }, terms, bindings, authority(0));
        const hash = await execute(1, 'rule-register-proposal', call, avaExtensionAbis.ruleGovernance);
        return (await governor.createdId(client, hash, EVENTS.ruleProposal)).id;
      }

      const proposalId = await propose(proposed), competingId = await propose({ ...proposed, uri: competingUri });
      await writeFile('rule-handoff.json', formatJson({ deployment: sdk.deployment, governor: controller,
        authority: authority(2), proposalId, competingId, competingUri, proposed, bindings, originalPackageId: packageId }));
      const { done: reviserDone } = start(process.execPath, ['build/rule-reviser.js', 'rule-handoff.json', 'rule-revision.json'], 'rule-reviser.log', {
        AVA_RULE_RPC_URL: rpcUrl, AVA_RULE_SERVICE_URL: service.app.listeningOrigin, AVA_RULE_SERVICE_TOKEN: token,
      });
      assert.equal(await reviserDone, 0, 'Independent rule reviser failed; inspect rule-reviser.log');
      const revision = JSON.parse(await readFile('rule-revision.json', 'utf8')) as {
        replacementPackageId: string; hash: Hex; checks: Record<string, boolean>;
      };
      const replacementPackageId = BigInt(revision.replacementPackageId);
      await recordCost('rule-lifecycle', 'rule-activate', revision.hash);

      const beforeExpectations = { ...expectations, governanceController: controller,
        requiredSubjects: [
          { ...requiredSubjects[0], actionKeys: [...requiredActions[0], key('ava.extension.rule-governance.propose.v1')] },
          requiredSubjects[1],
          { ...requiredSubjects[2], actionKeys: [...requiredActions[2], key('ava.extension.rule-governance.revise.v1')] },
        ],
        administration: { ...expectations.administration, application: accounts[6] } };
      const [stale, current] = await Promise.all([
        governor.verifyInstallation(client, beforeExpectations),
        governor.verifyInstallation(client, { ...beforeExpectations, activePackageId: replacementPackageId,
          historicalPackageIds: [packageId], modules: [...bindings, ...app.modules.map(b => ({ ...b, packageId }))],
          sourceCorrectionBindings: [...app.sourceCorrectionBindings, ...app.sourceCorrectionBindings.map(b => ({ ...b, packageId }))] }),
      ]);
      assert.deepEqual(stale.findings.map(finding => finding.check), ['activePackage']);
      assert.equal(current.ready, true, formatJson(current.findings));

      const successorEvidence = { ...evidence, packageId: replacementPackageId,
        commitment: key('Synthetic evidence under replacement package'), uri: 'local:work-order/revision-2/evidence' };
      const successorEvidenceId = await created(1, 'rule-successor-evidence', sdk.registerEvidence(successorEvidence), EVENTS.evidence);
      const newOrderTerms = { objectTypeKey: key('independent.work-order.object.v1'), parentObjectId: 0n,
        objectCommitment: key('A new WorkOrder after retirement'), metadataHash: parametersHash };
      const [, , backlogBeforeClose] = await Promise.all([
        refused(1, sdk.registerObject({ ...evidence, ...newOrderTerms, evidenceReceiptId: evidenceId }), avaAbis.kernel, 'InvalidState'),
        refused(1, sdk.registerObject({ ...successorEvidence, ...newOrderTerms, evidenceReceiptId: successorEvidenceId }),
          [{ type: 'error', name: 'WorkOrderIntakeClosed', inputs: [] }], 'WorkOrderIntakeClosed'),
        sdk.request(client, backlog.requestId),
      ]);
      assert.deepEqual(backlogBeforeClose.record, approved);

      // Interrupt relay submission, recover the original transaction and confirm that the order closes.
      const signedBacklog = await sdk.sign(client, signers[4], backlog.close(), ledger.abi);
      const backlogKey = `work-order:${++sequence}`;
      const { hash, serializedTransaction } = signedBacklog;
      const identity = { key: backlogKey, hash };
      const send = { attempts: [] as Hex[], accepted: 0 };
      interruptedSend = send;
      const firstSend = await remote.submit(backlogKey, serializedTransaction);
      assert.equal(firstSend.status, 'unknown', 'The relay must preserve an interrupted submission as uncertain');
      const status = await remote.transaction(backlogKey);
      assert.deepEqual({ key: status.key, hash: status.hash, status: status.status }, { ...identity, status: 'unknown' });
      assert.equal((await remote.submit(backlogKey, serializedTransaction)).status, 'unknown');
      const aliasKey = `${backlogKey}:retry`;
      const alias = await remote.submit(aliasKey, serializedTransaction);
      assert.deepEqual({ key: alias.key, hash: alias.hash, status: alias.status }, { key: aliasKey, hash, status: 'unknown' });
      await assert.rejects(remote.observeTransaction(identity, { pollIntervalMs: 10, timeoutMs: 150 }),
        error => error instanceof AvaServiceError && error.code === 'observation_timeout');
      const differentBytes = `${serializedTransaction.slice(0, -2)}${serializedTransaction.endsWith('00') ? '01' : '00'}` as Hex;
      await assert.rejects(remote.recoverSubmit(backlogKey, differentBytes),
        error => error instanceof AvaServiceError && error.code === 'transaction_conflict');
      assert.deepEqual(send, { attempts: [hash], accepted: 0 });
      assert.deepEqual((await sdk.request(client, backlog.requestId)).record, approved);

      const recovered = await remote.recoverSubmit(backlogKey, serializedTransaction);
      assert.equal(recovered.status, 'unknown', 'A lost response after node acceptance still needs observation');
      const observed = await remote.observeTransaction(identity, { pollIntervalMs: 10 });
      assert.equal(observed.status, 'confirmed');
      assert.equal(observed.nonce, firstSend.nonce);
      const receipt = await client.getTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success');
      assert.equal(observed.blockHash, receipt.blockHash);
      const [block, reRecovered] = await Promise.all([
        client.getBlock({ blockNumber: receipt.blockNumber }),
        remote.recoverSubmit(backlogKey, serializedTransaction),
      ]);
      assert.equal(block.hash, observed.blockHash);
      assert.equal(reRecovered.status, 'confirmed');
      assert.deepEqual(send, { attempts: [hash, hash], accepted: 1 });
      interruptedSend = undefined;
      const transactionRecovery = { ...identity, nonce: observed.nonce, blockHash: receipt.blockHash,
        attempts: send.attempts.length, accepted: send.accepted };
      await recordCost('rule-lifecycle', 'rule-backlog-close', hash, receipt);

      const [, closedResp, backlogRecognition, backlogReceipt, backlogEffects] = await Promise.all([
        refused(4, backlog.close(), ledger.abi), sdk.request(client, backlog.requestId), sdk.recognition(client, backlog.stateId),
        readOrderReceipt<{ orderId: Hex; effectHash: Hex; sourceTransitionId: bigint }>(backlog.requestId),
        remote.events({ source: 'workOrders', expectedSourceAddress: ledger.address,
          event: 'WorkOrderClosed', arg: { name: 'requestId', value: backlog.requestId.toString() } }),
      ]);
      const closed = closedResp.record;
      assert(closed.completed && closed.consumed && closed.effectHash !== approved.effectHash);
      assert.equal(closed.triggeredBy.toLowerCase(), accounts[4].toLowerCase());
      assert.deepEqual({ ...closed, completed: approved.completed, consumed: approved.consumed, effectHash: approved.effectHash,
        triggeredBy: approved.triggeredBy, consumedAt: approved.consumedAt, completedAt: approved.completedAt }, approved);
      assert.deepEqual(backlogRecognition, originalBacklogRecognition);
      assert.equal(backlogReceipt.orderId, backlog.orderId);
      assert.equal(backlogReceipt.effectHash, closed.effectHash);
      assert.equal(backlogReceipt.sourceTransitionId, approved.recognisedStateTransitionId);
      assert.equal(backlogEffects.items.length, 1);

      ruleLifecycle = { proposalId, competingId, ...revision, backlogRequestId: backlog.requestId, transactionRecovery,
        checks: { ...revision.checks, predecessorIntakeRefused: true, successorIntakeRefused: true,
          approvedBacklogExecutedOnce: true, explicitRecovery: true },
        oldInstallationRefused: !stale.ready, successorInstallation: current } as typeof ruleLifecycle & Record<string, unknown>;
    }

    // Check that HTTP history links the correction to the original effect.
    const correctionEvidence = { ...evidence,
      commitment: key('Synthetic follow-up inspection: closure occurred, earlier report omitted a limitation'),
      uri: 'local:follow-up-inspection' };
    const ordinaryEvidence = sdk.registerEvidence(correctionEvidence);
    const admissionPackageId = ruleLifecycle ? BigInt(ruleLifecycle.replacementPackageId) : undefined;
    if (admissionPackageId !== undefined) await refused(1, ordinaryEvidence);
    const correctionEvidenceId = await created(1, 'correction-evidence', admissionPackageId === undefined
      ? ordinaryEvidence : sdk.registerCorrectionEvidence(correctionEvidence, admissionPackageId, key('Historical inspection follow-up')),
      EVENTS.evidence);
    if (admissionPackageId !== undefined) {
      const [admittedBy] = await contracts.evidence.read.correctionEvidenceAdmissions([correctionEvidenceId]);
      assert.equal(admittedBy, admissionPackageId);
    }
    const challengeId = await created(1, 'challenge-completed-effect', sdk.fileRequestChallenge(requestId,
      RequestChallengeTarget.Effect, correctionEvidenceId, authority(0), key('Examine limited inspection claim after closure')),
      EVENTS.challenge);
    const caseId = await contracts.requests.read.correctionReviewCaseIdByChallenge([challengeId]);
    const finding = { existingFindingId: 0n, supersedesFindingId: 0n,
      claimHash: key('Closure occurred; follow-up inspection limits the earlier completion claim'),
      useScopeHash: key('This work-order closure only; no second execution or operational safety certification'),
      burdenHash: key('Original immutable closure receipt and synthetic follow-up inspection') };
    const resolveCorrection = sdk.resolveRequestChallenge({ challengeId, expectedPreviousResolutionId: 0n, ...authority(1),
      decisionEvidenceId: correctionEvidenceId, outcome: RequestResolutionOutcome.Residual,
      reasonHash: key('Retain completed closure and record finite later finding'),
      remedy: { asset: zeroAddress, recipient: zeroAddress, amount: 0n }, finding });
    await refused(1, resolveCorrection);
    await execute(2, 'resolve-finite-correction', resolveCorrection);

    const [correction, afterRecognition, afterRequestResp, afterReceipt, , listedStates, listedRequests, effects, corrections] =
      await Promise.all([
        sdk.correctionCase(client, caseId), sdk.recognition(client, stateId), sdk.request(client, requestId),
        readOrderReceipt(requestId), refused(4, close(), ledger.abi),
        remote.recognitions(appId), remote.requests(appId),
        remote.events({ source: 'workOrders', expectedSourceAddress: ledger.address,
          event: 'WorkOrderClosed', arg: { name: 'requestId', value: requestId.toString() } }),
        remote.corrections(appId),
      ]);
    assert.deepEqual([correction.record.input.packageId, correction.record.input.targetPackageId, correction.record.input.targetId],
      [packageId, packageId, requestId]);
    assert(correction.originRecord?.family === 'request');
    assert.equal(correction.originRecord.record.outcome, RequestResolutionOutcome.Residual);
    assert(correction.finding);
    assert.deepEqual(
      [correction.finding.claimHash, correction.finding.useScopeHash, correction.finding.burdenHash, correction.finding.verifier.toLowerCase()],
      [finding.claimHash, finding.useScopeHash, finding.burdenHash, accounts[2].toLowerCase()],
    );
    assert.deepEqual(afterRecognition, originalRecognition);
    assert.deepEqual(afterRequestResp.record, originalRequest);
    assert.deepEqual(afterReceipt, originalReceipt);
    assert.equal(listedStates.items.length, ruleLifecycle ? 4 : 1);
    assert.equal(listedStates.items.find(item => item.state.id === stateId.toString())?.state.status, RecognitionStatus.Vested);
    assert.equal(listedRequests.items.length, ruleLifecycle ? 2 : 1);
    assert.equal(listedRequests.items.find(item => item.record.id === requestId.toString())?.record.completed, true);
    if (ruleLifecycle) {
      assert.equal(listedRequests.items.find(item => item.record.id === ruleLifecycle.backlogRequestId.toString())?.record.completed, true);
      ruleLifecycle.checks.historicalCorrectionAfterReplacement = true;
    }
    assert.equal(effects.items.length, 1, 'HTTP projection retains exactly one closure');
    assert.equal(corrections.items.length, 1);
    assert.equal(corrections.items[0].finding?.claimHash, finding.claimHash);

    const ids = { objectId, evidenceId, stateId, requestId, challengeId, caseId };
    const httpHistory = { recognitionCount: listedStates.items.length, requestCount: listedRequests.items.length,
      effectCount: effects.items.length, correctionCount: corrections.items.length };
    const checks = { wrongActor: true, allocationRequired: true, currentRevocation: true, exactParameters: true,
      onceOnly: true, finiteFinding: true, immutableOriginalHistory: true };

    if (profileMode) {
      const branchTransactions = transactions.slice(firstTransaction);
      const phases = summarizePhases(branchTransactions, ['install', 'business', 'correction', 'verification-permissions']);
      assert.equal(branchTransactions.filter(tx => tx.phase === 'verification-permissions').length, 2);
      assert.equal(branchTransactions.filter(tx => tx.phase === 'business').length, profile.split ? 8 : 7);
      assert.equal(branchTransactions.filter(tx => tx.phase === 'correction').length, 3);
      profileResults.push({ name: profile.name, policies: profile.reuse ? 'shared' : 'fresh',
        recognition: profile.split ? 'split' : 'combined', installElapsedMs, installation, ids,
        originalRecognition, originalRequest, originalReceipt, correction, http: httpHistory, checks,
        phases, transactions: branchTransactions, deploymentFile, deploymentSha256 });
      await service.app.close();
      service = undefined;
      if (profileIndex + 1 < profiles.length) {
        await evmRevert(snapshot);
        snapshot = await evmSnapshot();
      }
    } else {
      const phases = summarizePhases(transactions, ['core', 'shared-policy-setup', 'fresh-install', 'install',
        'installation-handover', 'business', ...(ruleLifecycle ? ['rule-bootstrap', 'rule-lifecycle'] : [])]);
      await writeFile(ruleLifecycle ? 'lifecycle-evidence.json' : 'evidence.json', formatJson({
        status: 'scoped-checks-passed', chainId: 31337, observedAt: new Date().toISOString(),
        policyReuse: { defaultPolicies, rejectedPolicies, freshElapsedMs, reusedElapsedMs,
          note: 'Two local installation branches from one snapshot after shared-policy setup; setup is separately counted.' },
        packageHashes, fixtureHashes, installation, installationDiagnostics, installationRecovery, handover, ids, ruleLifecycle,
        deploymentVerification: { coreTransactions: core.transactions.length, appTransactions: installed.transactions.length,
          deterministicCreations: core.transactions.filter(tx => tx.transactionType === 'CREATE2').length,
          changedCreationAddressRefused: true, swappedHashesRefused: true, usesRpcRegistrationLogs: true },
        originalRecognition, originalRequest, originalReceipt, correction,
        http: httpHistory, checks, phases, transactions, deploymentSha256,
      }));
    }
  }

  if (profileMode) {
    assert.equal(profileResults.length, 3);
    const delta = (before: number, after: number, phase: string) => {
      const a = profileResults[before].phases[phase], b = profileResults[after].phases[phase];
      return { transactions: b.transactions - a.transactions, gasUsed: b.gasUsed - a.gasUsed,
        calldataBytes: b.calldataBytes - a.calldataBytes };
    };
    await writeFile('evidence.json', formatJson({
      status: 'scoped-checks-passed', chainId: 31337, observedAt: new Date().toISOString(),
      packageHashes, fixtureHashes, defaultPolicies,
      baseline: 'Each branch begins from the same post-Core, post-shared-policy snapshot; shared setup is counted once.',
      phases: summarizePhases(commonTransactions, ['core', 'shared-policy-setup']),
      comparisons: { combinedVsSplitBusiness: delta(0, 1, 'business'),
        reusedVsFreshInstall: delta(1, 2, 'install'), reusedVsFreshBusiness: delta(1, 2, 'business') },
      commonTransactions, profiles: profileResults,
    }));
  }
  console.log(`WorkOrder checks passed. Evidence saved to ${resolve(ruleLifecycleMode ? 'lifecycle-evidence.json' : 'evidence.json')}`);
  mainSucceeded = true;
} finally {
  let closeError: unknown;
  let hasCloseError = false;
  let logError: unknown;
  let hasLogError = false;
  try {
    if (service) await service.app.close();
  } catch (error) {
    closeError = error;
    hasCloseError = true;
  } finally {
    for (const child of [...processes].reverse()) await stopChild(child);
    for (const result of await Promise.allSettled(logs)) {
      if (result.status === 'rejected') {
        logError = result.reason;
        hasLogError = true;
        break;
      }
    }
    process.off('SIGINT', terminate);
    process.off('SIGTERM', terminate);
  }
  if (mainSucceeded) {
    if (hasCloseError) throw closeError;
    if (hasLogError) throw logError;
  }
}
