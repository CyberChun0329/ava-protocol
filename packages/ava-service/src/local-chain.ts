import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createReadStream } from 'node:fs';
import { chmod, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createServer } from 'node:net';
import {
  createPublicClient,
  createWalletClient,
  http,
  keccak256,
  toHex,
  type Abi,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionReceipt,
  type Transport,
  type WalletClient,
} from 'viem';
import { mnemonicToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';
import { AvaExtensions, AvaSdk, avaAbis, type CoreAddresses } from '@ava-protocol/sdk';
import { inspectAnvilState } from './anvil-state.ts';
import { isBytes32Hex, parseUint256Decimal, sameBlockHash } from './chain-policy.ts';

const artifactSources: Record<string, string> = {
  DefaultAVACorePolicyBundle: 'DefaultAVACoreRuleModules.sol',
  AVARequestCompensation: 'AVARequestAllocation.sol',
};
type CompiledArtifact = {
  abi: Abi;
  bytecode: {
    object: Hex;
    linkReferences?: Record<string, Record<string, { start: number; length: number }[]>>;
  };
};
const artifactCache = new Map<string, Promise<CompiledArtifact>>();
export function artifact(name: string, source = artifactSources[name] ?? `${name}.sol`): Promise<CompiledArtifact> {
  const filePath = resolve(`.build/out/${source}/${name}.json`);
  const cached = artifactCache.get(filePath);
  if (cached) return cached;
  const pending = readFile(filePath, 'utf8')
    .then(text => JSON.parse(text) as CompiledArtifact)
    .catch(error => {
      if (artifactCache.get(filePath) === pending) artifactCache.delete(filePath);
      throw error;
    });
  artifactCache.set(filePath, pending);
  return pending;
}
async function writeCheckpointFile(filePath: string, payload: string): Promise<void> {
  const tempPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  try {
    await writeFile(tempPath, payload, { mode: 0o600, flag: 'wx' });
    await rename(tempPath, filePath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== 'EEXIST') {
      await rm(tempPath, { force: true }).catch(() => {});
    }
    throw error;
  }
}
async function availablePort() {
  const server = createServer();
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  try {
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('No local port');
    return address.port;
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
}
const FOUNDRY_MNEMONIC = 'test test test test test test test test test test test junk';
const foundryAccountCache = new Map<number, ReturnType<typeof mnemonicToAccount>>();
function foundryAccount(addressIndex: number): ReturnType<typeof mnemonicToAccount> {
  let account = foundryAccountCache.get(addressIndex);
  if (!account) {
    account = mnemonicToAccount(FOUNDRY_MNEMONIC, { addressIndex });
    foundryAccountCache.set(addressIndex, account);
  }
  return account;
}

export async function stopProcess(proc: ChildProcess, graceMs = 5_000) {
  if (proc.exitCode !== null || proc.signalCode !== null || proc.pid === undefined) return;
  await new Promise<void>(resolve => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(killTimer);
      proc.off('exit', done);
      proc.off('error', done);
      resolve();
    };
    const killTimer = setTimeout(() => {
      if (proc.exitCode !== null || proc.signalCode !== null) {
        done();
        return;
      }
      try {
        if (!proc.kill('SIGKILL') && (proc.exitCode !== null || proc.signalCode !== null)) {
          done();
        }
      } catch {
        done();
      }
    }, Math.max(1, graceMs));
    killTimer.unref();
    proc.once('exit', done);
    proc.once('error', done);
    try {
      if (!proc.kill('SIGTERM') && (proc.exitCode !== null || proc.signalCode !== null)) {
        done();
      }
    } catch {
      done();
    }
  });
}
export interface LocalChain {
  process: ChildProcess;
  rpcUrl: string;
  client: PublicClient;
  wallets: WalletClient<Transport, typeof foundry, ReturnType<typeof mnemonicToAccount>>[];
  close: () => Promise<void>;
}
export async function localChain(accountCount = 6, options: { statePath?: string } = {}): Promise<LocalChain> {
  if (!Number.isSafeInteger(accountCount) || accountCount < 6) {
    throw new RangeError('Local chain accountCount must be an integer of at least 6');
  }
  let genesisTimestamp: bigint | undefined;
  let expectedHead: { number: bigint; hash: Hex } | undefined;
  const checkpointPath = options.statePath && `${options.statePath}.checkpoint.json`;
  if (options.statePath) {
    let exists = false;
    try {
      await stat(options.statePath);
      exists = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    if (exists) {
      try {
        const checkpoint = JSON.parse(await readFile(checkpointPath!, 'utf8'));
        const headNumber = parseUint256Decimal(checkpoint.head?.number);
        if (checkpoint.version !== 1 || checkpoint.status !== 'saved'
          || headNumber === undefined
          || !isBytes32Hex(checkpoint.head.hash)) throw new Error();
        const state = await inspectAnvilState(createReadStream(options.statePath), headNumber);
        if (state.genesisTimestamp === undefined || !state.containsHead || state.sha256 !== checkpoint.sha256) throw new Error();
        genesisTimestamp = state.genesisTimestamp;
        expectedHead = { number: headNumber, hash: checkpoint.head.hash };
      } catch { throw new Error('Invalid persisted Anvil state checkpoint'); }
    } else {
      try { await readFile(checkpointPath!); throw new Error('Missing persisted Anvil state checkpoint data'); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
    }
    // An interrupted save leaves a marker and requires checkpoint recovery before reopening.
    await writeCheckpointFile(checkpointPath!, JSON.stringify({ version: 1, status: 'running' }));
  }
  const port = await availablePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const process = spawn('anvil', ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337',
    '--accounts', String(accountCount), '--silent', ...(options.statePath
      ? ['--state', options.statePath, '--state-interval', '1', '--preserve-historical-states'] : []),
    // Anvil restores block history but recreates block zero from startup settings.
    ...(genesisTimestamp === undefined ? [] : ['--timestamp', String(genesisTimestamp)])],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  let spawnError: Error | undefined;
  process.on('error', error => { spawnError = error; });
  // Drain child output so a full pipe cannot block Anvil's RPC worker even with --silent.
  process.stdout!.resume();
  let diagnostics = '';
  process.stderr!.on('data', data => { diagnostics = (diagnostics + data.toString()).slice(-4096); });
  process.stderr!.resume();
  // Fast loopback polling avoids viem's 4000ms default waitForTransactionReceipt tail timer on disposable Anvil chains.
  const client = createPublicClient({
    cacheTime: 0,
    pollingInterval: 50,
    transport: http(rpcUrl, { retryCount: 0, timeout: 10_000, fetchOptions: { redirect: 'error' } }),
  });
  let ready = false;
  let lastError: unknown;
  const readyDeadline = Date.now() + 10_000;
  for (let i = 0; i < 100 && Date.now() < readyDeadline; i++) {
    if (spawnError || process.exitCode !== null || process.signalCode !== null) break;
    try {
      if (await client.getChainId() === 31337) {
        ready = true;
        break;
      }
    } catch (error) { lastError = error; }
    if (spawnError || process.exitCode !== null || process.signalCode !== null || Date.now() >= readyDeadline) break;
    await new Promise(resolve => setTimeout(resolve, Math.min(50, Math.max(1, readyDeadline - Date.now()))));
  }
  if (!ready) {
    await stopProcess(process);
    throw new Error('Could not start disposable local Anvil', { cause: spawnError ?? lastError });
  }
  try {
    if (expectedHead) {
      const restored = await client.getBlock({ blockNumber: expectedHead.number });
      if (!sameBlockHash(restored.hash, expectedHead.hash)) throw new Error('Persisted Anvil state head mismatch');
      // Restore the saved clock offset separately from block history so new timestamps are at or beyond the saved head.
      const wall = BigInt(Math.floor(Date.now() / 1000));
      const next = restored.timestamp + 1n > wall ? restored.timestamp + 1n : wall;
      if (!Number.isSafeInteger(Number(next))) throw new Error('Unsupported persisted Anvil timestamp');
      await client.request({ method: 'evm_setTime', params: [Number(next)] } as never);
    }
  } catch (cause) {
    await stopProcess(process);
    throw new Error('Could not start disposable local Anvil', { cause });
  }
  const wallets = Array.from({ length: accountCount }, (_, addressIndex) => createWalletClient({
    account: foundryAccount(addressIndex),
    chain: foundry, transport: http(rpcUrl, { retryCount: 0 }) }));
  let closing: Promise<void> | undefined;
  const close = () => closing ??= (async () => {
    if (!options.statePath) return stopProcess(process);
    try {
      const head = await client.getBlock({ blockTag: 'latest' });
      if (!head.hash || head.number === null) throw new Error();
      await stopProcess(process);
      if (process.exitCode !== 0) throw new Error(`Anvil exit ${process.exitCode}/${process.signalCode}: ${diagnostics}`);
      const state = await inspectAnvilState(createReadStream(options.statePath), head.number);
      if (state.bestBlockNumber !== head.number || !state.containsHead) throw new Error();
      await chmod(options.statePath, 0o600);
      await writeCheckpointFile(checkpointPath!, JSON.stringify({ version: 1, status: 'saved',
        sha256: state.sha256,
        head: { number: String(head.number), hash: head.hash } }));
    } catch (cause) {
      await stopProcess(process);
      throw new Error('Could not save persisted Anvil state checkpoint', { cause });
    }
  })();
  return { process, rpcUrl, client, wallets, close };
}

export type LocalWallet = LocalChain['wallets'][number];

export const DEFAULT_CORE_CAPABILITY_KEYS = [
  'ava.capability.attribution.v1', 'ava.capability.verification.v1', 'ava.capability.transition-rule.v1',
  'ava.capability.evidence-policy.v1', 'ava.capability.disclosure-policy.v1', 'ava.capability.challenge-policy.v1',
  'ava.capability.authority-policy.v1', 'ava.capability.standing.v1', 'ava.capability.allocation.v1',
  'ava.capability.consequence.v1', 'ava.capability.evidence-lifecycle.v1',
] as const;

export const DEFAULT_EXTENSION_CAPABILITY_KEYS = [
  'ava.capability.standing-computation.v1', 'ava.capability.standing-credential.v1',
  'ava.capability.reward.v1', 'ava.capability.administrative-priority.v1',
  'ava.capability.penalty.v1', 'ava.capability.restoration.v1', 'ava.capability.value-execution.v1',
] as const;

const ACTION_REGISTER_PACKAGE = keccak256(toHex('ava.core.register-rule-package.v1'));
const ACTION_REGISTER_POLICY = keccak256(toHex('ava.core.register-disclosure-policy.v1'));
const CAPABILITY_APPLICATION = keccak256(toHex('ava.capability.application.v1'));
const DEFAULT_CORE_CAPABILITY_HASHES = DEFAULT_CORE_CAPABILITY_KEYS.map(key => keccak256(toHex(key)));
const DEFAULT_EXTENSION_CAPABILITY_HASHES = DEFAULT_EXTENSION_CAPABILITY_KEYS.map(key => keccak256(toHex(key)));
const LOCAL_APP_KEY = keccak256(toHex('local.app'));
const LOCAL_APP_AUTH_KEY = keccak256(toHex('local.app.auth'));
const LOCAL_DISC_KEY = keccak256(toHex('local.disc'));
const COMPAT_V1_KEY = keccak256(toHex('compat.v1'));

export interface LocalCoreDeployment {
  readonly addresses: CoreAddresses;
  readonly router: Address;
  readonly offchainAnchor?: Address;
  readonly delegation?: Address;
  readonly defaultCorePolicy: Address;
  readonly defaultExtPolicy: Address;
  readonly sdk: AvaSdk;
  readonly extensions: AvaExtensions;
  readonly deploy: (name: string, args: unknown[], source?: string) => Promise<Address>;
  readonly send: (wallet: LocalWallet, tx: { to: Address; data: Hex }) => Promise<TransactionReceipt>;
  readonly write: (wallet: LocalWallet, params: Parameters<LocalWallet['writeContract']>[0]) => Promise<TransactionReceipt>;
}

export interface LocalAppBootstrapConfig {
  readonly appId: Hex;
  readonly workflowKey: Hex;
  readonly adminRole: Hex;
  readonly adminAuthorityId: Hex;
  readonly subjects: ReadonlyArray<readonly [actor: Address, role: Hex, authorityId: Hex, label: string]>;
  readonly permissions: ReadonlyArray<readonly [role: Hex, action: Hex]>;
  readonly appUri?: string;
  readonly disclosureUri?: string;
  readonly packageUri?: string;
  readonly bindChallenges?: boolean;
}

async function ensureLinkedLibraries(
  chain: LocalChain,
  compiled: CompiledArtifact,
  linkedLibs: Map<string, Address>,
  options: { walletIndex?: number; nonce?: number } = {},
): Promise<void> {
  for (const [libSource, libs] of Object.entries(compiled.bytecode.linkReferences ?? {})) {
    for (const libName of Object.keys(libs)) {
      if (linkedLibs.has(libName)) continue;
      assert.equal(options.nonce, undefined, `Cannot recursively deploy linked library ${libName} with explicit nonce`);
      const libAddr = await deployArtifact(chain, libName, [], {
        source: libSource.split('/').pop()!,
        linkedLibs,
        walletIndex: options.walletIndex,
      });
      linkedLibs.set(libName, libAddr);
    }
  }
}

export async function deployArtifact(
  chain: LocalChain,
  name: string,
  args: unknown[],
  options: { source?: string; linkedLibs?: Map<string, Address>; walletIndex?: number; nonce?: number } = {},
): Promise<Address> {
  const wallet = chain.wallets[options.walletIndex ?? 0]!;
  const a = await artifact(name, options.source);
  let bytecode = a.bytecode.object;
  const linkRefs = a.bytecode.linkReferences;
  if (linkRefs && Object.keys(linkRefs).length > 0) {
    const linkedLibs = options.linkedLibs ?? new Map<string, Address>();
    await ensureLinkedLibraries(chain, a, linkedLibs, options);
    for (const libs of Object.values(linkRefs)) {
      for (const [libName, refs] of Object.entries(libs)) {
        const libAddr = linkedLibs.get(libName)!;
        for (const ref of refs) {
          assert.equal(ref.length, 20);
          const start = 2 + ref.start * 2;
          bytecode = `${bytecode.slice(0, start)}${libAddr.slice(2)}${bytecode.slice(start + 40)}` as Hex;
        }
      }
    }
  }
  const hash = await wallet.deployContract({
    abi: a.abi,
    bytecode,
    args,
    ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
  });
  const receipt = await chain.client.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success', `deploy ${name}`);
  assert(receipt.contractAddress);
  return receipt.contractAddress;
}

export async function deployLocalCore(
  chain: LocalChain,
  options: { offchainAnchor?: boolean; delegation?: boolean } = {},
): Promise<LocalCoreDeployment> {
  const admin = chain.wallets[0]!;
  const client = chain.client;
  const linkedLibs = new Map<string, Address>();
  const deploy = (name: string, args: unknown[], source?: string): Promise<Address> =>
    deployArtifact(chain, name, args, { source, linkedLibs });

  const deployWave = async (specs: readonly [name: string, args: unknown[]][]): Promise<Address[]> => {
    if (specs.length === 0) return [];
    if (specs.length === 1) return [await deploy(specs[0]![0], specs[0]![1])];
    // Deploy linked libraries before reserving nonces for concurrent contract deployments.
    const artifacts = await Promise.all(specs.map(([name]) => artifact(name)));
    for (const a of artifacts) {
      await ensureLinkedLibraries(chain, a, linkedLibs);
    }
    const baseNonce = await client.getTransactionCount({ address: admin.account.address });
    return Promise.all(specs.map(([name, args], i) =>
      deployArtifact(chain, name, args, { linkedLibs, nonce: baseNonce + i })));
  };

  const send = async (wallet: LocalWallet, tx: { to: Address; data: Hex }): Promise<TransactionReceipt> => {
    const hash = await wallet.sendTransaction({ to: tx.to, data: tx.data });
    const receipt = await client.waitForTransactionReceipt({ hash });
    assert.equal(receipt.status, 'success');
    return receipt;
  };

  const write = async (
    wallet: LocalWallet,
    params: Parameters<LocalWallet['writeContract']>[0],
  ): Promise<TransactionReceipt> => {
    const hash = await wallet.writeContract(params);
    const receipt = await client.waitForTransactionReceipt({ hash });
    assert.equal(receipt.status, 'success', `writeContract ${String(params.functionName)}`);
    return receipt;
  };

  // Prefetch all needed Foundry JSON artifacts concurrently before transaction waves.
  const prefetchNames = [
    'AVAApplicationRegistry', 'AVAIdentityRegistry', 'AVAAuthorityMatrix',
    'AVACoreRulePackageRegistry', 'AVADisclosurePolicyRegistry', 'AVAEvidenceRegistry',
    'AVAWorkflowPolicyRouter', 'AVAGovernanceKernel', 'AVARequestAllocation',
    'AVAChallengeExtension', 'DefaultAVACorePolicyBundle', 'DefaultAVAExtensionPolicyModule',
    ...(options.offchainAnchor ? ['AVAOffchainAnchorExtension'] : []),
    ...(options.delegation ? ['AVADelegationRegistry'] : []),
  ];
  await Promise.all(prefetchNames.map(name => artifact(name)));

  const applications = await deploy('AVAApplicationRegistry', [admin.account.address]);
  const identities = await deploy('AVAIdentityRegistry', [applications]);
  const authority = await deploy('AVAAuthorityMatrix', [applications, identities]);
  const [packages, disclosure] = await deployWave([
    ['AVACoreRulePackageRegistry', [applications, authority]],
    ['AVADisclosurePolicyRegistry', [applications, authority]],
  ]);
  const evidence = await deploy('AVAEvidenceRegistry', [authority, identities, packages, disclosure]);
  const router = await deploy('AVAWorkflowPolicyRouter', [packages, evidence, disclosure]);
  const kernel = await deploy('AVAGovernanceKernel', [authority, identities, packages, evidence, disclosure, router]);
  const tailSpecs: [string, unknown[]][] = [
    ['AVARequestAllocation', [kernel]],
    ['AVAChallengeExtension', [kernel, authority, identities, packages, evidence]],
    ['DefaultAVACorePolicyBundle', []],
    ['DefaultAVAExtensionPolicyModule', []],
    ...(options.offchainAnchor ? [['AVAOffchainAnchorExtension', [kernel]] as [string, unknown[]]] : []),
    ...(options.delegation ? [['AVADelegationRegistry', [kernel]] as [string, unknown[]]] : []),
  ];
  const tailAddresses = await deployWave(tailSpecs);
  const requests = tailAddresses[0]!;
  const challenges = tailAddresses[1]!;
  const defaultCorePolicy = tailAddresses[2]!;
  const defaultExtPolicy = tailAddresses[3]!;
  let tailIdx = 4;
  const offchainAnchor = options.offchainAnchor ? tailAddresses[tailIdx++] : undefined;
  const delegation = options.delegation ? tailAddresses[tailIdx++] : undefined;

  const addresses: CoreAddresses = {
    applications, identities, authority, packages, disclosure, evidence, kernel, requests, challenges,
  };
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const extensions = new AvaExtensions(sdk, {
    ...(offchainAnchor ? { offchainAnchor } : {}),
    ...(delegation ? { delegation } : {}),
  });

  return {
    addresses,
    router,
    ...(offchainAnchor ? { offchainAnchor } : {}),
    ...(delegation ? { delegation } : {}),
    defaultCorePolicy,
    defaultExtPolicy,
    sdk,
    extensions,
    deploy,
    send,
    write,
  };
}

export async function bootstrapLocalApp(
  chain: LocalChain,
  core: LocalCoreDeployment,
  config: LocalAppBootstrapConfig,
): Promise<{ readonly applicationModule: Address }> {
  const admin = chain.wallets[0]!;
  const { applications, identities, authority, disclosure, packages, kernel, challenges } = core.addresses;

  const writeWave = async (calls: readonly Parameters<LocalWallet['writeContract']>[0][]): Promise<void> => {
    if (calls.length === 0) return;
    if (calls.length === 1) {
      await core.write(admin, calls[0]!);
      return;
    }
    const baseNonce = await chain.client.getTransactionCount({ address: admin.account.address });
    await Promise.all(calls.map((params, i) => core.write(admin, { ...params, nonce: baseNonce + i })));
  };

  const applicationModule = await core.deploy(
    'PermissiveApplicationModule',
    [config.appId],
    'PermissiveApplicationModule.sol',
  );

  await core.write(admin, {
    address: applications,
    abi: avaAbis.applications,
    functionName: 'registerApplication',
    args: [
      config.appId,
      LOCAL_APP_KEY,
      LOCAL_APP_AUTH_KEY,
      admin.account.address,
      config.appUri ?? 'ava:local:app',
    ],
  });

  const permissions = [
    { roleKey: config.adminRole, actionKey: ACTION_REGISTER_PACKAGE, allowed: true },
    { roleKey: config.adminRole, actionKey: ACTION_REGISTER_POLICY, allowed: true },
    ...config.permissions.map(([roleKey, actionKey]) => ({ roleKey, actionKey, allowed: true })),
  ];
  await writeWave([
    ...config.subjects.map(([actor, role, authId, label]): Parameters<LocalWallet['writeContract']>[0] => ({
      address: identities,
      abi: avaAbis.identities,
      functionName: 'assignSubject',
      args: [actor, config.appId, role, authId, label],
    })),
    {
      address: authority,
      abi: avaAbis.authority,
      functionName: 'setPermissions',
      args: [config.appId, permissions],
    },
  ]);

  await writeWave([
    {
      address: disclosure,
      abi: avaAbis.disclosure,
      functionName: 'registerPolicy',
      args: [
        config.appId,
        config.adminRole,
        config.adminAuthorityId,
        LOCAL_DISC_KEY,
        'Public',
        config.disclosureUri ?? 'ava://local/policy/1',
      ],
    },
    {
      address: packages,
      abi: avaAbis.packages,
      functionName: 'registerRulePackage',
      args: [
        {
          appId: config.appId,
          workflowKey: config.workflowKey,
          roleKey: config.adminRole,
          authorityId: config.adminAuthorityId,
          version: 1n,
          compatibilityKey: COMPAT_V1_KEY,
          uri: config.packageUri ?? 'ava://local/pkg/1',
        },
        [
          { capabilityKey: CAPABILITY_APPLICATION, module: applicationModule },
          ...DEFAULT_CORE_CAPABILITY_HASHES.map(capabilityKey => ({
            capabilityKey,
            module: core.defaultCorePolicy,
          })),
          ...DEFAULT_EXTENSION_CAPABILITY_HASHES.map(capabilityKey => ({
            capabilityKey,
            module: core.defaultExtPolicy,
          })),
        ],
      ],
    },
  ]);

  if (config.bindChallenges) {
    await writeWave([
      {
        address: kernel,
        abi: avaAbis.kernel,
        functionName: 'bindSourceBoundTransitionRequester',
        args: [1n, challenges],
      },
      {
        address: kernel,
        abi: avaAbis.kernel,
        functionName: 'bindTransitionGuard',
        args: [1n, challenges],
      },
    ]);
  }

  return { applicationModule };
}

