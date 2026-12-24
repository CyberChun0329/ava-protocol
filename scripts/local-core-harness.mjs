/**
 * Deploys Core on a temporary Anvil node for local checks and benchmarks.
 * Build the contracts first. This script reads the artifacts in `.build/out`.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { createPublicClient, createWalletClient, defineChain, http, keccak256, stringToHex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { kernelAbi, requestsAbi } from '@ava-protocol/sdk';
import { sleepAbortable } from './script-helpers.mjs';

const HARNESS_DIR = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(HARNESS_DIR, '..');
export const BUILD_OUT = resolve(REPO_ROOT, '.build/out');
export const EIP_170_LIMIT = 24_576;
export const idHash = s => keccak256(stringToHex(s));

// Anvil test accounts have publicly known keys. Use them only on a disposable local chain.
export const ANVIL_ACCOUNTS = {
  rootAdmin: privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80'),
  appAdmin: privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d'),
  source: privateKeyToAccount('0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a'),
  verifier: privateKeyToAccount('0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6'),
  allocator: privateKeyToAccount('0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a'),
  trigger: privateKeyToAccount('0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba'),
};

const CORE_ARTIFACT_SPECS = [
  'AVACorrectionDeployment',
  'AVAGovernedObjectValidation',
  ['AVARequestCompensation', 'AVARequestAllocation.sol', 'AVARequestCompensation'],
  'AVARequestSupportDeployment',
  'AVAChallengePolicyValidation',
  'AVAApplicationRegistry',
  'AVAIdentityRegistry',
  'AVAAuthorityMatrix',
  'AVACoreRulePackageRegistry',
  'AVADisclosurePolicyRegistry',
  'AVAEvidenceRegistry',
  'AVAWorkflowPolicyRouter',
  'AVAGovernanceKernel',
  'AVARequestAllocation',
  'AVAChallengeExtension',
  'AVAOffchainAnchorExtension',
];

export function createAnvilClients(chainId, name, rpcUrl, accountKeys = Object.keys(ANVIL_ACCOUNTS)) {
  const chain = defineChain({
    id: chainId,
    name,
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
  const transport = http(rpcUrl);
  const publicClient = createPublicClient({ chain, transport });
  const wallets = Object.fromEntries(
    accountKeys.map(k => [k, createWalletClient({ account: ANVIL_ACCOUNTS[k], chain, transport })]),
  );
  return { chain, publicClient, wallets };
}

export async function getFreePort() {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(err => (err ? reject(err) : resolvePort(addr.port)));
    });
  });
}

async function waitForRpc(rpcUrl, expectedChainId, timeoutMs = 15_000, { signal } = {}) {
  const deadline = Date.now() + timeoutMs;
  const throwIfAborted = () => {
    if (!signal?.aborted) return;
    throw signal.reason instanceof Error ? signal.reason : new Error(`Aborted waiting for Anvil RPC at ${rpcUrl}`);
  };
  while (Date.now() < deadline) {
    throwIfAborted();
    try {
      const res = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
        ...(signal ? { signal } : {}),
      });
      if (res.ok) {
        const body = await res.json();
        if (body.result && Number(BigInt(body.result)) === expectedChainId) return;
      }
    } catch {
      throwIfAborted();
      // The node may still be starting.
    }
    throwIfAborted();
    await sleepAbortable(25, signal);
  }
  throwIfAborted();
  throw new Error(`Timed out waiting for Anvil RPC at ${rpcUrl} (chainId ${expectedChainId})`);
}

export async function stopChild(child) {
  if (!child || !child.pid || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise(resolveExit => {
    const done = () => {
      clearTimeout(timer);
      resolveExit();
    };
    const timer = setTimeout(() => {
      child.off?.('exit', done);
      try { child.kill('SIGKILL'); } catch {}
      resolveExit();
    }, 3_000);
    timer.unref?.();
    child.once('exit', done);
    try {
      if (!child.kill('SIGTERM')) {
        child.off?.('exit', done);
        done();
      }
    } catch {
      child.off?.('exit', done);
      done();
    }
  });
}

export async function startEphemeralAnvil(chainId, runDir, spawned, dirPrefix = 'anvil', { signal } = {}) {
  const throwIfAborted = () => {
    if (!signal?.aborted) return;
    throw signal.reason instanceof Error ? signal.reason : new Error('Aborted before starting Anvil');
  };
  throwIfAborted();
  const port = await getFreePort();
  throwIfAborted();
  const stateDir = resolve(runDir, `${dirPrefix}-${chainId}`);
  await mkdir(stateDir, { recursive: true });
  throwIfAborted();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const child = spawn(
    'anvil',
    ['--host', '127.0.0.1', '--port', String(port), '--chain-id', String(chainId), '--hardfork', 'cancun', '--silent'],
    { cwd: stateDir, stdio: ['ignore', 'ignore', 'pipe'] },
  );
  const instance = { chainId, rpcUrl, child };
  // Track the child before waiting for readiness so cleanup also covers startup failures.
  spawned.push(instance);
  const MAX_STDERR_BYTES = 16_384;
  const stderrChunks = [];
  let stderrBytes = 0;
  let stderrTruncated = false;
  const onStderr = chunk => {
    if (stderrBytes >= MAX_STDERR_BYTES) {
      stderrTruncated = true;
      return;
    }
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const remaining = MAX_STDERR_BYTES - stderrBytes;
    if (buf.length <= remaining) {
      stderrChunks.push(buf);
      stderrBytes += buf.length;
    } else {
      stderrChunks.push(buf.subarray(0, remaining));
      stderrBytes = MAX_STDERR_BYTES;
      stderrTruncated = true;
    }
  };
  child.stderr.on('data', onStderr);
  const startupAbort = new AbortController();
  const onExternalAbort = () => {
    if (!startupAbort.signal.aborted) {
      startupAbort.abort(signal.reason instanceof Error ? signal.reason : new Error('Aborted starting Anvil'));
    }
  };
  signal?.addEventListener('abort', onExternalAbort, { once: true });
  if (signal?.aborted) onExternalAbort();
  const onSpawnError = err => {
    if (!startupAbort.signal.aborted) {
      startupAbort.abort(new Error(`Failed to start Anvil: ${err.message}`));
    }
  };
  const onEarlyExit = (code, signal) => {
    if (!startupAbort.signal.aborted) {
      const detail = signal ? `signal ${signal}` : `exit ${code}`;
      startupAbort.abort(new Error(`Anvil exited before RPC became ready (${detail})`));
    }
  };
  child.on('error', onSpawnError);
  child.once('exit', onEarlyExit);
  try {
    await waitForRpc(rpcUrl, chainId, 15_000, { signal: startupAbort.signal });
  } catch (err) {
    await stopChild(child);
    const stderr = stderrChunks.length > 0
      ? `${Buffer.concat(stderrChunks).toString('utf8')}${stderrTruncated ? '\n...(truncated)' : ''}`
      : '';
    throw new Error(`${err.message}${stderr ? `\nAnvil stderr: ${stderr}` : ''}`);
  } finally {
    signal?.removeEventListener('abort', onExternalAbort);
    child.off('exit', onEarlyExit);
    child.off('error', onSpawnError);
    child.stderr?.off('data', onStderr);
    child.stderr?.resume();
    stderrChunks.length = 0;
  }
  return instance;
}

export async function withTempScope(prefix, fn, { removeDir = rm } = {}) {
  await mkdir(dirname(prefix), { recursive: true });
  const runDir = await mkdtemp(`${prefix}-`);
  const spawned = [];
  const abortController = new AbortController();
  let cleanupPromise = null;
  const cleanup = (reason = new Error('Temporary harness scope closed')) => {
    cleanupPromise ??= (async () => {
      if (!abortController.signal.aborted) abortController.abort(reason);
      const MAX_CLEANUP_PASSES = 16;
      for (let pass = 0; pass < MAX_CLEANUP_PASSES; pass++) {
        if (spawned.length > 0) {
          const batch = spawned.splice(0);
          await Promise.all(batch.map(inst => stopChild(inst?.child ?? inst)));
          if (spawned.length > 0) continue;
        }
        let removeError = null;
        try {
          await removeDir(runDir, { recursive: true, force: true });
        } catch (err) {
          removeError = err;
        }
        if (spawned.length === 0) {
          if (removeError) throw removeError;
          return;
        }
      }
      throw new Error(`Temporary harness scope cleanup did not settle after ${MAX_CLEANUP_PASSES} passes (${spawned.length} child(ren) still spawned)`);
    })();
    return cleanupPromise;
  };
  let exiting = false;
  const onSignal = (sig, exitCode) => {
    if (exiting) return;
    exiting = true;
    cleanup(new Error(`Temporary harness scope interrupted (${sig})`))
      .then(() => process.exit(exitCode), () => process.exit(exitCode));
  };
  const onSigint = () => onSignal('SIGINT', 130);
  const onSigterm = () => onSignal('SIGTERM', 143);
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);
  try {
    return await fn(spawned, runDir, abortController.signal);
  } finally {
    process.off('SIGINT', onSigint);
    process.off('SIGTERM', onSigterm);
    await cleanup();
  }
}

async function loadArtifact(solFile, contractName, { optional = false, buildHint } = {}) {
  const artifactPath = resolve(BUILD_OUT, solFile, `${contractName}.json`);
  if (!existsSync(artifactPath)) {
    if (optional) return null;
    const hint = buildHint
      ?? (solFile === 'PermissiveApplicationModule.sol'
        ? 'forge build src script test/helpers/PermissiveApplicationModule.sol'
        : 'forge build');
    throw new Error(`Missing pre-compiled artifact ${artifactPath}. Run "${hint}" once before running this script.`);
  }
  const json = JSON.parse(await readFile(artifactPath, 'utf8'));
  return { abi: json.abi, bytecode: json.bytecode.object, linkReferences: json.bytecode.linkReferences ?? {} };
}

export async function loadCoreArtifacts(extraSpecs = []) {
  const parseSpec = spec => (typeof spec === 'string' ? [spec, `${spec}.sol`, spec, undefined] : spec);
  const entries = await Promise.all([
    ...CORE_ARTIFACT_SPECS.map(async spec => {
      const [name, solFile, contractName, opts] = parseSpec(spec);
      return [name, await loadArtifact(solFile, contractName, { buildHint: 'forge build --skip test', ...opts })];
    }),
    ...extraSpecs.map(async spec => {
      const [name, solFile, contractName, opts] = parseSpec(spec);
      return [name, await loadArtifact(solFile, contractName, opts)];
    }),
  ]);
  return Object.fromEntries(entries);
}

export function linkBytecode(bytecodeHex, linkReferences, linkedAddresses) {
  let hex = bytecodeHex.startsWith('0x') ? bytecodeHex.slice(2) : bytecodeHex;
  for (const [sourcePath, libs] of Object.entries(linkReferences)) {
    for (const [libName, occurrences] of Object.entries(libs)) {
      const key = `${sourcePath}:${libName}`;
      const addr = linkedAddresses[key];
      assert.ok(addr, `Missing linked library address for ${key}`);
      const cleanAddr = addr.replace(/^0x/, '').toLowerCase();
      assert.equal(cleanAddr.length, 40, `Invalid linked library address ${addr}`);
      for (const { start, length } of occurrences) {
        assert.equal(length, 20);
        const charStart = start * 2;
        hex = hex.slice(0, charStart) + cleanAddr + hex.slice(charStart + 40);
      }
    }
  }
  assert.equal(hex.includes('__$'), false, 'Unresolved link placeholder in bytecode');
  return `0x${hex}`;
}

export async function deployContract(walletClient, publicClient, artifact, args = [], linkedAddresses = {}) {
  const bytecode = linkBytecode(artifact.bytecode, artifact.linkReferences, linkedAddresses);
  const t0 = performance.now();
  const hash = await walletClient.deployContract({ abi: artifact.abi, bytecode, args });
  const receipt = await publicClient.waitForTransactionReceipt({ hash, pollingInterval: 10, checkReplacement: false });
  const ms = performance.now() - t0;
  assert.equal(receipt.status, 'success', 'Contract deployment reverted');
  assert.ok(receipt.contractAddress, 'Missing contractAddress on deploy receipt');
  return { address: receipt.contractAddress, gasUsed: receipt.gasUsed, ms };
}

export async function deployCoreStack(walletClient, publicClient, artifacts, rootAdminAddress, { tierLabel } = {}) {
  const prefix = tierLabel ? `${tierLabel}: ` : '';
  const deployStart = performance.now();
  const deployTxs = [];
  const track = async (label, artifact, args = [], linked = {}) => {
    const res = await deployContract(walletClient, publicClient, artifact, args, linked);
    deployTxs.push({ label, gasUsed: Number(res.gasUsed), ms: res.ms });
    return res.address;
  };

  // Start at nonce zero to reproduce the linked library addresses.
  const linkedAddresses = {};
  for (const [linkKey, name] of [
    ['src/core/AVACorrectionDeployment.sol:AVACorrectionDeployment', 'AVACorrectionDeployment'],
    ['src/core/AVAGovernedObjectValidation.sol:AVAGovernedObjectValidation', 'AVAGovernedObjectValidation'],
    ['src/extensions/requests/AVARequestAllocation.sol:AVARequestCompensation', 'AVARequestCompensation'],
    ['src/extensions/requests/AVARequestSupportDeployment.sol:AVARequestSupportDeployment', 'AVARequestSupportDeployment'],
    ['src/extensions/challenge/AVAChallengePolicyValidation.sol:AVAChallengePolicyValidation', 'AVAChallengePolicyValidation'],
  ]) {
    linkedAddresses[linkKey] = await track(name, artifacts[name]);
  }

  // Follow the DeployAVACore deployment order, then install AVAOffchainAnchorExtension.
  const applications = await track('AVAApplicationRegistry', artifacts.AVAApplicationRegistry, [rootAdminAddress]);
  const identities = await track('AVAIdentityRegistry', artifacts.AVAIdentityRegistry, [applications]);
  const authority = await track('AVAAuthorityMatrix', artifacts.AVAAuthorityMatrix, [applications, identities]);
  const packages = await track('AVACoreRulePackageRegistry', artifacts.AVACoreRulePackageRegistry, [applications, authority]);
  const disclosure = await track('AVADisclosurePolicyRegistry', artifacts.AVADisclosurePolicyRegistry, [applications, authority]);
  const evidence = await track('AVAEvidenceRegistry', artifacts.AVAEvidenceRegistry, [authority, identities, packages, disclosure]);
  const router = await track('AVAWorkflowPolicyRouter', artifacts.AVAWorkflowPolicyRouter, [packages, evidence, disclosure]);
  const kernel = await track('AVAGovernanceKernel', artifacts.AVAGovernanceKernel, [authority, identities, packages, evidence, disclosure, router], linkedAddresses);
  const requests = await track('AVARequestAllocation', artifacts.AVARequestAllocation, [kernel], linkedAddresses);
  const challenges = await track('AVAChallengeExtension', artifacts.AVAChallengeExtension, [kernel, authority, identities, packages, evidence], linkedAddresses);
  const offchainAnchor = await track('AVAOffchainAnchorExtension', artifacts.AVAOffchainAnchorExtension, [kernel]);
  const totalMs = performance.now() - deployStart;
  const totalGas = deployTxs.reduce((acc, tx) => acc + tx.gasUsed, 0);

  // Read the addresses of registries created by Core.
  const [corrections, dependencies, execution] = await Promise.all([
    publicClient.readContract({ address: kernel, abi: kernelAbi, functionName: 'CORRECTIONS' }),
    publicClient.readContract({ address: kernel, abi: kernelAbi, functionName: 'DEPENDENCIES' }),
    publicClient.readContract({ address: requests, abi: requestsAbi, functionName: 'EXECUTION' }),
  ]);

  const deployed = {
    AVAApplicationRegistry: applications,
    AVAIdentityRegistry: identities,
    AVAAuthorityMatrix: authority,
    AVACoreRulePackageRegistry: packages,
    AVADisclosurePolicyRegistry: disclosure,
    AVAEvidenceRegistry: evidence,
    AVAWorkflowPolicyRouter: router,
    AVAGovernanceKernel: kernel,
    AVACorrectionRegistry: corrections,
    AVARecognitionDependencies: dependencies,
    AVARequestAllocation: requests,
    AVAExecutionLifecycle: execution,
    AVAChallengeExtension: challenges,
    AVAOffchainAnchorExtension: offchainAnchor,
  };

  // Each deployed address must have code within the EIP-170 limit.
  const runtimeEntries = await Promise.all(
    Object.entries(deployed).map(async ([name, address]) => {
      const code = await publicClient.getCode({ address });
      assert.ok(code && code !== '0x', `${prefix}empty runtime code at ${name} (${address})`);
      const bytes = (code.length - 2) / 2;
      assert.ok(bytes <= EIP_170_LIMIT, `${prefix}${name} runtime size ${bytes} B exceeds EIP-170 limit (${EIP_170_LIMIT} B)`);
      return [name, { address, bytes, headroomBytes: EIP_170_LIMIT - bytes, extcodehash: keccak256(code) }];
    }),
  );

  return {
    addresses: {
      applications, identities, authority, packages, disclosure, evidence,
      router, kernel, corrections, dependencies, requests, execution, challenges, offchainAnchor,
    },
    deployed,
    runtimeContracts: Object.fromEntries(runtimeEntries),
    deployTxs,
    totalGas,
    totalMs,
  };
}
