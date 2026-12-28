#!/usr/bin/env node
/**
 * Tier 3 public testnet verification runner for AVA Protocol (default: Base Sepolia, chainId 84532).
 *
 * Follows `deploy/trust-tiers/README.md` §Tier 3:
 * - Enforces an explicit testnet-only chain-ID allowlist (fails closed on Ethereum/Base mainnets).
 * - Never accepts raw private keys on CLI argv; supports `--local-rehearsal`, Foundry
 *   `--account` / `--keystore`, or macOS Keychain (`--keychain-service`).
 * - Enforces distinct write and independent-observer RPC endpoints in live mode and redacts
 *   RPC URL paths/credentials in output reports.
 * - Deploys deterministically with `DeployAVACore.runDeterministic(bootstrapAdmin, targetAdmin, salt, chainId)`.
 * - Verifies pre-handover `ADMIN()` / `pendingAdmin()`, executes `acceptAdmin()` (for script-managed
 *   ephemeral targetAdmin), waits for `confirmations` depth on the independent observer RPC, and
 *   verifies post-handover `ADMIN()` / `pendingAdmin() == address(0)`.
 * - Verifies Foundry broadcast receipts via `@ava-protocol/sdk/deployment` (`exportPublicDeployment`)
 *   through the independent observer RPC, verifies `AvaExtensions.verify` and `verifyInstallation`,
 *   compares all 14 deployed contract addresses and runtime `extcodehash`es against a local Tier 1
 *   (`313371`) mirror initialized from the actual broadcast start nonce using `anvil_impersonateAccount`,
 *   and records real L2 execution + OP-Stack L1 data fee telemetry.
 */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  formatEther,
  http,
  isAddress,
  toHex,
  zeroAddress,
  zeroHash,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { AvaExtensions, AvaSdk, applicationsAbi } from '@ava-protocol/sdk';
import { exportPublicDeployment, foundryArtifactLoader } from '@ava-protocol/sdk/deployment';
import {
  ANVIL_ACCOUNTS,
  REPO_ROOT,
  idHash,
  startEphemeralAnvil,
  withTempScope,
} from '../../scripts/local-core-harness.mjs';
import { isMainModule, isPathWithin, throwIfAborted } from '../../scripts/script-helpers.mjs';
import {
  buildRpcRedactionPairs,
  collectNamedContractsAndDomains,
  compareCrossTierRuntime,
  fetchRawReceiptsBatched,
  inspectRuntimeContracts,
  jsonRpcCall,
  loadFoundryBroadcastJson,
  loadSingleArtifact,
  normalizeRpcUrlForComparison,
  prepareTierForgeCache,
  prepareTierForgeOut,
  redactRpcUrl,
  runCommandCapture,
  runSyntheticAppSetupAndVerifyInstallation,
  scrubRpcUrlsFromError,
  selectLastBroadcastReceipt,
  validateRawReceipt,
  waitForObserverConfirmations,
  waitForTransactionReceiptAbortable,
  writeEphemeralKeystore,
  writeJsonReport,
} from './trust-tier-helpers.mjs';

export {
  compareCrossTierRuntime,
  redactRpcUrl,
  scrubRpcUrlsFromError,
  selectLastBroadcastReceipt,
} from './trust-tier-helpers.mjs';

export const ALLOWED_TESTNET_CHAIN_IDS = new Set([
  84532,    // Base Sepolia
  11155111, // Ethereum Sepolia
  11155420, // OP Sepolia
]);

const DEFAULT_CHAIN_ID = 84532;
const DEFAULT_RPC_URL = 'https://sepolia.base.org';
const DEFAULT_OBSERVER_RPC_URL = 'https://base-sepolia-rpc.publicnode.com';
const MIRROR_LOCAL_CHAIN_ID = 313371;
const TEMP_PREFIX = resolve(REPO_ROOT, '.tmp/public-testnet-verify');
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const PRIVATE_KEY_BODY_RE = /^(?:0x)?([0-9a-fA-F]{64})$/;

export function assertAllowedTestnetChainId(chainId) {
  assert.ok(
    typeof chainId === 'number' && Number.isSafeInteger(chainId) && chainId > 0,
    `Invalid chain ID: ${String(chainId)}`,
  );
  if (chainId === 1 || chainId === 8453 || chainId === 10 || chainId === 42161) {
    throw new Error(`Mainnet chain ID ${chainId} is forbidden; this verifier is restricted to public testnets.`);
  }
  assert.ok(
    ALLOWED_TESTNET_CHAIN_IDS.has(chainId),
    `Chain ID ${chainId} is not in the allowed testnet set (${[...ALLOWED_TESTNET_CHAIN_IDS].join(', ')})`,
  );
  return chainId;
}

function validateHttpRpcUrl(value, flagName) {
  if (typeof value !== 'string' || !/^https?:\/\//i.test(value)) {
    throw new Error(`Expected http(s) URL after ${flagName}`);
  }
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Invalid URL protocol after ${flagName}`);
    }
    return value;
  } catch {
    throw new Error(`Invalid http(s) URL after ${flagName}`);
  }
}

export function parseTestnetCliArgs(argv) {
  const opts = {
    localRehearsal: false,
    chainId: DEFAULT_CHAIN_ID,
    rpcUrl: DEFAULT_RPC_URL,
    observerRpcUrl: DEFAULT_OBSERVER_RPC_URL,
    confirmations: null,
    account: null,
    keystore: null,
    passwordFile: null,
    touchId: false,
    sender: null,
    foundryBinDir: null,
    keychainService: null,
    keychainAccount: null,
    salt: null,
    targetAdmin: null,
    skipAppSetup: false,
    skipMirrorCheck: false,
    outputPath: null,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--private-key' || arg === '-k' || arg.startsWith('--private-key=') || arg.startsWith('-k=') || /^-k[^-]/.test(arg)) {
      throw new Error('Raw --private-key arguments are forbidden; use --account, --keystore, --keychain-service, or --local-rehearsal');
    }
    if (arg.startsWith('--rpc-url=') || arg.startsWith('--observer-rpc-url=')) {
      throw new Error(`Use space-separated "${arg.slice(0, arg.indexOf('='))} <url>" instead of equals syntax`);
    }
    if (arg === '--local-rehearsal') {
      opts.localRehearsal = true;
    } else if (arg === '--skip-app-setup') {
      opts.skipAppSetup = true;
    } else if (arg === '--skip-mirror-check') {
      opts.skipMirrorCheck = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--chain-id') {
      opts.chainId = assertAllowedTestnetChainId(Number(argv[++i]));
    } else if (arg === '--rpc-url') {
      opts.rpcUrl = validateHttpRpcUrl(argv[++i], '--rpc-url');
    } else if (arg === '--observer-rpc-url') {
      opts.observerRpcUrl = validateHttpRpcUrl(argv[++i], '--observer-rpc-url');
    } else if (arg === '--confirmations') {
      const parsed = Number(argv[++i]);
      assert.ok(Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= 256, 'Expected integer 1..256 after --confirmations');
      opts.confirmations = parsed;
    } else if (arg === '--account') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected Foundry account name after --account');
      opts.account = value;
    } else if (arg === '--keystore') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected keystore path after --keystore');
      opts.keystore = value;
    } else if (arg === '--password-file') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected password file path after --password-file');
      opts.passwordFile = value;
    } else if (arg === '--touch-id') {
      opts.touchId = true;
    } else if (arg === '--sender') {
      const value = argv[++i];
      assert.ok(value && isAddress(value) && value.toLowerCase() !== zeroAddress, 'Expected nonzero address after --sender');
      opts.sender = value;
    } else if (arg === '--foundry-bin-dir') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected Foundry toolchain directory after --foundry-bin-dir');
      opts.foundryBinDir = value;
    } else if (arg === '--keychain-service') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected Keychain service name after --keychain-service');
      opts.keychainService = value;
    } else if (arg === '--keychain-account') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected Keychain account name after --keychain-account');
      opts.keychainAccount = value;
    } else if (arg === '--salt') {
      const value = argv[++i];
      assert.ok(value && BYTES32_RE.test(value) && value.toLowerCase() !== zeroHash, 'Expected nonzero 32-byte 0x-prefixed hex after --salt');
      opts.salt = value.toLowerCase();
    } else if (arg === '--target-admin') {
      const value = argv[++i];
      assert.ok(value && isAddress(value) && value.toLowerCase() !== zeroAddress, 'Expected nonzero address after --target-admin');
      opts.targetAdmin = value;
    } else if (arg === '--output') {
      const value = argv[++i];
      assert.ok(value && !value.startsWith('-'), 'Expected output path after --output');
      opts.outputPath = value;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  const signerSources = [opts.account, opts.keystore, opts.keychainService].filter(Boolean);
  assert.ok(signerSources.length <= 1, 'Specify at most one signer source (--account, --keystore, or --keychain-service)');
  if (opts.touchId) {
    assert.ok(opts.keystore || opts.account, '--touch-id requires --keystore or --account');
    assert.equal(opts.passwordFile, null, '--touch-id cannot be combined with --password-file');
  }
  if (opts.passwordFile) {
    assert.ok(opts.keystore || opts.account, '--password-file requires --keystore or --account');
  }
  if (opts.keychainAccount) {
    assert.ok(opts.keychainService, '--keychain-account requires --keychain-service');
  }
  if (opts.sender) {
    assert.ok(opts.keystore || opts.account, '--sender requires --keystore or --account');
  }
  if (opts.localRehearsal) {
    assert.equal(signerSources.length, 0, '--local-rehearsal uses disposable local accounts and cannot be combined with an external signer');
  } else if (!opts.help) {
    if (normalizeRpcUrlForComparison(opts.rpcUrl) === normalizeRpcUrlForComparison(opts.observerRpcUrl)) {
      throw new Error('Live Tier 3 verification requires an independent --observer-rpc-url distinct from --rpc-url');
    }
  }
  opts.confirmations ??= opts.localRehearsal ? 1 : 12;
  return opts;
}

const MAX_SAFE_BLOCK_NUMBER = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Summarizes L2 execution fees and OP-Stack L1 data fees from raw JSON-RPC transaction receipts.
 */
export function summarizeOpStackReceipts(rawReceipts, { expectedHashes } = {}) {
  assert.ok(Array.isArray(rawReceipts), 'rawReceipts array is required');
  if (expectedHashes !== undefined) {
    assert.ok(Array.isArray(expectedHashes), 'expectedHashes array is required');
    assert.equal(
      rawReceipts.length,
      expectedHashes.length,
      `Receipt count mismatch: expected ${expectedHashes.length}, got ${rawReceipts.length}`,
    );
  }
  let totalGasUsed = 0n;
  let totalL2FeeWei = 0n;
  let totalL1FeeWei = 0n;
  let totalL1GasUsed = 0n;
  let hasOpStackL1FeeFields = false;
  let minGasPriceWei = null;
  let maxGasPriceWei = 0n;

  const perTx = rawReceipts.map((r, i) => {
    const {
      transactionHash,
      blockNumber,
      gasUsed,
      effectiveGasPrice,
      l1Fee,
      l1GasUsed,
      l1GasPrice,
    } = validateRawReceipt(r, expectedHashes !== undefined ? expectedHashes[i] : undefined);
    if (blockNumber > MAX_SAFE_BLOCK_NUMBER) {
      throw new Error(`Malformed raw receipt for ${transactionHash}: blockNumber ${blockNumber} exceeds Number.MAX_SAFE_INTEGER`);
    }
    const l2FeeWei = gasUsed * effectiveGasPrice;
    const hasL1 = l1Fee !== null;
    if (hasL1) hasOpStackL1FeeFields = true;
    const l1FeeWei = l1Fee ?? 0n;
    const l1GasUsedValue = l1GasUsed ?? 0n;
    totalGasUsed += gasUsed;
    totalL2FeeWei += l2FeeWei;
    totalL1FeeWei += l1FeeWei;
    totalL1GasUsed += l1GasUsedValue;
    if (minGasPriceWei === null || effectiveGasPrice < minGasPriceWei) minGasPriceWei = effectiveGasPrice;
    if (effectiveGasPrice > maxGasPriceWei) maxGasPriceWei = effectiveGasPrice;

    return {
      transactionHash,
      blockNumber: Number(blockNumber),
      gasUsed: gasUsed.toString(),
      effectiveGasPriceWei: effectiveGasPrice.toString(),
      l2FeeWei: l2FeeWei.toString(),
      ...(hasL1 ? {
        l1FeeWei: l1FeeWei.toString(),
        l1GasUsed: l1GasUsedValue.toString(),
        l1GasPriceWei: (l1GasPrice ?? 0n).toString(),
      } : {}),
    };
  });

  const totalFeeWei = totalL2FeeWei + totalL1FeeWei;
  return {
    transactionCount: rawReceipts.length,
    totalGasUsed: totalGasUsed.toString(),
    totalL2FeeWei: totalL2FeeWei.toString(),
    totalL2FeeEth: formatEther(totalL2FeeWei),
    totalL1FeeWei: totalL1FeeWei.toString(),
    totalL1FeeEth: formatEther(totalL1FeeWei),
    totalL1GasUsed: totalL1GasUsed.toString(),
    totalFeeWei: totalFeeWei.toString(),
    totalFeeEth: formatEther(totalFeeWei),
    minEffectiveGasPriceWei: (minGasPriceWei ?? 0n).toString(),
    maxEffectiveGasPriceWei: maxGasPriceWei.toString(),
    hasOpStackL1FeeFields,
    transactions: perTx,
  };
}

async function loadPrivateKeyFromKeychain(service, account, { spawned, signal } = {}) {
  assert.equal(process.platform, 'darwin', '--keychain-service is supported on macOS only');
  const args = ['find-generic-password', '-s', service];
  if (account) args.push('-a', account);
  args.push('-w');
  let stdout;
  try {
    ({ stdout } = await runCommandCapture('/usr/bin/security', args, { maxOutputBytes: 4096, spawned, signal }));
  } catch {
    throwIfAborted(signal, 'Aborted reading Keychain entry');
    throw new Error(`Unable to read Keychain entry for service "${service}"${account ? ` (account "${account}")` : ''}`);
  }
  const match = stdout.trim().match(PRIVATE_KEY_BODY_RE);
  if (!match) {
    throw new Error(`Keychain entry "${service}" does not contain a valid 32-byte hex private key`);
  }
  return `0x${match[1]}`;
}

export function resolveFoundryBinaries(foundryBinDir) {
  if (!foundryBinDir) return { forgeBin: 'forge', castBin: 'cast' };
  const absDir = resolve(foundryBinDir);
  const forgeBin = resolve(absDir, 'forge');
  const castBin = resolve(absDir, 'cast');
  assert.ok(existsSync(forgeBin), `Foundry forge binary not found in --foundry-bin-dir (${forgeBin})`);
  assert.ok(existsSync(castBin), `Foundry cast binary not found in --foundry-bin-dir (${castBin})`);
  return { forgeBin, castBin };
}

export function assertTouchIdEnrolled(statusOut) {
  assert.equal(typeof statusOut, 'string', 'Touch ID status output must be a string');
  const normalized = statusOut.trim();
  const hasPositive = /\benrolled\b/i.test(normalized);
  const hasNegation =
    /\b(?:not(?:\s+\w+){0,2}[\s-]+enrolled|not-enrolled|unenrolled)\b/i.test(normalized)
    || /\benrolled\s*[:=]\s*(?:false|no|0|none|disabled)\b/i.test(normalized)
    || /\b(?:status|touch[\s-]?id)\s*[:=]\s*(?:not[\s-]+enrolled|unenrolled|false|no|disabled)\b/i.test(normalized);
  assert.ok(
    hasPositive && !hasNegation,
    `Keystore is not enrolled for Touch ID: ${normalized}`,
  );
}

export function assertKeystoreSenderMatches(keystoreJson, senderAddress) {
  assert.ok(isAddress(senderAddress), `Invalid bootstrap signer address: ${senderAddress}`);
  const rawAddr = typeof keystoreJson?.address === 'string' ? keystoreJson.address.trim() : '';
  if (!rawAddr) return;
  const normalized = `0x${rawAddr.replace(/^0x/i, '').toLowerCase()}`;
  assert.ok(isAddress(normalized), `Invalid address field in keystore JSON: ${rawAddr}`);
  assert.equal(
    normalized.toLowerCase(),
    senderAddress.toLowerCase(),
    `--sender (${senderAddress}) does not match keystore address (${normalized})`,
  );
}

async function assertKeystoreFileSenderMatches(keystorePath, senderAddress) {
  let parsedKeystore;
  try {
    parsedKeystore = JSON.parse(await readFile(keystorePath, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid keystore JSON at ${keystorePath}: ${err?.message ?? err}`);
  }
  assertKeystoreSenderMatches(parsedKeystore, senderAddress);
}

export async function assertAccountKeystoreSenderMatches(accountName, senderAddress, { env = process.env } = {}) {
  const keystoreDir = resolve(env.FOUNDRY_KEYSTORE_DIR || join(homedir(), '.foundry', 'keystores'));
  const accountPath = resolve(keystoreDir, accountName);
  assert.ok(
    isPathWithin(keystoreDir, accountPath) && accountPath !== keystoreDir,
    `Invalid Foundry account name: ${accountName}`,
  );
  if (!existsSync(accountPath)) return;
  await assertKeystoreFileSenderMatches(accountPath, senderAddress);
}

async function resolveBootstrapSigner(opts, runDir, { writeRpcUrl, execCtx = {} } = {}) {
  const { castBin = 'cast', env, spawned, signal } = execCtx;
  const keystoreDir = resolve(runDir, 'keystores');
  if (opts.localRehearsal) {
    await jsonRpcCall(writeRpcUrl, 'anvil_impersonateAccount', [ANVIL_ACCOUNTS.rootAdmin.address], { signal });
    return {
      mode: 'local-rehearsal',
      address: ANVIL_ACCOUNTS.rootAdmin.address,
      forgeWalletArgs: ['--unlocked'],
      localAccount: ANVIL_ACCOUNTS.rootAdmin,
      interactiveStdin: false,
    };
  }
  if (opts.keychainService) {
    const privKey = await loadPrivateKeyFromKeychain(opts.keychainService, opts.keychainAccount, { spawned, signal });
    const account = privateKeyToAccount(privKey);
    const ks = await writeEphemeralKeystore(keystoreDir, 'bootstrap', privKey);
    return {
      mode: 'keychain',
      address: account.address,
      forgeWalletArgs: ['--keystore', ks.keystorePath, '--password-file', ks.passwordPath],
      localAccount: account,
      interactiveStdin: false,
    };
  }
  if (opts.account || opts.keystore) {
    let modeBase;
    let statusArgs;
    let forgeWalletArgs;
    if (opts.account) {
      if (opts.sender) {
        await assertAccountKeystoreSenderMatches(opts.account, opts.sender);
      }
      modeBase = 'foundry-account';
      statusArgs = ['wallet', 'touch-id', 'status', opts.account];
      forgeWalletArgs = ['--account', opts.account];
    } else {
      const absKeystore = resolve(opts.keystore);
      assert.ok(existsSync(absKeystore), `Keystore file not found: ${absKeystore}`);
      if (opts.sender) {
        await assertKeystoreFileSenderMatches(absKeystore, opts.sender);
      }
      modeBase = 'foundry-keystore';
      statusArgs = ['wallet', 'touch-id', 'status', basename(absKeystore), '--keystore-dir', dirname(absKeystore)];
      forgeWalletArgs = ['--keystore', absKeystore];
    }
    const hasNonInteractivePassword = Boolean(opts.passwordFile || process.env.ETH_PASSWORD);
    const interactiveStdin = !opts.touchId && !hasNonInteractivePassword && Boolean(process.stdin.isTTY);
    if (!opts.touchId && !hasNonInteractivePassword && !interactiveStdin) {
      throw new Error(
        'Encrypted Foundry keystores require --touch-id, --password-file <path>, ETH_PASSWORD, or an interactive TTY.',
      );
    }
    if (opts.touchId) {
      const { stdout: statusOut } = await runCommandCapture(castBin, statusArgs, { cwd: REPO_ROOT, env, spawned, signal });
      assertTouchIdEnrolled(statusOut);
    }
    if (opts.passwordFile) {
      forgeWalletArgs.push('--password-file', resolve(opts.passwordFile));
    }
    let address = opts.sender;
    if (!address) {
      const { stdout } = await runCommandCapture(castBin, ['wallet', 'address', ...forgeWalletArgs], {
        cwd: REPO_ROOT,
        env,
        interactiveStdin,
        spawned,
        signal,
      });
      address = stdout.trim();
    }
    assert.ok(isAddress(address), `Invalid bootstrap signer address: ${address}`);
    return {
      mode: opts.touchId ? `${modeBase}-touch-id` : modeBase,
      address,
      forgeWalletArgs,
      localAccount: null,
      interactiveStdin,
    };
  }
  throw new Error('A signer is required: pass --local-rehearsal, --keychain-service <svc>, --account <name>, or --keystore <path>');
}

async function removeIfEmptyDir(dir) {
  try {
    const entries = await readdir(dir);
    if (entries.length === 0) {
      await rm(dir, { recursive: true, force: true }).catch(() => {});
      return true;
    }
    return false;
  } catch (err) {
    return err?.code === 'ENOENT';
  }
}

async function sendNativeTransfer(signer, rpcCtx, toAddress, valueWei, execCtx = {}) {
  const { castBin = 'cast', env, spawned, signal } = execCtx;
  if (signer.localAccount) {
    const wallet = createWalletClient({ account: signer.localAccount, chain: rpcCtx.chain, transport: rpcCtx.transport });
    const hash = await wallet.sendTransaction({ to: toAddress, value: valueWei });
    const receipt = await waitForTransactionReceiptAbortable(rpcCtx.client, { hash, pollingInterval: 500, timeoutMs: 120_000, signal });
    assert.equal(receipt.status, 'success', `Funding transfer to ${toAddress} failed`);
    return receipt;
  }
  const { stdout } = await runCommandCapture(
    castBin,
    [
      'send',
      toAddress,
      '--value',
      valueWei.toString(),
      '--rpc-url',
      rpcCtx.url,
      '--json',
      ...signer.forgeWalletArgs,
    ],
    {
      cwd: REPO_ROOT,
      env,
      spawned,
      signal,
      interactiveStdin: signer.interactiveStdin,
      redactReplacements: buildRpcRedactionPairs([rpcCtx.url]),
    },
  );
  const parsed = JSON.parse(stdout);
  assert.ok(parsed.transactionHash, 'cast send returned no transactionHash');
  const receipt = await waitForTransactionReceiptAbortable(rpcCtx.client, {
    hash: parsed.transactionHash,
    pollingInterval: 500,
    timeoutMs: 120_000,
    signal,
  });
  assert.equal(receipt.status, 'success', `Funding transfer to ${toAddress} failed`);
  return receipt;
}

async function sweepResidualEth(fromAccount, toAddress, rpcCtx, { signal } = {}) {
  const [balance, fees] = await Promise.all([
    rpcCtx.client.getBalance({ address: fromAccount.address }),
    rpcCtx.client.estimateFeesPerGas().catch(async () => {
      const gasPrice = await rpcCtx.client.getGasPrice();
      return { maxFeePerGas: gasPrice, maxPriorityFeePerGas: gasPrice };
    }),
  ]);
  const maxFeePerGas = fees.maxFeePerGas ?? fees.gasPrice ?? 0n;
  const maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? maxFeePerGas;
  const SWEEP_GAS = 21_000n;
  // Reserve explicit L2 max fee (bound to the exact tx params below) plus 0.000005 ETH L1 data fee headroom.
  const l1FeeHeadroomWei = 5_000_000_000_000n;
  const feeBuffer = maxFeePerGas * SWEEP_GAS + l1FeeHeadroomWei;
  if (balance <= feeBuffer) return null;
  const wallet = createWalletClient({ account: fromAccount, chain: rpcCtx.chain, transport: rpcCtx.transport });
  const hash = await wallet.sendTransaction({
    to: toAddress,
    value: balance - feeBuffer,
    gas: SWEEP_GAS,
    maxFeePerGas,
    maxPriorityFeePerGas,
  });
  const receipt = await waitForTransactionReceiptAbortable(rpcCtx.client, { hash, pollingInterval: 500, timeoutMs: 30_000, signal });
  return receipt.status === 'success' ? hash : null;
}

function findCreatedAddress(broadcastJson, contractName) {
  for (const tx of broadcastJson.transactions) {
    if ((tx.transactionType === 'CREATE' || tx.transactionType === 'CREATE2') && tx.contractName === contractName && tx.contractAddress) {
      return tx.contractAddress;
    }
    for (const child of tx.additionalContracts ?? []) {
      if ((child.transactionType === 'CREATE' || child.transactionType === 'CREATE2') && child.contractName === contractName && child.address) {
        return child.address;
      }
    }
  }
  return null;
}

export async function runDeterministicBroadcast({
  chainId,
  bootstrapAddress,
  targetAdminAddress,
  salt,
  rpcUrl,
  walletArgs,
  interactiveStdin = false,
  preserveBroadcastOnFailure = false,
  broadcastBaseDir = null,
  repoRoot = REPO_ROOT,
  registerCleanup,
  onBroadcastRoot,
  onPreserveBroadcast,
  runDir,
  execCtx = {},
}) {
  const { forgeBin = 'forge', env, spawned, signal } = execCtx;
  let stageDir = null;
  let broadcastRoot = null;
  let separateBroadcastRoot = false;
  let stageCleanupPromise = null;
  let broadcastCleanupPromise = null;
  let broadcastCompleted = false;
  const cleanupStage = () => {
    if (!stageDir) return Promise.resolve();
    stageCleanupPromise ??= rm(stageDir, { recursive: true, force: true }).catch(() => {});
    return stageCleanupPromise;
  };
  const cleanupBroadcast = () => {
    if (!separateBroadcastRoot || !broadcastRoot) return Promise.resolve();
    broadcastCleanupPromise ??= rm(broadcastRoot, { recursive: true, force: true }).catch(() => {});
    return broadcastCleanupPromise;
  };
  const cleanupAll = () => Promise.all([cleanupStage(), cleanupBroadcast()]).then(() => {});
  try {
    stageDir = await mkdtemp(resolve(runDir ?? tmpdir(), `ava-forge-broadcast-${chainId}-`));
    if (preserveBroadcastOnFailure) {
      const baseDir = broadcastBaseDir ?? resolve(repoRoot, '.local/trust-tier-broadcasts');
      await mkdir(baseDir, { recursive: true, mode: 0o700 });
      broadcastRoot = await mkdtemp(resolve(baseDir, `ava-broadcast-${chainId}-`));
      separateBroadcastRoot = true;
      onBroadcastRoot?.(broadcastRoot);
    } else {
      broadcastRoot = resolve(stageDir, 'broadcast');
      await mkdir(broadcastRoot, { recursive: true, mode: 0o700 });
    }
    registerCleanup?.(() => (preserveBroadcastOnFailure ? cleanupStage() : cleanupAll()));
    const broadcastDir = resolve(broadcastRoot, 'DeployAVACore.s.sol', String(chainId));
    const stagedOutDir = await prepareTierForgeOut(repoRoot, stageDir);
    const stagedCacheDir = await prepareTierForgeCache(repoRoot, stageDir, { forgeOutDir: stagedOutDir });
    await runCommandCapture(
      forgeBin,
      [
        'script',
        'script/DeployAVACore.s.sol:DeployAVACore',
        '--sig',
        'runDeterministic(address,address,bytes32,uint256)',
        bootstrapAddress,
        targetAdminAddress,
        salt,
        String(chainId),
        '--rpc-url',
        rpcUrl,
        ...walletArgs,
        '--sender',
        bootstrapAddress,
        '--slow',
        '--broadcast',
        '--offline',
        '--out',
        stagedOutDir,
        '--cache-path',
        stagedCacheDir,
      ],
      {
        cwd: repoRoot,
        env: { ...env, FOUNDRY_BROADCAST: broadcastRoot },
        spawned,
        signal,
        interactiveStdin,
        redactReplacements: buildRpcRedactionPairs([rpcUrl]),
      },
    );
    const broadcastJson = await loadFoundryBroadcastJson(broadcastDir, 'runDeterministic');
    broadcastCompleted = true;
    return {
      broadcastJson,
      broadcastRoot,
      broadcastDir,
      stagedOutDir,
      cleanupStage,
      cleanupBroadcast,
      cleanup: cleanupAll,
    };
  } catch (err) {
    if (preserveBroadcastOnFailure && broadcastRoot) {
      const removedEmpty = await removeIfEmptyDir(broadcastRoot);
      if (!removedEmpty) {
        if (onPreserveBroadcast) {
          onPreserveBroadcast(broadcastRoot, err);
        } else {
          process.stderr.write(`Preserved live broadcast recovery directory: ${broadcastRoot}\n`);
          if (err && typeof err === 'object') {
            err.preservedBroadcastRoot = broadcastRoot;
          }
        }
      }
    }
    throw err;
  } finally {
    if (!broadcastCompleted) {
      await cleanupStage();
    }
  }
}

function createBroadcastState(localRehearsal) {
  let root = null;
  let result = null;
  let scopeCompleted = false;
  let reportWritten = false;
  let announced = false;
  let removedEmpty = false;

  const activeRoot = () => result?.broadcastRoot ?? root;
  const preserve = (dir, err = null) => {
    if (localRehearsal || !dir || removedEmpty) return;
    if (err && typeof err === 'object' && err.preservedBroadcastRoot) {
      announced = true;
      return;
    }
    if (!announced) {
      announced = true;
      process.stderr.write(`Preserved live broadcast recovery directory: ${dir}\n`);
    }
    if (err && typeof err === 'object' && !err.preservedBroadcastRoot) {
      err.preservedBroadcastRoot = dir;
    }
  };

  return {
    setRoot(dir) {
      root = dir;
    },
    setResult(broadcast) {
      result = broadcast;
      root = broadcast?.broadcastRoot ?? root;
    },
    markScopeCompleted() {
      scopeCompleted = true;
    },
    markReportWritten() {
      reportWritten = true;
    },
    preserve,
    preserveActive(err = null) {
      preserve(activeRoot(), err);
    },
    async reconcileOnScopeExit() {
      const dir = activeRoot();
      if (localRehearsal || scopeCompleted || !dir || removedEmpty) return;
      if (await removeIfEmptyDir(dir)) {
        removedEmpty = true;
        root = null;
      } else {
        preserve(dir);
      }
    },
    async finalize() {
      if (!result) return;
      await result.cleanupStage();
      if (reportWritten || localRehearsal) {
        await result.cleanupBroadcast();
      }
    },
  };
}

export async function runPublicTestnetVerification(opts) {
  const chainId = assertAllowedTestnetChainId(opts.chainId);
  if (!opts.localRehearsal) {
    if (normalizeRpcUrlForComparison(opts.rpcUrl) === normalizeRpcUrlForComparison(opts.observerRpcUrl)) {
      throw new Error('Live Tier 3 verification requires an independent --observer-rpc-url distinct from --rpc-url');
    }
  }
  const salt = opts.salt ?? `0x${randomBytes(32).toString('hex')}`;
  assert.ok(BYTES32_RE.test(salt) && salt.toLowerCase() !== zeroHash, 'Deployment salt must be a nonzero 32-byte hex string');

  const { forgeBin, castBin } = resolveFoundryBinaries(opts.foundryBinDir);

  const cleanupHooks = [];
  const broadcastState = createBroadcastState(opts.localRehearsal);
  const removeDirAfterCleanup = async (dir, options) => {
    for (const fn of cleanupHooks.splice(0).reverse()) {
      await fn().catch(() => {});
    }
    await broadcastState.reconcileOnScopeExit();
    await rm(dir, options);
  };

  let report;
  try {
    report = await withTempScope(TEMP_PREFIX, async (spawned, runDir, signal) => {
      let writeRpcUrl = opts.rpcUrl;
      let observerRpcUrl = opts.observerRpcUrl;
      if (opts.localRehearsal) {
        const anvil = await startEphemeralAnvil(chainId, runDir, spawned, 'rehearsal', { signal });
        writeRpcUrl = anvil.rpcUrl;
        observerRpcUrl = anvil.rpcUrl;
      }

      const execCtx = {
        forgeBin,
        castBin,
        env: opts.touchId ? { ETH_PASSWORD: undefined } : undefined,
        spawned,
        signal,
      };
      const signer = await resolveBootstrapSigner(opts, runDir, { writeRpcUrl, execCtx });
      const chain = defineChain({
        id: chainId,
        name: opts.localRehearsal ? `ava-rehearsal-${chainId}` : `ava-testnet-${chainId}`,
        nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
        rpcUrls: { default: { http: [writeRpcUrl] } },
      });
      const writeTransport = http(writeRpcUrl, { retryCount: 5, retryDelay: 500 });
      const writeClient = createPublicClient({ chain, transport: writeTransport });
      const observerClient = createPublicClient({
        chain,
        transport: http(observerRpcUrl, { retryCount: 5, retryDelay: 500 }),
        cacheTime: 0,
      });
      const rpcCtx = { chain, url: writeRpcUrl, transport: writeTransport, client: writeClient };

      const [writeChainId, observerChainId] = await Promise.all([
        writeClient.getChainId(),
        observerClient.getChainId(),
      ]);
      assert.equal(writeChainId, chainId, `Write RPC chainId mismatch: expected ${chainId}, got ${writeChainId}`);
      assert.equal(observerChainId, chainId, `Observer RPC chainId mismatch: expected ${chainId}, got ${observerChainId}`);

      const [balanceWei, gasPriceWei] = await Promise.all([
        writeClient.getBalance({ address: signer.address }),
        writeClient.getGasPrice(),
      ]);

      const effectivePrice = gasPriceWei > 0n ? gasPriceWei : 1_000_000n;
      const targetAdminManaged = !opts.targetAdmin;
      const targetAdminAccount = targetAdminManaged ? privateKeyToAccount(generatePrivateKey()) : null;
      const targetWallet = targetAdminAccount ? createWalletClient({ account: targetAdminAccount, chain, transport: writeTransport }) : null;
      const targetAdminAddress = targetAdminManaged ? targetAdminAccount.address : opts.targetAdmin;
      // Only allocate and fund an ephemeral appAdmin when synthetic app setup will actually run.
      const appAdminAccount = (!opts.skipAppSetup && targetAdminManaged) ? privateKeyToAccount(generatePrivateKey()) : null;
      const executorAccount = privateKeyToAccount(generatePrivateKey());

      assert.notEqual(
        signer.address.toLowerCase(),
        targetAdminAddress.toLowerCase(),
        'targetAdmin must differ from bootstrapAdmin to exercise two-step admin handover',
      );

      const targetStipendWei = targetAdminManaged
        ? (effectivePrice * 600_000n > 150_000_000_000_000n ? effectivePrice * 600_000n : 150_000_000_000_000n)
        : 0n;
      const appAdminStipendWei = appAdminAccount
        ? (effectivePrice * 2_500_000n > 350_000_000_000_000n ? effectivePrice * 2_500_000n : 350_000_000_000_000n)
        : 0n;
      const estimatedDeployWei = effectivePrice * 65_000_000n + targetStipendWei + appAdminStipendWei + 200_000_000_000_000n;

      if (balanceWei < estimatedDeployWei) {
        throw new Error(
          `Insufficient testnet balance on ${signer.address} (chain ${chainId}): `
          + `have ${formatEther(balanceWei)} ETH, need at least ~${formatEther(estimatedDeployWei)} ETH `
          + `(gasPrice=${gasPriceWei} wei).`,
        );
      }

      const fundingTxHashes = [];
      const sweepTxHashes = [];
      // Track the actual on-chain funding sender so a mistyped --sender can never misdirect residual ETH sweeps.
      let sweepRecipientAddress = signer.address;
      let sweepPromise = null;
      const sweepEphemeralAccounts = () => {
        if (opts.localRehearsal) return Promise.resolve();
        sweepPromise ??= (async () => {
          for (const acct of [targetAdminAccount, appAdminAccount]) {
            if (!acct) continue;
            const h = await sweepResidualEth(acct, sweepRecipientAddress, rpcCtx, { signal }).catch(() => null);
            if (h) sweepTxHashes.push(h);
          }
        })();
        return sweepPromise;
      };
      cleanupHooks.push(sweepEphemeralAccounts);

      const FORWARD_TRANSFER_GAS_HEADROOM_WEI = 50_000_000_000_000n;
      const needsStipendTransfer = Boolean(targetWallet && (targetStipendWei + appAdminStipendWei) > 0n);
      const touchIdPromptTotal = needsStipendTransfer ? 2 : 1;

      try {
        // Consolidate ephemeral funding into a single transfer from bootstrapAdmin to targetAdmin
        // (which then forwards appAdmin's stipend in memory), minimizing interactive Touch ID prompts.
        if (needsStipendTransfer) {
          const combinedStipend = targetStipendWei + appAdminStipendWei + (appAdminAccount ? FORWARD_TRANSFER_GAS_HEADROOM_WEI : 0n);
          if (opts.touchId) {
            process.stderr.write(`[1/${touchIdPromptTotal}] Touch ID: authorizing stipend transfer (${formatEther(combinedStipend)} ETH) from ${signer.address}...\n`);
          }
          const r = await sendNativeTransfer(signer, rpcCtx, targetAdminAccount.address, combinedStipend, execCtx);
          fundingTxHashes.push(r.transactionHash);
          if (r.from) {
            sweepRecipientAddress = r.from;
            assert.equal(
              r.from.toLowerCase(),
              signer.address.toLowerCase(),
              `Funding transfer sender (${r.from}) does not match bootstrap signer (${signer.address}); aborting before forwarding or deployment`,
            );
          }
          if (appAdminAccount && appAdminStipendWei > 0n) {
            const fwdReceipt = await sendNativeTransfer(
              { localAccount: targetAdminAccount },
              rpcCtx,
              appAdminAccount.address,
              appAdminStipendWei,
              execCtx,
            );
            fundingTxHashes.push(fwdReceipt.transactionHash);
          }
        }

        if (opts.touchId) {
          process.stderr.write(`[${touchIdPromptTotal}/${touchIdPromptTotal}] Touch ID: authorizing DeployAVACore.runDeterministic broadcast on chain ${chainId}...\n`);
        }
        const deployStartedAt = Date.now();
        const primaryBroadcast = await runDeterministicBroadcast({
          chainId,
          bootstrapAddress: signer.address,
          targetAdminAddress,
          salt,
          rpcUrl: writeRpcUrl,
          walletArgs: signer.forgeWalletArgs,
          interactiveStdin: signer.interactiveStdin,
          preserveBroadcastOnFailure: !opts.localRehearsal,
          broadcastBaseDir: opts.broadcastBaseDir ?? null,
          registerCleanup: fn => cleanupHooks.push(fn),
          onBroadcastRoot: root => broadcastState.setRoot(root),
          onPreserveBroadcast: (root, err) => broadcastState.preserve(root, err),
          runDir,
          execCtx,
        });
        broadcastState.setResult(primaryBroadcast);
        const deployElapsedMs = Date.now() - deployStartedAt;
        const broadcastJson = primaryBroadcast.broadcastJson;
        let exported;
        let deployStartNonce;
        let defaultCorePolicy;
        let defaultExtPolicy;
        let preAdmin;
        let prePendingAdmin;
        let postAdmin;
        let postPendingAdmin;
        let handoverStatus;
        let acceptAdminTxHash;
        let extraTxHashes;
        let confirmationEvidence;
        try {
          assert.ok(broadcastJson.transactions.length > 0, 'Empty deterministic deployment broadcast');
          assert.ok(Array.isArray(broadcastJson.receipts) && broadcastJson.receipts.length > 0, 'Empty deterministic deployment receipts');

          // Derive the actual on-chain deployment starting nonce from the broadcast itself (immune to load-balanced RPC lag).
          deployStartNonce = Number(BigInt(broadcastJson.transactions[0].transaction.nonce));

          const lastBroadcastReceipt = selectLastBroadcastReceipt(broadcastJson.receipts, `chain-${chainId}`);

          const preHandoverConfirmation = await waitForObserverConfirmations(observerClient, BigInt(lastBroadcastReceipt.blockNumber), {
            expectedBlockHash: lastBroadcastReceipt.blockHash,
            confirmations: 1,
            timeoutMs: 120_000,
            pollMs: opts.localRehearsal ? 100 : 1_500,
            signal,
          });
          const preHandoverPin = { blockHash: preHandoverConfirmation.targetBlockHash, requireCanonical: true };

          const applicationsAddress = findCreatedAddress(broadcastJson, 'AVAApplicationRegistry');
          defaultCorePolicy = findCreatedAddress(broadcastJson, 'DefaultAVACorePolicyBundle');
          defaultExtPolicy = findCreatedAddress(broadcastJson, 'DefaultAVAExtensionPolicyModule');
          assert.ok(applicationsAddress, 'AVAApplicationRegistry missing from broadcast');
          assert.ok(defaultCorePolicy, 'DefaultAVACorePolicyBundle missing from broadcast');
          assert.ok(defaultExtPolicy, 'DefaultAVAExtensionPolicyModule missing from broadcast');

          // Step 1: Pre-handover readback on independent observer RPC.
          [preAdmin, prePendingAdmin] = await Promise.all([
            observerClient.readContract({ address: applicationsAddress, abi: applicationsAbi, functionName: 'ADMIN', ...preHandoverPin }),
            observerClient.readContract({ address: applicationsAddress, abi: applicationsAbi, functionName: 'pendingAdmin', ...preHandoverPin }),
          ]);
          assert.equal(preAdmin.toLowerCase(), signer.address.toLowerCase(), 'Pre-handover ADMIN mismatch');
          assert.equal(prePendingAdmin.toLowerCase(), targetAdminAddress.toLowerCase(), 'Pre-handover pendingAdmin mismatch');

          // Step 2: Accept admin transfer from targetAdmin (when script-managed).
          handoverStatus = 'pending_external_acceptance';
          acceptAdminTxHash = null;
          let latestBlockForConfirmations = BigInt(lastBroadcastReceipt.blockNumber);
          let latestBlockHashForConfirmations = lastBroadcastReceipt.blockHash;
          extraTxHashes = [];

          if (targetWallet) {
            const hash = await targetWallet.writeContract({
              address: applicationsAddress,
              abi: applicationsAbi,
              functionName: 'acceptAdmin',
            });
            const receipt = await waitForTransactionReceiptAbortable(writeClient, { hash, pollingInterval: 500, timeoutMs: 120_000, signal });
            assert.equal(receipt.status, 'success', 'acceptAdmin transaction reverted');
            acceptAdminTxHash = hash;
            extraTxHashes.push(hash);
            latestBlockForConfirmations = receipt.blockNumber;
            latestBlockHashForConfirmations = receipt.blockHash;
            handoverStatus = 'completed';
          }

          // Step 3: Wait for required confirmations on the independent observer RPC.
          // In local automine rehearsal mode, advance the Anvil head so `--confirmations > 1` is exercised deterministically.
          if (opts.localRehearsal && opts.confirmations > 1) {
            await jsonRpcCall(writeRpcUrl, 'anvil_mine', [toHex(opts.confirmations - 1)], { signal });
          }
          confirmationEvidence = await waitForObserverConfirmations(observerClient, latestBlockForConfirmations, {
            expectedBlockHash: latestBlockHashForConfirmations,
            confirmations: opts.confirmations,
            timeoutMs: 240_000,
            pollMs: opts.localRehearsal ? 100 : 1_500,
            signal,
          });
          const postHandoverPin = { blockHash: confirmationEvidence.targetBlockHash, requireCanonical: true };

          // Step 4: Post-handover readback on independent observer RPC.
          postAdmin = preAdmin;
          postPendingAdmin = prePendingAdmin;
          if (handoverStatus === 'completed') {
            [postAdmin, postPendingAdmin] = await Promise.all([
              observerClient.readContract({ address: applicationsAddress, abi: applicationsAbi, functionName: 'ADMIN', ...postHandoverPin }),
              observerClient.readContract({ address: applicationsAddress, abi: applicationsAbi, functionName: 'pendingAdmin', ...postHandoverPin }),
            ]);
            assert.equal(postAdmin.toLowerCase(), targetAdminAddress.toLowerCase(), 'Post-handover ADMIN mismatch');
            assert.equal(postPendingAdmin.toLowerCase(), zeroAddress, 'Post-handover pendingAdmin must be zero');
          }

          // Step 5: Verify Foundry broadcasts strictly through the independent observer RPC.
          exported = await exportPublicDeployment({
            broadcasts: [broadcastJson],
            artifact: foundryArtifactLoader(primaryBroadcast.stagedOutDir),
            verification: { client: observerClient, confirmations: opts.confirmations },
            allowCoreOnly: true,
          });
        } finally {
          await primaryBroadcast.cleanupStage();
        }
        const coreAddresses = exported.deployment.addresses;
        const offchainAnchor = exported.extensions?.offchainAnchor;
        assert.ok(offchainAnchor, 'AVAOffchainAnchorExtension not discovered in deterministic broadcast');

        const sdk = new AvaSdk(exported.deployment);
        const extensions = new AvaExtensions(sdk, { offchainAnchor });
        await extensions.verify(observerClient);

        const appId = idHash('ava.public-testnet-verify.app.v1');
        const workflowKey = idHash('ava.public-testnet-verify.workflow.v1');

        // Step 6: Synthetic application setup + verifyInstallation through independent observer RPC.
        let installationReport = { skipped: true };
        if (!opts.skipAppSetup && targetWallet && appAdminAccount) {
          const appModArtifact = await loadSingleArtifact(
            'PermissiveApplicationModule.sol',
            'PermissiveApplicationModule',
            { buildHint: 'forge build src script test/helpers/PermissiveApplicationModule.sol' },
          );
          const appAdminWallet = createWalletClient({ account: appAdminAccount, chain, transport: writeTransport });

          const deployTx = async (wallet, artifact, args = []) => {
            const hash = await wallet.deployContract({ abi: artifact.abi, bytecode: artifact.bytecode, args });
            const receipt = await waitForTransactionReceiptAbortable(writeClient, { hash, pollingInterval: 500, timeoutMs: 120_000, signal });
            assert.equal(receipt.status, 'success', 'PermissiveApplicationModule deploy reverted');
            assert.ok(receipt.contractAddress, 'Missing PermissiveApplicationModule address');
            extraTxHashes.push(hash);
            return receipt;
          };
          const writeTx = async (wallet, params) => {
            const hash = await wallet.writeContract(params);
            const receipt = await waitForTransactionReceiptAbortable(writeClient, { hash, pollingInterval: 500, timeoutMs: 120_000, signal });
            assert.equal(receipt.status, 'success', `Setup tx reverted: ${params.functionName}`);
            extraTxHashes.push(hash);
            return receipt;
          };

          const result = await runSyntheticAppSetupAndVerifyInstallation({
            label: `chain-${chainId}`,
            tag: 'public-testnet-verify',
            appId,
            workflowKey,
            coreAddresses,
            extensions,
            defaultCorePolicy,
            defaultExtPolicy,
            appModArtifact,
            rootWallet: targetWallet,
            appAdminWallet,
            rootAdminAddress: targetAdminAddress,
            appAdminAddress: appAdminAccount.address,
            executorAddress: executorAccount.address,
            observerClient,
            deployTx,
            writeTx,
            confirmations: opts.confirmations,
            beforeObserverWait: opts.localRehearsal && opts.confirmations > 1
              ? async () => {
                  await jsonRpcCall(writeRpcUrl, 'anvil_mine', [toHex(opts.confirmations - 1)], { signal });
                }
              : null,
            pollMs: opts.localRehearsal ? 100 : 1_500,
            signal,
          });
          installationReport = { skipped: false, ...result };
        }

        // Step 7: Inspect all 14 deployed runtime contracts and cross-chain domains on the target chain.
        const step7Pin = { blockHash: confirmationEvidence.targetBlockHash, requireCanonical: true };
        const { namedContracts, domains: primaryDomains } = await collectNamedContractsAndDomains(
          observerClient,
          coreAddresses,
          offchainAnchor,
          { appId, executorAddress: executorAccount.address, domainTag: 'testnet-verify', ...step7Pin },
        );
        const primaryRuntime = await inspectRuntimeContracts(observerClient, namedContracts, { label: `chain-${chainId}`, ...step7Pin });

        // Step 8: Cross-tier bytecode identity check against a local Tier 1 (313371) Anvil mirror
        // initialized at the exact broadcast startNonce using anvil_impersonateAccount so the real
        // testnet wallet key is never used against a local node.
        let crossTierMirror = { skipped: true };
        if (!opts.skipMirrorCheck) {
          const mirrorAnvil = await startEphemeralAnvil(MIRROR_LOCAL_CHAIN_ID, runDir, spawned, 'mirror', { signal });
          await jsonRpcCall(mirrorAnvil.rpcUrl, 'anvil_setBalance', [signer.address, '0x20000000000000000000000000000000'], { signal });
          await jsonRpcCall(mirrorAnvil.rpcUrl, 'anvil_setNonce', [signer.address, toHex(deployStartNonce)], { signal });
          await jsonRpcCall(mirrorAnvil.rpcUrl, 'anvil_impersonateAccount', [signer.address], { signal });

          const mirrorBroadcast = await runDeterministicBroadcast({
            chainId: MIRROR_LOCAL_CHAIN_ID,
            bootstrapAddress: signer.address,
            targetAdminAddress,
            salt,
            rpcUrl: mirrorAnvil.rpcUrl,
            walletArgs: ['--unlocked'],
            registerCleanup: fn => cleanupHooks.push(fn),
            runDir,
            execCtx,
          });
          const mirrorChain = defineChain({
            id: MIRROR_LOCAL_CHAIN_ID,
            name: 'ava-local-mirror-313371',
            nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
            rpcUrls: { default: { http: [mirrorAnvil.rpcUrl] } },
          });
          const mirrorClient = createPublicClient({ chain: mirrorChain, transport: http(mirrorAnvil.rpcUrl) });
          let mirrorExported;
          try {
            mirrorExported = await exportPublicDeployment({
              broadcasts: [mirrorBroadcast.broadcastJson],
              artifact: foundryArtifactLoader(mirrorBroadcast.stagedOutDir),
              verification: { client: mirrorClient, confirmations: 1 },
              allowCoreOnly: true,
            });
          } finally {
            await mirrorBroadcast.cleanup();
          }
          const { namedContracts: mirrorNamed, domains: mirrorDomains } = await collectNamedContractsAndDomains(
            mirrorClient,
            mirrorExported.deployment.addresses,
            mirrorExported.extensions.offchainAnchor,
            { appId, executorAddress: executorAccount.address, domainTag: 'testnet-verify' },
          );
          const mirrorRuntime = await inspectRuntimeContracts(mirrorClient, mirrorNamed, { label: `mirror-${MIRROR_LOCAL_CHAIN_ID}` });
          crossTierMirror = {
            skipped: false,
            mirrorChainId: MIRROR_LOCAL_CHAIN_ID,
            deployStartNonce,
            ...compareCrossTierRuntime(primaryRuntime, mirrorRuntime, primaryDomains, mirrorDomains),
          };
        }

        // Sweep before building the final report so sweepTxCount is accurately recorded.
        await sweepEphemeralAccounts();

        const broadcastHashes = broadcastJson.transactions.map(t => t.hash);
        const broadcastRawReceipts = await fetchRawReceiptsBatched(observerRpcUrl, broadcastHashes, { signal });
        const extraRawReceipts = await fetchRawReceiptsBatched(observerRpcUrl, extraTxHashes, { signal });

        const deterministicDeployFees = summarizeOpStackReceipts(broadcastRawReceipts, { expectedHashes: broadcastHashes });
        const handoverAndSetupFees = summarizeOpStackReceipts(extraRawReceipts, { expectedHashes: extraTxHashes });

        broadcastState.markScopeCompleted();
        return {
          status: 'ok',
          mode: opts.localRehearsal ? 'local-rehearsal' : 'live-public-testnet',
          signerMode: signer.mode,
          chainId,
          salt,
          deployStartNonce,
          writeRpcEndpoint: opts.localRehearsal ? 'local-anvil' : redactRpcUrl(writeRpcUrl),
          observerRpcEndpoint: opts.localRehearsal ? 'local-anvil' : redactRpcUrl(observerRpcUrl),
          accounts: {
            bootstrapAdmin: signer.address.toLowerCase(),
            targetAdmin: targetAdminAddress.toLowerCase(),
            ...(appAdminAccount ? { appAdmin: appAdminAccount.address.toLowerCase() } : {}),
            executor: executorAccount.address.toLowerCase(),
          },
          handover: {
            status: handoverStatus,
            preHandoverAdmin: preAdmin.toLowerCase(),
            preHandoverPendingAdmin: prePendingAdmin.toLowerCase(),
            postHandoverAdmin: postAdmin.toLowerCase(),
            postHandoverPendingAdmin: postPendingAdmin.toLowerCase(),
            acceptAdminTxHash,
          },
          observerVerification: {
            requiredConfirmations: opts.confirmations,
            observedConfirmations: confirmationEvidence.observedConfirmations,
            headBlockNumber: Number(confirmationEvidence.headBlockNumber),
            verifiedBlockNumber: Number(confirmationEvidence.targetBlockNumber),
            verifiedBlockHash: confirmationEvidence.targetBlockHash,
            confirmationWaitMs: confirmationEvidence.waitMs,
            exportPublicDeploymentPassed: true,
            extensionsVerifyPassed: true,
          },
          installation: installationReport,
          crossTierMirror,
          timing: {
            deterministicDeployMs: deployElapsedMs,
            observerConfirmationWaitMs: confirmationEvidence.waitMs,
          },
          fees: {
            deterministicDeploy: deterministicDeployFees,
            handoverAndSetup: handoverAndSetupFees,
            fundingTxCount: fundingTxHashes.length,
            sweepTxCount: sweepTxHashes.length,
          },
          contracts: primaryRuntime,
        };
      } finally {
        await sweepEphemeralAccounts();
      }
    }, { removeDir: removeDirAfterCleanup });

    await writeJsonReport(opts.outputPath, report);
    broadcastState.markReportWritten();
  } catch (err) {
    broadcastState.preserveActive(err);
    throw scrubRpcUrlsFromError(err, [opts.rpcUrl, opts.observerRpcUrl]);
  } finally {
    await broadcastState.finalize();
  }

  return report;
}

if (isMainModule(import.meta.url)) {
  const opts = parseTestnetCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.log([
      'Usage: node deploy/trust-tiers/verify-public-testnet.mjs [options]',
      '',
      'Options:',
      '  --local-rehearsal             Run full pipeline against ephemeral Anvil on chain 84532',
      '  --chain-id <id>               Allowed testnet chain ID (default: 84532 Base Sepolia)',
      '  --rpc-url <url>               Broadcaster RPC URL (default: https://sepolia.base.org)',
      '  --observer-rpc-url <url>      Independent observer RPC URL, must differ from --rpc-url live',
      '  --confirmations <n>           Required observer receipt depth (default: 12 live, 1 rehearsal)',
      '  --account <name>              Foundry keystore account name (~/.foundry/keystores)',
      '  --keystore <path>             Foundry keystore file path',
      '  --password-file <path>        Password file for --account or --keystore (or set ETH_PASSWORD)',
      '  --touch-id                    Use a Foundry v1.8+ Touch ID-enrolled keystore without password stdin',
      '  --sender <address>            Explicit bootstrap signer address (avoids extra keystore unlock)',
      '  --foundry-bin-dir <dir>       Optional directory containing forge and cast binaries',
      '  --keychain-service <svc>      macOS Keychain service name holding a testnet private key',
      '  --keychain-account <acct>     Optional macOS Keychain account name',
      '  --salt <bytes32>              Optional CREATE2 deployment salt (default: random bytes32)',
      '  --target-admin <address>      Optional external target admin (default: ephemeral key for live handover)',
      '  --skip-app-setup              Deploy Core + handover only; skip synthetic app setup',
      '  --skip-mirror-check           Skip local Tier 1 (313371) Anvil cross-tier extcodehash comparison',
      '  --output <path>               Write sanitized JSON verification report to file',
    ].join('\n'));
    process.exit(0);
  }
  const result = await runPublicTestnetVerification(opts);
  console.log(JSON.stringify(result, null, 2));
}
