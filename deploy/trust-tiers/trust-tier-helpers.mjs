/**
 * Shared helpers for real-network trust-tier verification scripts
 * (`live-besu-verify.mjs` and `verify-public-testnet.mjs`).
 *
 * Security invariants:
 * - Private keys are never passed on CLI argv or printed to stdout/stderr.
 * - Ephemeral Web3 v3 keystores are written mode 0600 inside a caller-managed temp dir
 *   and deleted when the temp scope closes.
 * - RPC URLs reported to stdout or JSON files are redacted to protocol + host.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createCipheriv, randomBytes, randomUUID, scryptSync } from 'node:crypto';
import { constants, existsSync } from 'node:fs';
import { chmod, copyFile, cp, mkdir, readFile, realpath, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import { BaseError, ContractFunctionRevertedError, keccak256, stringToHex, toBytes, toHex, zeroAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  applicationsAbi,
  authorityAbi,
  correctionsAbi,
  disclosureAbi,
  evidenceAbi,
  identitiesAbi,
  kernelAbi,
  offchainAnchorAbi,
  packagesAbi,
  readRejection,
  requestsAbi,
  verifyInstallation,
  withCanonicalSnapshot,
} from '@ava-protocol/sdk';
import {
  createBoundedTextCollector,
  isPathWithin,
  sleepAbortable,
  stopProcessGroupWithEscalation,
  throwIfAborted,
} from '../../scripts/script-helpers.mjs';
import { collectArtifactRefs } from '../../scripts/run_sol_shard.mjs';
import { BUILD_OUT, EIP_170_LIMIT, idHash } from '../../scripts/local-core-harness.mjs';

export const MIN_BESU_VERSION = Object.freeze([26, 8, 1]);
export const PINNED_BESU_IMAGE_RE = /^hyperledger\/besu:(\d+)\.(\d+)\.(\d+)(?:@sha256:[0-9a-f]{64})?$/;

export function compareSemver(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

const PRIVATE_KEY_RE = /^0x[0-9a-fA-F]{64}$/;

/**
 * Redacts credentials, API-key paths, query strings, and fragments from an RPC URL
 * before logging or writing a verification report.
 */
export function redactRpcUrl(rawUrl) {
  assert.equal(typeof rawUrl, 'string', 'RPC URL must be a string');
  const parsed = new URL(rawUrl);
  assert.ok(parsed.protocol === 'http:' || parsed.protocol === 'https:', `Unsupported RPC URL protocol: ${parsed.protocol}`);
  return `${parsed.protocol}//${parsed.host}`;
}

/**
 * Normalizes an RPC URL for equality comparisons (ignores trailing slash differences).
 */
export function normalizeRpcUrlForComparison(rawUrl) {
  const parsed = new URL(rawUrl);
  const path = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.protocol}//${parsed.host.toLowerCase()}${path}${parsed.search}`;
}

/**
 * Builds longest-first `[secretVariant, redactedOrigin]` replacement pairs covering raw,
 * normalized, userinfo-stripped, hash-stripped, query-stripped, and trailing-slash-stripped
 * forms that fetch/viem/Foundry clients may emit in errors or stderr.
 */
export function buildRpcRedactionPairs(rawUrls) {
  if (!Array.isArray(rawUrls) || rawUrls.length === 0) return [];
  const pairs = new Map();
  const add = (candidate, redacted) => {
    if (candidate && candidate !== redacted && !pairs.has(candidate)) {
      pairs.set(candidate, redacted);
    }
  };
  for (const raw of rawUrls) {
    if (typeof raw !== 'string' || !raw) continue;
    let parsed;
    let redacted;
    try {
      parsed = new URL(raw);
      redacted = redactRpcUrl(raw);
    } catch {
      continue;
    }
    const authPrefix = parsed.username || parsed.password
      ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ''}@`
      : '';
    const prefixes = authPrefix ? [authPrefix, ''] : [''];
    const authorities = new Set([parsed.host]);
    const rawAuthority = raw.trim().match(/^https?:\/\/(?:[^/?#]*@)?([^/?#]+)/i)?.[1];
    if (rawAuthority) {
      authorities.add(rawAuthority);
      authorities.add(rawAuthority.toLowerCase());
      const withoutDefaultPort = rawAuthority.replace(
        parsed.protocol === 'https:' ? /:443$/ : /:80$/,
        '',
      );
      if (withoutDefaultPort) {
        authorities.add(withoutDefaultPort);
        authorities.add(withoutDefaultPort.toLowerCase());
      }
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, '');
    const suffixes = [
      `${parsed.pathname}${parsed.search}${parsed.hash}`,
      `${parsed.pathname}${parsed.search}`,
      `${cleanPath}${parsed.search}`,
      parsed.pathname,
      cleanPath,
      '',
    ];

    add(raw, redacted);
    add(raw.replace(/\/+$/, ''), redacted);
    add(parsed.href, redacted);
    add(parsed.href.replace(/\/+$/, ''), redacted);
    for (const authority of authorities) {
      for (const prefix of prefixes) {
        const base = `${parsed.protocol}//${prefix}${authority}`;
        for (const suffix of suffixes) {
          add(`${base}${suffix}`, redacted);
        }
      }
    }
  }
  return [...pairs.entries()].sort((a, b) => b[0].length - a[0].length);
}

/**
 * Scrubs raw and normalized forms of secret-bearing RPC URLs from an Error
 * (including viem HttpRequestError/RpcRequestError fields and nested `cause` chains).
 */
export function scrubRpcUrlsFromError(err, rawUrls) {
  if (!err || typeof err !== 'object') return err;
  const replacements = buildRpcRedactionPairs(rawUrls);
  if (replacements.length === 0) return err;

  const scrubText = value => {
    if (typeof value !== 'string') return value;
    let out = value;
    for (const [secret, replacement] of replacements) {
      out = out.replaceAll(secret, replacement);
    }
    return out;
  };

  const visited = new WeakSet();
  const walk = node => {
    if (!node || typeof node !== 'object' || visited.has(node)) return;
    visited.add(node);
    for (const key of ['message', 'shortMessage', 'details', 'url', 'stack']) {
      if (typeof node[key] === 'string') {
        try { node[key] = scrubText(node[key]); } catch {}
      }
    }
    if (Array.isArray(node.metaMessages)) {
      try { node.metaMessages = node.metaMessages.map(scrubText); } catch {}
    }
    if (node.cause && typeof node.cause === 'object') {
      walk(node.cause);
    }
    if (Array.isArray(node.errors)) {
      for (let i = 0; i < node.errors.length; i += 1) {
        const entry = node.errors[i];
        if (typeof entry === 'string') {
          try { node.errors[i] = scrubText(entry); } catch {}
        } else if (entry && typeof entry === 'object') {
          walk(entry);
        }
      }
    }
  };
  walk(err);
  return err;
}

/**
 * Writes a JSON verification report to `outputPath` (resolved against `process.cwd()`).
 */
export async function writeJsonReport(outputPath, report) {
  if (!outputPath) return;
  const absOut = resolve(outputPath);
  await mkdir(dirname(absOut), { recursive: true });
  await writeFile(absOut, `${JSON.stringify(report, null, 2)}\n`);
}

/**
 * Sends a single JSON-RPC 2.0 POST call with HTTP status checking, per-request timeout,
 * and AbortSignal support.
 */
export async function jsonRpcCall(rpcUrl, method, params = [], { signal, timeoutMs = 15_000 } = {}) {
  const timeoutSignal = Number.isFinite(timeoutMs) && timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined;
  const requestSignal = signal && timeoutSignal
    ? AbortSignal.any([signal, timeoutSignal])
    : (signal ?? timeoutSignal);
  const res = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    ...(requestSignal ? { signal: requestSignal } : {}),
  });
  if (!res.ok) {
    res.body?.cancel?.().catch(() => {});
    throw new Error(`${method} HTTP ${res.status}`);
  }
  const body = await res.json();
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new Error(`${method} malformed JSON-RPC response`);
  }
  if (body.error) throw new Error(`${method} RPC error: ${body.error.message ?? JSON.stringify(body.error)}`);
  if (!Object.hasOwn(body, 'result')) {
    throw new Error(`${method} malformed JSON-RPC response: missing result`);
  }
  return body.result;
}

const HEX_QUANTITY_RE = /^0x[0-9a-fA-F]+$/;
const DECIMAL_QUANTITY_RE = /^[0-9]+$/;

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Parses a required or optional non-negative receipt quantity (bigint, safe integer,
 * hex quantity string, or decimal integer string).
 */
export function parseReceiptQuantity(value, fieldName, hashLabel = 'receipt') {
  if (typeof value === 'bigint') {
    if (value < 0n) {
      throw new Error(`Malformed raw receipt for ${hashLabel}: negative ${fieldName} (${value})`);
    }
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(`Malformed raw receipt for ${hashLabel}: invalid ${fieldName} (${value})`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && (HEX_QUANTITY_RE.test(value) || DECIMAL_QUANTITY_RE.test(value))) {
    return BigInt(value);
  }
  const rendered = typeof value === 'string'
    || value === null
    || value === undefined
    || typeof value === 'boolean'
    ? String(value)
    : typeof value;
  throw new Error(`Malformed raw receipt for ${hashLabel}: invalid ${fieldName} (${rendered})`);
}

/**
 * Validates a raw JSON-RPC transaction receipt and parses its required fee/block quantities
 * plus any present OP-Stack L1 fee quantities.
 */
export function validateRawReceipt(receipt, expectedHash) {
  const fallbackLabel = expectedHash ?? 'receipt';
  if (!isPlainObject(receipt)) {
    throw new Error(`Malformed raw receipt for ${fallbackLabel}: expected plain object`);
  }
  if (typeof receipt.transactionHash !== 'string' || !HEX_QUANTITY_RE.test(receipt.transactionHash)) {
    throw new Error(`Malformed raw receipt for ${fallbackLabel}: invalid transactionHash`);
  }
  const label = expectedHash ?? receipt.transactionHash;
  if (expectedHash !== undefined) {
    if (typeof expectedHash !== 'string' || !HEX_QUANTITY_RE.test(expectedHash)) {
      throw new Error(`Malformed raw receipt for ${fallbackLabel}: invalid expectedHash`);
    }
    if (receipt.transactionHash.toLowerCase() !== expectedHash.toLowerCase()) {
      throw new Error(
        `Malformed raw receipt for ${expectedHash}: transactionHash mismatch (got ${receipt.transactionHash})`,
      );
    }
  }
  const blockNumber = parseReceiptQuantity(receipt.blockNumber, 'blockNumber', label);
  const gasUsed = parseReceiptQuantity(receipt.gasUsed, 'gasUsed', label);
  const effectiveGasPrice = parseReceiptQuantity(receipt.effectiveGasPrice, 'effectiveGasPrice', label);
  const l1Fee = receipt.l1Fee !== undefined && receipt.l1Fee !== null
    ? parseReceiptQuantity(receipt.l1Fee, 'l1Fee', label)
    : null;
  const l1GasUsed = receipt.l1GasUsed !== undefined && receipt.l1GasUsed !== null
    ? parseReceiptQuantity(receipt.l1GasUsed, 'l1GasUsed', label)
    : null;
  const l1GasPrice = receipt.l1GasPrice !== undefined && receipt.l1GasPrice !== null
    ? parseReceiptQuantity(receipt.l1GasPrice, 'l1GasPrice', label)
    : null;
  return {
    transactionHash: receipt.transactionHash,
    blockNumber,
    gasUsed,
    effectiveGasPrice,
    l1Fee,
    l1GasUsed,
    l1GasPrice,
  };
}

/**
 * Fetches raw JSON-RPC transaction receipts in bounded concurrent batches with retries.
 */
export async function fetchRawReceiptsBatched(
  rpcUrl,
  hashes,
  {
    batchSize = 5,
    maxAttempts = 4,
    retryDelayMs = 400,
    timeoutMs = 15_000,
    signal,
    rpcCall = jsonRpcCall,
  } = {},
) {
  assert.ok(Array.isArray(hashes), 'hashes array is required');
  assert.ok(Number.isInteger(batchSize) && batchSize >= 1, 'batchSize must be a positive integer');
  assert.ok(Number.isInteger(maxAttempts) && maxAttempts >= 1, 'maxAttempts must be a positive integer');
  const out = [];
  for (let i = 0; i < hashes.length; i += batchSize) {
    const slice = hashes.slice(i, i + batchSize);
    const batch = await Promise.all(slice.map(async h => {
      let lastErr;
      for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
        try {
          const res = await rpcCall(rpcUrl, 'eth_getTransactionReceipt', [h], { signal, timeoutMs });
          if (res !== null && res !== undefined) {
            validateRawReceipt(res, h);
            return res;
          }
        } catch (err) {
          throwIfAborted(signal, 'Aborted fetching receipts');
          lastErr = err;
        }
        if (attempt < maxAttempts - 1) {
          await sleepAbortable(retryDelayMs * (attempt + 1), signal);
          throwIfAborted(signal, 'Aborted fetching receipts');
        }
      }
      throw lastErr ?? new Error(`Missing raw receipt for ${h}`);
    }));
    out.push(...batch);
  }
  return out;
}

/**
 * Waits for a transaction receipt with an explicit timeout and abort-signal support.
 */
export async function waitForTransactionReceiptAbortable(
  client,
  { hash, pollingInterval = 500, timeoutMs = 120_000, signal } = {},
) {
  throwIfAborted(signal, `Aborted waiting for receipt ${hash}`);
  if (!signal) {
    return client.waitForTransactionReceipt({ hash, pollingInterval, timeout: timeoutMs });
  }
  let onAbort;
  const abortPromise = new Promise((_, reject) => {
    onAbort = () => reject(signal.reason instanceof Error ? signal.reason : new Error(`Aborted waiting for receipt ${hash}`));
    signal.addEventListener('abort', onAbort, { once: true });
  });
  try {
    const receiptPromise = client.waitForTransactionReceipt({ hash, pollingInterval, timeout: timeoutMs, signal });
    // Avoid unhandled rejection if abort wins while the receipt poller settles.
    receiptPromise.catch(() => {});
    return await Promise.race([receiptPromise, abortPromise]);
  } finally {
    signal.removeEventListener('abort', onAbort);
  }
}

/**
 * Loads a single compiled Foundry artifact from `.build/out`.
 */
export async function loadSingleArtifact(solFile, contractName, { buildHint = `forge build src script ${solFile}` } = {}) {
  const artifactPath = resolve(BUILD_OUT, solFile, `${contractName}.json`);
  if (!existsSync(artifactPath)) {
    throw new Error(`Missing pre-compiled artifact ${artifactPath}. Run "${buildHint}" once before running this script.`);
  }
  const json = JSON.parse(await readFile(artifactPath, 'utf8'));
  return { abi: json.abi, bytecode: json.bytecode.object, linkReferences: json.bytecode.linkReferences ?? {} };
}

/**
 * Encrypts a 32-byte private key into a standard Web3 Secret Storage v3 keystore JSON
 * compatible with Foundry (`forge script --keystore <file> --password-file <file>`).
 * Uses lightweight scrypt parameters (`n = 1024`) strictly for short-lived disposable
 * verification keystores that are deleted on exit.
 */
function encryptWeb3KeystoreV3(privateKeyHex, password, { scryptN = 1024 } = {}) {
  assert.match(privateKeyHex, PRIVATE_KEY_RE, 'Private key must be a 32-byte 0x-prefixed hex string');
  assert.equal(typeof password, 'string', 'Keystore password must be a string');
  assert.ok(password.length >= 1, 'Keystore password must be non-empty');

  const account = privateKeyToAccount(privateKeyHex);
  const privBytes = Buffer.from(privateKeyHex.slice(2), 'hex');
  const salt = randomBytes(32);
  const iv = randomBytes(16);
  const r = 8;
  const p = 1;
  const dklen = 32;
  const derivedKey = scryptSync(Buffer.from(password, 'utf8'), salt, dklen, { N: scryptN, r, p });

  const cipher = createCipheriv('aes-128-ctr', derivedKey.subarray(0, 16), iv);
  const ciphertext = Buffer.concat([cipher.update(privBytes), cipher.final()]);
  const macInput = Buffer.concat([derivedKey.subarray(16, 32), ciphertext]);
  const mac = keccak256(macInput).slice(2);

  privBytes.fill(0);
  derivedKey.fill(0);

  return {
    crypto: {
      cipher: 'aes-128-ctr',
      cipherparams: { iv: iv.toString('hex') },
      ciphertext: ciphertext.toString('hex'),
      kdf: 'scrypt',
      kdfparams: {
        dklen,
        n: scryptN,
        p,
        r,
        salt: salt.toString('hex'),
      },
      mac,
    },
    id: randomUUID(),
    version: 3,
    address: account.address.slice(2).toLowerCase(),
  };
}

/**
 * Writes an ephemeral Foundry keystore + password file inside `dir` (mode 0600).
 * Never exposes the raw private key on any process argument vector.
 */
export async function writeEphemeralKeystore(dir, label, privateKeyHex) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const password = randomBytes(24).toString('hex');
  const keystore = encryptWeb3KeystoreV3(privateKeyHex, password);
  const keystorePath = resolve(dir, `${label}.keystore.json`);
  const passwordPath = resolve(dir, `${label}.password`);
  await writeFile(keystorePath, `${JSON.stringify(keystore)}\n`, { mode: 0o600 });
  await chmod(keystorePath, 0o600);
  await writeFile(passwordPath, password, { mode: 0o600 });
  await chmod(passwordPath, 0o600);
  return {
    address: `0x${keystore.address}`,
    keystorePath,
    passwordPath,
  };
}

/**
 * Runs a child process with bounded stdout/stderr collection, optional interactive stdin,
 * secret/URL scrubbing in failure messages, and SIGTERM -> SIGKILL abort escalation.
 */
export async function runCommandCapture(
  cmd,
  args,
  { cwd, env, signal, spawned, maxOutputBytes = 131_072, interactiveStdin = false, redactReplacements = [] } = {},
) {
  throwIfAborted(signal, `Aborted before running ${cmd}`);
  const scrub = text => {
    let out = text;
    for (const [secret, replacement] of redactReplacements) {
      if (secret && secret !== replacement) out = out.replaceAll(secret, replacement);
    }
    return out;
  };
  const stdout = createBoundedTextCollector(maxOutputBytes);
  const stderr = createBoundedTextCollector(maxOutputBytes);
  let childEnv = process.env;
  if (env) {
    childEnv = { ...process.env, ...env };
    for (const [k, v] of Object.entries(env)) {
      if (v === undefined) delete childEnv[k];
    }
  }
  const processGroup = !interactiveStdin;
  const child = spawn(cmd, args, {
    cwd,
    env: childEnv,
    stdio: [interactiveStdin ? 'inherit' : 'ignore', 'pipe', 'pipe'],
    detached: processGroup,
  });
  const tracked = { child, processGroup };
  spawned?.push(tracked);
  const untrackChild = () => {
    if (!spawned) return;
    const idx = spawned.indexOf(tracked);
    if (idx !== -1) spawned.splice(idx, 1);
  };
  child.stdout?.on('data', chunk => stdout.push(chunk));
  child.stderr?.on('data', chunk => stderr.push(chunk));

  let clearEscalation = () => {};
  const onAbort = () => {
    clearEscalation = stopProcessGroupWithEscalation(child, 'SIGTERM', 3_000, { processGroup });
  };
  signal?.addEventListener('abort', onAbort, { once: true });

  const cleanup = () => {
    clearEscalation();
    untrackChild();
    signal?.removeEventListener('abort', onAbort);
  };

  return new Promise((resolveRun, rejectRun) => {
    child.on('error', err => {
      cleanup();
      rejectRun(new Error(`Failed to execute ${cmd}: ${scrub(err.message)}`));
    });
    child.on('close', (code, exitSignal) => {
      cleanup();
      try {
        throwIfAborted(signal, `Aborted while running ${cmd}`);
      } catch (err) {
        rejectRun(err);
        return;
      }
      const outText = stdout.text();
      const errText = stderr.text();
      if (code === 0) {
        resolveRun({ stdout: outText, stderr: errText });
      } else {
        const reason = exitSignal ? `signal ${exitSignal}` : `exit code ${code}`;
        const safeErr = scrub(errText);
        const safeOut = scrub(outText);
        rejectRun(
          new Error(
            `${cmd} ${args[0] ?? ''} failed (${reason}).`
            + `${safeErr ? `\nstderr:\n${safeErr}` : ''}`
            + `${safeOut ? `\nstdout:\n${safeOut}` : ''}`,
          ),
        );
      }
    });
  });
}

/**
 * Polls an EVM JSON-RPC endpoint until it responds with the expected chain ID,
 * optional minimum peer count, and optional minimum block number.
 */
export async function waitForEvmNode(
  rpcUrl,
  { expectedChainId, minPeerCount = 0, minBlockNumber = 0n, timeoutMs = 90_000, pollMs = 500, signal } = {},
) {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'not ready';
  while (Date.now() < deadline) {
    throwIfAborted(signal, `Aborted waiting for ${redactRpcUrl(rpcUrl)}`);
    try {
      const [chainIdHex, blockNumberHex, peerCountHex] = await Promise.all([
        jsonRpcCall(rpcUrl, 'eth_chainId', [], { signal }),
        jsonRpcCall(rpcUrl, 'eth_blockNumber', [], { signal }),
        minPeerCount > 0
          ? jsonRpcCall(rpcUrl, 'net_peerCount', [], { signal })
          : Promise.resolve('0x0'),
      ]);
      const chainId = Number(BigInt(chainIdHex));
      if (expectedChainId !== undefined && chainId !== expectedChainId) {
        throw new Error(`Expected chainId ${expectedChainId}, got ${chainId}`);
      }
      const blockNumber = BigInt(blockNumberHex);
      const peerCount = minPeerCount > 0 ? Number(BigInt(peerCountHex)) : 0;
      if (peerCount >= minPeerCount && blockNumber >= BigInt(minBlockNumber)) {
        return { chainId, blockNumber, peerCount };
      }
      lastError = `peerCount=${peerCount}/${minPeerCount}, blockNumber=${blockNumber}/${minBlockNumber}`;
    } catch (err) {
      throwIfAborted(signal, `Aborted waiting for ${redactRpcUrl(rpcUrl)}`);
      lastError = err instanceof Error ? err.message : String(err);
    }
    await sleepAbortable(pollMs, signal);
  }
  throw new Error(`Timed out waiting for RPC ${redactRpcUrl(rpcUrl)} (${lastError})`);
}

/**
 * Waits until an independent observer client sees `targetBlockNumber`
 * and optionally matches `expectedBlockHash` and `confirmations` depth.
 */
export async function waitForObserverConfirmations(
  observerClient,
  targetBlockNumber,
  { expectedBlockHash, confirmations = 1, timeoutMs = 180_000, pollMs = 1_000, signal } = {},
) {
  assert.ok(confirmations >= 1 && Number.isSafeInteger(confirmations), 'confirmations must be a positive integer');
  const requiredHead = BigInt(targetBlockNumber) + BigInt(confirmations - 1);
  const deadline = Date.now() + timeoutMs;
  const startedAt = Date.now();
  let lastHead = -1n;
  let lastError = null;

  while (Date.now() < deadline) {
    throwIfAborted(signal, 'Aborted waiting for observer confirmations');
    let head;
    let targetBlock = null;
    try {
      head = await observerClient.getBlockNumber({ cacheTime: 0 });
      lastHead = head;
      if (head >= requiredHead) {
        targetBlock = await observerClient.getBlock({ blockNumber: BigInt(targetBlockNumber) });
      }
    } catch (err) {
      throwIfAborted(signal, 'Aborted waiting for observer confirmations');
      lastError = err instanceof Error ? err.message : String(err);
    }
    if (targetBlock !== null) {
      if (typeof targetBlock.hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(targetBlock.hash)) {
        throw new Error(
          `Observer returned missing or invalid block hash at block ${targetBlockNumber}: ${String(targetBlock.hash)}`,
        );
      }
      if (expectedBlockHash && targetBlock.hash.toLowerCase() !== expectedBlockHash.toLowerCase()) {
        throw new Error(
          `Observer block hash mismatch at block ${targetBlockNumber}: expected ${expectedBlockHash}, observed ${targetBlock.hash}`,
        );
      }
      return {
        headBlockNumber: head,
        targetBlockNumber: BigInt(targetBlockNumber),
        targetBlockHash: targetBlock.hash,
        observedConfirmations: Number(head - BigInt(targetBlockNumber) + 1n),
        waitMs: Date.now() - startedAt,
      };
    }
    await sleepAbortable(pollMs, signal);
  }
  throw new Error(
    `Timed out waiting for observer head >= ${requiredHead} (lastHead=${lastHead}, target=${targetBlockNumber}, confirmations=${confirmations}${lastError ? `, lastError=${lastError}` : ''})`,
  );
}

/**
 * Reads deployed runtime bytecode, byte size, EIP-170 headroom, and keccak256 code hash
 * for each named contract via the supplied observer client.
 */
export async function inspectRuntimeContracts(
  observerClient,
  namedAddresses,
  { label = '', blockHash, requireCanonical = true } = {},
) {
  const prefix = label ? `${label}: ` : '';
  const blockOpt = blockHash !== undefined ? { blockHash, requireCanonical } : {};
  const entries = await Promise.all(
    Object.entries(namedAddresses).map(async ([name, address]) => {
      const code = await observerClient.getCode({ address, ...blockOpt });
      assert.ok(code && code !== '0x', `${prefix}empty runtime bytecode at ${name} (${address})`);
      const sizeBytes = (code.length - 2) / 2;
      assert.ok(
        sizeBytes <= EIP_170_LIMIT,
        `${prefix}${name} runtime size ${sizeBytes} B exceeds EIP-170 limit (${EIP_170_LIMIT} B)`,
      );
      return [
        name,
        {
          address: address.toLowerCase(),
          sizeBytes,
          headroomBytes: EIP_170_LIMIT - sizeBytes,
          extcodehash: keccak256(toBytes(code)),
        },
      ];
    }),
  );
  return Object.fromEntries(entries);
}

/**
 * Collects the 14 Core+OffchainAnchor contract addresses and chain-bound EIP-712 / allocation domains
 * strictly via the supplied observer client.
 */
export async function collectNamedContractsAndDomains(
  observerClient,
  coreAddresses,
  offchainAnchor,
  { appId, executorAddress, domainTag = 'trust-tier-verify', blockHash, requireCanonical = true },
) {
  const blockOpt = blockHash !== undefined ? { blockHash, requireCanonical } : {};
  const [router, corrections, dependencies, execution, evidenceDomainSeparator, offchainAnchorDomainSeparator, requestCommitment] =
    await Promise.all([
      observerClient.readContract({ address: coreAddresses.kernel, abi: kernelAbi, functionName: 'POLICY_ROUTER', ...blockOpt }),
      observerClient.readContract({ address: coreAddresses.kernel, abi: kernelAbi, functionName: 'CORRECTIONS', ...blockOpt }),
      observerClient.readContract({ address: coreAddresses.kernel, abi: kernelAbi, functionName: 'DEPENDENCIES', ...blockOpt }),
      observerClient.readContract({ address: coreAddresses.requests, abi: requestsAbi, functionName: 'EXECUTION', ...blockOpt }),
      observerClient.readContract({ address: coreAddresses.evidence, abi: evidenceAbi, functionName: 'domainSeparator', ...blockOpt }),
      observerClient.readContract({ address: offchainAnchor, abi: offchainAnchorAbi, functionName: 'domainSeparator', ...blockOpt }),
      observerClient.readContract({
        address: coreAddresses.requests,
        abi: requestsAbi,
        functionName: 'commitmentFor',
        args: [
          appId,
          executorAddress,
          keccak256(toHex('ava.response.execute.v1')),
          keccak256(toHex(`ava.params.${domainTag}.v1`)),
          keccak256(toHex(`ava.burden.${domainTag}.v1`)),
          1_900_000_000n,
        ],
        ...blockOpt,
      }),
    ]);

  const namedContracts = {
    AVAApplicationRegistry: coreAddresses.applications,
    AVAIdentityRegistry: coreAddresses.identities,
    AVAAuthorityMatrix: coreAddresses.authority,
    AVACoreRulePackageRegistry: coreAddresses.packages,
    AVADisclosurePolicyRegistry: coreAddresses.disclosure,
    AVAEvidenceRegistry: coreAddresses.evidence,
    AVAWorkflowPolicyRouter: router,
    AVAGovernanceKernel: coreAddresses.kernel,
    AVACorrectionRegistry: corrections,
    AVARecognitionDependencies: dependencies,
    AVARequestAllocation: coreAddresses.requests,
    AVAExecutionLifecycle: execution,
    AVAChallengeExtension: coreAddresses.challenges,
    AVAOffchainAnchorExtension: offchainAnchor,
  };
  return {
    namedContracts,
    domains: { evidenceDomainSeparator, offchainAnchorDomainSeparator, requestCommitment },
  };
}

/**
 * Compares deployed contract addresses, runtime sizes, extcodehashes, and chain-bound domains
 * across two trust tiers.
 */
export function compareCrossTierRuntime(primaryRuntime, mirrorRuntime, primaryDomains, mirrorDomains) {
  const names = Object.keys(primaryRuntime);
  assert.ok(names.length > 0, 'Expected non-empty runtime contract map');
  assert.deepEqual([...names].sort(), Object.keys(mirrorRuntime).sort(), 'Deployed contract sets differ between tiers');

  let maxRuntimeBytes = 0;
  let maxContract = '';
  for (const name of names) {
    const a = primaryRuntime[name];
    const b = mirrorRuntime[name];
    assert.equal(a.address.toLowerCase(), b.address.toLowerCase(), `Address mismatch for ${name}: ${a.address} vs ${b.address}`);
    assert.equal(a.sizeBytes, b.sizeBytes, `Runtime size mismatch for ${name}: ${a.sizeBytes} vs ${b.sizeBytes}`);
    assert.equal(a.extcodehash.toLowerCase(), b.extcodehash.toLowerCase(), `Runtime extcodehash mismatch for ${name}`);
    if (a.sizeBytes > maxRuntimeBytes) {
      maxRuntimeBytes = a.sizeBytes;
      maxContract = name;
    }
  }

  assert.notEqual(
    primaryDomains.evidenceDomainSeparator.toLowerCase(),
    mirrorDomains.evidenceDomainSeparator.toLowerCase(),
    'AVAEvidenceRegistry.domainSeparator() must differ across chainIds',
  );
  assert.notEqual(
    primaryDomains.offchainAnchorDomainSeparator.toLowerCase(),
    mirrorDomains.offchainAnchorDomainSeparator.toLowerCase(),
    'AVAOffchainAnchorExtension.domainSeparator() must differ across chainIds',
  );
  assert.notEqual(
    primaryDomains.requestCommitment.toLowerCase(),
    mirrorDomains.requestCommitment.toLowerCase(),
    'AVARequestAllocation.commitmentFor() must differ across chainIds',
  );

  return {
    contractsCompared: names.length,
    identicalAddresses: true,
    identicalRuntimeCodeHashes: true,
    maxRuntimeSize: {
      contract: maxContract,
      bytes: maxRuntimeBytes,
      eip170Limit: EIP_170_LIMIT,
      headroomBytes: EIP_170_LIMIT - maxRuntimeBytes,
    },
    crossChainDomainSeparation: {
      evidenceDomainDiffers: true,
      offchainAnchorDomainDiffers: true,
      requestCommitmentDiffers: true,
    },
  };
}

/**
 * Loads a Foundry broadcast JSON written by `forge script --sig "<fnName>(...)" --broadcast`.
 */
export async function loadFoundryBroadcastJson(broadcastDir, fnName = 'run') {
  const broadcastPath = resolve(broadcastDir, `${fnName}-latest.json`);
  const raw = await readFile(broadcastPath, 'utf8');
  return JSON.parse(raw);
}

/**
 * Selects the highest-block receipt from a Foundry broadcast and rejects conflicting block hashes at that block.
 */
export function selectLastBroadcastReceipt(receipts, label = 'broadcast') {
  assert.ok(Array.isArray(receipts) && receipts.length > 0, `Empty ${label} receipts`);
  let maxBlock = null;
  let maxBlockHash;
  for (const r of receipts) {
    const num = BigInt(r.blockNumber);
    if (maxBlock === null || num > maxBlock) {
      maxBlock = num;
      maxBlockHash = r.blockHash;
    } else if (num === maxBlock && maxBlockHash && r.blockHash) {
      assert.equal(
        r.blockHash.toLowerCase(),
        maxBlockHash.toLowerCase(),
        `${label}: conflicting broadcast block hashes at block ${num}`,
      );
    } else if (num === maxBlock && !maxBlockHash && r.blockHash) {
      maxBlockHash = r.blockHash;
    }
  }
  return { blockNumber: maxBlock, blockHash: maxBlockHash };
}

function allArtifactRefsExist(refs, outDir, buildInfoDir = resolve(outDir, 'build-info')) {
  for (const p of refs.artifactPaths) {
    const absArtifact = resolve(outDir, p);
    if (isAbsolute(p) || !isPathWithin(outDir, absArtifact) || !existsSync(absArtifact)) {
      return false;
    }
  }
  for (const bid of refs.buildIds) {
    const absBuildInfo = resolve(buildInfoDir, `${bid}.json`);
    if (!isPathWithin(buildInfoDir, absBuildInfo) || !existsSync(absBuildInfo)) {
      return false;
    }
  }
  return true;
}

function collectArtifactCopyPairs(refs, srcOutDir, dstOutDir) {
  const copyPairs = [];
  for (const relPath of refs.artifactPaths) {
    if (isAbsolute(relPath)) throw new Error(`Absolute artifact path: ${relPath}`);
    const src = resolve(srcOutDir, relPath);
    const dst = resolve(dstOutDir, relPath);
    if (!isPathWithin(srcOutDir, src) || !isPathWithin(dstOutDir, dst) || !existsSync(src)) {
      throw new Error(`Missing or unsafe artifact path: ${relPath}`);
    }
    copyPairs.push([src, dst]);
  }
  const srcBuildInfoDir = resolve(srcOutDir, 'build-info');
  const dstBuildInfoDir = resolve(dstOutDir, 'build-info');
  for (const bid of refs.buildIds) {
    const src = resolve(srcBuildInfoDir, `${bid}.json`);
    const dst = resolve(dstBuildInfoDir, `${bid}.json`);
    if (!isPathWithin(srcBuildInfoDir, src) || !isPathWithin(dstBuildInfoDir, dst) || !existsSync(src)) {
      throw new Error(`Missing or unsafe build-info path: ${bid}`);
    }
    copyPairs.push([src, dst]);
  }
  return copyPairs;
}

function pruneMissingTestCacheEntries(parsed, resolvedOut) {
  let { files, builds } = parsed;
  if (!files || typeof files !== 'object' || Array.isArray(files)) {
    return { files, builds };
  }
  try {
    const buildInfoDir = resolve(resolvedOut, 'build-info');
    const retainedFiles = {};
    const retainedBuildIds = new Set();
    for (const [relPath, entry] of Object.entries(files)) {
      const refs = collectArtifactRefs({ [relPath]: entry });
      if (relPath.startsWith('test/') && !allArtifactRefsExist(refs, resolvedOut, buildInfoDir)) {
        continue;
      }
      retainedFiles[relPath] = entry;
      for (const bid of refs.buildIds) retainedBuildIds.add(bid);
    }
    files = retainedFiles;
    if (Array.isArray(builds)) {
      builds = builds.filter(bid => retainedBuildIds.has(bid));
    }
  } catch {
    // Match prepareTierForgeOut's fallback: leave non-conforming cache entries unpruned.
  }
  return { files, builds };
}

/**
 * Stages an isolated Foundry cache directory under `stageDir`, rewriting paths when `forgeOutDir` is provided
 * and pruning `test/` cache entries whose artifacts were intentionally omitted from `forgeOutDir`.
 */
export async function prepareTierForgeCache(repoRoot, stageDir, { forgeOutDir = null } = {}) {
  const cacheDir = resolve(stageDir, 'forge-cache');
  await mkdir(cacheDir, { recursive: true, mode: 0o755 });
  const sharedCacheFile = resolve(repoRoot, '.build/cache/solidity-files-cache.json');
  if (existsSync(sharedCacheFile)) {
    const destCacheFile = resolve(cacheDir, 'solidity-files-cache.json');
    if (forgeOutDir) {
      let resolvedRoot = resolve(repoRoot);
      let resolvedOut = resolve(resolvedRoot, forgeOutDir);
      const outExists = existsSync(resolvedOut);
      if (outExists) {
        resolvedRoot = await realpath(resolvedRoot);
        resolvedOut = await realpath(resolvedOut);
      }
      const inRepo = isPathWithin(resolvedRoot, resolvedOut);
      const artifacts = inRepo
        ? (relative(resolvedRoot, resolvedOut).split(sep).join('/') || '.')
        : resolvedOut;
      const buildInfos = inRepo
        ? (artifacts === '.' ? 'build-info' : `${artifacts}/build-info`)
        : resolve(resolvedOut, 'build-info');
      const parsed = JSON.parse(await readFile(sharedCacheFile, 'utf8'));
      const { files, builds } = outExists
        ? pruneMissingTestCacheEntries(parsed, resolvedOut)
        : { files: parsed.files, builds: parsed.builds };
      const updated = {
        ...parsed,
        ...(files !== undefined ? { files } : {}),
        ...(builds !== undefined ? { builds } : {}),
        paths: {
          ...parsed.paths,
          artifacts,
          build_infos: buildInfos,
        },
      };
      await writeFile(destCacheFile, `${JSON.stringify(updated)}\n`);
    } else {
      await copyFile(sharedCacheFile, destCacheFile);
    }
  }
  return cacheDir;
}

/**
 * Stages an isolated Foundry `--out` directory under `stageDir`, copying non-test artifacts when cached.
 */
export async function prepareTierForgeOut(repoRoot, stageDir) {
  const outDir = resolve(stageDir, 'forge-out');
  await mkdir(outDir, { recursive: true, mode: 0o755 });
  const canonicalOutDir = await realpath(outDir);
  const sharedOutDir = resolve(repoRoot, '.build/out');
  if (!existsSync(sharedOutDir)) return canonicalOutDir;

  const sharedCacheFile = resolve(repoRoot, '.build/cache/solidity-files-cache.json');
  if (existsSync(sharedCacheFile)) {
    let scoped = null;
    try {
      const parsed = JSON.parse(await readFile(sharedCacheFile, 'utf8'));
      const nonTest = {};
      for (const [relPath, entry] of Object.entries(parsed?.files ?? {})) {
        if (!relPath.startsWith('test/')) nonTest[relPath] = entry;
      }
      if (Object.keys(nonTest).length > 0) {
        const copyPairs = collectArtifactCopyPairs(collectArtifactRefs(nonTest), sharedOutDir, canonicalOutDir);
        if (copyPairs.length > 0) scoped = copyPairs;
      }
    } catch {
      scoped = null;
    }
    if (scoped) {
      const dirs = [...new Set(scoped.map(([, dst]) => dirname(dst)))];
      await Promise.all(dirs.map(d => mkdir(d, { recursive: true, mode: 0o755 })));
      const COPY_BATCH = 16;
      for (let i = 0; i < scoped.length; i += COPY_BATCH) {
        const batchResults = await Promise.allSettled(
          scoped.slice(i, i + COPY_BATCH).map(([src, dst]) => copyFile(src, dst, constants.COPYFILE_FICLONE)),
        );
        const failed = batchResults.find(r => r.status === 'rejected');
        if (failed) throw failed.reason;
      }
      return canonicalOutDir;
    }
  }

  await cp(sharedOutDir, canonicalOutDir, { recursive: true });
  return canonicalOutDir;
}

const DEFAULT_CORE_CAPS = [
  'attribution', 'verification', 'transition-rule', 'evidence-policy',
  'disclosure-policy', 'challenge-policy', 'authority-policy', 'standing',
  'consequence', 'evidence-lifecycle',
];

const DEFAULT_EXT_CAPS = [
  'standing-computation', 'standing-credential', 'reward',
  'administrative-priority', 'penalty', 'restoration', 'value-execution',
];

/**
 * Builds the canonical 19-capability module binding array matching `script/AVADefaultBindings.sol`.
 */
export function buildDefaultModuleBindings(applicationModule, defaultCorePolicy, defaultExtensionPolicy) {
  const hashCap = slug => keccak256(stringToHex(`ava.capability.${slug}.v1`));
  return [
    { capabilityKey: hashCap('application'), module: applicationModule },
    ...DEFAULT_CORE_CAPS.map(slug => ({ capabilityKey: hashCap(slug), module: defaultCorePolicy })),
    { capabilityKey: hashCap('allocation'), module: defaultCorePolicy },
    ...DEFAULT_EXT_CAPS.map(slug => ({ capabilityKey: hashCap(slug), module: defaultExtensionPolicy })),
  ];
}

/**
 * Verifies that `AVAApplicationRegistry.requireApplicationAdmin(executorAddress, appId)`
 * reverts on-chain with the exact `NotAdmin(executorAddress)` custom error.
 * Fails closed on transport/RPC errors, malformed responses, empty reverts, or other reverts.
 */
export async function assertRejectedNotAdmin(
  client,
  applicationsAddress,
  executorAddress,
  appId,
  { blockHash, requireCanonical, label = '' } = {},
) {
  const prefix = label ? `${label}: ` : '';
  const blockParams = blockHash !== undefined
    ? { blockHash, ...(requireCanonical !== undefined ? { requireCanonical } : {}) }
    : {};
  let caught = null;
  try {
    await client.readContract({
      address: applicationsAddress,
      abi: applicationsAbi,
      functionName: 'requireApplicationAdmin',
      args: [executorAddress, appId],
      ...blockParams,
    });
  } catch (err) {
    caught = err;
  }
  assert.ok(caught, `${prefix}operational executor unexpectedly passed requireApplicationAdmin`);

  const rejection = readRejection(caught);
  const reverted = caught instanceof BaseError
    ? caught.walk(item => item instanceof ContractFunctionRevertedError)
    : null;
  const data = reverted instanceof ContractFunctionRevertedError ? reverted.data : undefined;
  const decodedCaller = Array.isArray(data?.args) && data.args.length === 1 && typeof data.args[0] === 'string'
    ? data.args[0]
    : null;
  const nonRevertRpcError = caught instanceof BaseError
    ? caught.walk(
        item => Boolean(
          item && typeof item === 'object' && (
            ('code' in item && typeof item.code === 'number' && item.code !== 3 && item.code !== -32000)
            || ('status' in item && typeof item.status === 'number' && (item.status < 200 || item.status >= 300))
          ),
        ),
      )
    : null;

  if (
    nonRevertRpcError
    || rejection?.errorName !== 'NotAdmin'
    || data?.errorName !== 'NotAdmin'
    || !decodedCaller
    || decodedCaller.toLowerCase() !== executorAddress.toLowerCase()
  ) {
    const httpStatus = typeof nonRevertRpcError?.status === 'number'
      && (nonRevertRpcError.status < 200 || nonRevertRpcError.status >= 300)
      ? nonRevertRpcError.status
      : null;
    const detail = caught instanceof Error ? caught.message : String(caught);
    throw new Error(
      `${prefix}expected NotAdmin(${executorAddress}) revert from requireApplicationAdmin, `
      + `got ${httpStatus !== null ? `HTTP ${httpStatus} ` : ''}${data?.errorName ?? rejection?.reason ?? 'non-revert error'}`
      + `${decodedCaller ? `(${decodedCaller})` : ''}: ${detail}`,
      { cause: caught },
    );
  }
}

/**
 * Installs a synthetic verification application using separated root/app/executor roles,
 * waits for the independent observer to sync, runs `verifyInstallation` requiring
 * `ready === true`, and confirms the operational executor is rejected as application admin.
 */
export async function runSyntheticAppSetupAndVerifyInstallation({
  label,
  tag,
  appId,
  workflowKey,
  coreAddresses,
  extensions,
  defaultCorePolicy,
  defaultExtPolicy,
  appModArtifact,
  rootWallet,
  appAdminWallet,
  rootAdminAddress,
  appAdminAddress,
  executorAddress,
  observerClient,
  deployTx,
  writeTx,
  confirmations = 1,
  beforeObserverWait = null,
  pollMs = 500,
  signal,
}) {
  const pkgRole = idHash('ava.role.package-registrar.v1');
  const pkgSubjectId = idHash('ava.subject.package-registrar.v1');
  const executorRole = idHash('ava.role.operational-executor.v1');
  const executorSubjectId = idHash('ava.subject.accountable-principal-executor.v1');
  const registerPkgAction = idHash('ava.core.register-rule-package.v1');
  const registerDiscAction = idHash('ava.core.register-disclosure-policy.v1');
  const allowedAction = idHash('ava.action.execute-bounded-task.v1');
  const forbiddenAction = idHash('ava.action.admin-governance.v1');

  const appModReceipt = await deployTx(appAdminWallet, appModArtifact, [appId]);
  const appModule = appModReceipt.contractAddress;

  await writeTx(rootWallet, {
    address: coreAddresses.applications,
    abi: applicationsAbi,
    functionName: 'registerApplication',
    args: [appId, idHash(`ava.${tag}.identity.v1`), idHash(`ava.${tag}.root-authority.v1`), appAdminAddress, `urn:ava:${tag}:app`],
  });
  await writeTx(appAdminWallet, {
    address: coreAddresses.identities,
    abi: identitiesAbi,
    functionName: 'assignSubject',
    args: [appAdminAddress, appId, pkgRole, pkgSubjectId, `urn:ava:${tag}:pkg-registrar`],
  });
  await writeTx(appAdminWallet, {
    address: coreAddresses.identities,
    abi: identitiesAbi,
    functionName: 'assignSubject',
    args: [executorAddress, appId, executorRole, executorSubjectId, `urn:ava:${tag}:officer-1`],
  });
  await writeTx(appAdminWallet, {
    address: coreAddresses.authority,
    abi: authorityAbi,
    functionName: 'setPermissions',
    args: [
      appId,
      [
        { roleKey: pkgRole, actionKey: registerPkgAction, allowed: true },
        { roleKey: pkgRole, actionKey: registerDiscAction, allowed: true },
        { roleKey: executorRole, actionKey: allowedAction, allowed: true },
      ],
    ],
  });

  const moduleBindings = buildDefaultModuleBindings(appModule, defaultCorePolicy, defaultExtPolicy);
  await writeTx(appAdminWallet, {
    address: coreAddresses.packages,
    abi: packagesAbi,
    functionName: 'registerRulePackage',
    args: [
      {
        appId,
        workflowKey,
        roleKey: pkgRole,
        authorityId: pkgSubjectId,
        version: 1n,
        compatibilityKey: idHash(`ava.compat.${tag}.v1`),
        uri: `urn:ava:${tag}:pkg:1`,
      },
      moduleBindings,
    ],
  });

  const correctionsAddress = await observerClient.readContract({
    address: coreAddresses.kernel,
    abi: kernelAbi,
    functionName: 'CORRECTIONS',
  });
  await writeTx(appAdminWallet, {
    address: correctionsAddress,
    abi: correctionsAbi,
    functionName: 'bindRequestOrigin',
    args: [appId, coreAddresses.requests],
  });
  const lastReceipt = await writeTx(appAdminWallet, {
    address: coreAddresses.disclosure,
    abi: disclosureAbi,
    functionName: 'registerPolicy',
    args: [appId, pkgRole, pkgSubjectId, idHash(`ava.${tag}.disc-key.v1`), 'VerificationDisclosure', `urn:ava:${tag}:disclosure:1`],
  });

  if (beforeObserverWait) {
    await beforeObserverWait(lastReceipt);
  }
  const installationConfirmations = await waitForObserverConfirmations(observerClient, lastReceipt.blockNumber, {
    expectedBlockHash: lastReceipt.blockHash,
    confirmations,
    timeoutMs: 240_000,
    pollMs,
    signal,
  });
  const readPoint = installationConfirmations.targetBlockHash
    ? { blockHash: installationConfirmations.targetBlockHash, requireCanonical: true }
    : installationConfirmations.targetBlockNumber;

  const { activePackageId, readiness, snapshot } = await withCanonicalSnapshot(
    observerClient,
    async snap => {
      const blockParams = { blockHash: snap.blockHash, requireCanonical: true };
      const pkgId = await observerClient.readContract({
        address: coreAddresses.packages,
        abi: packagesAbi,
        functionName: 'getActivePackageId',
        args: [appId, workflowKey],
        ...blockParams,
      });
      assert.ok(pkgId >= 1n, `${label}: expected activePackageId >= 1`);

      const result = await verifyInstallation(extensions, observerClient, {
        appId,
        workflowKey,
        activePackageId: pkgId,
        modules: moduleBindings,
        administration: {
          root: rootAdminAddress,
          application: appAdminAddress,
          pendingRoot: zeroAddress,
          pendingApplication: zeroAddress,
        },
        requiredSubjects: [
          {
            account: appAdminAddress,
            roleKey: pkgRole,
            subjectId: pkgSubjectId,
            actionKeys: [registerPkgAction, registerDiscAction],
          },
          {
            account: executorAddress,
            roleKey: executorRole,
            subjectId: executorSubjectId,
            actionKeys: [allowedAction],
          },
        ],
        forbiddenPermissions: [
          { account: executorAddress, roleKey: executorRole, actionKey: forbiddenAction },
        ],
        correctionOrigins: [coreAddresses.requests],
      }, snap.point);
      assert.equal(result.ready, true, `${label}: verifyInstallation failed: ${JSON.stringify(result.findings)}`);
      assert.deepEqual(result.findings, []);
      if (typeof result.point === 'object') {
        assert.equal(
          result.point.blockHash.toLowerCase(),
          snap.blockHash.toLowerCase(),
          `${label}: verifyInstallation read point drifted from canonical installation snapshot`,
        );
      }

      await assertRejectedNotAdmin(observerClient, coreAddresses.applications, executorAddress, appId, {
        ...blockParams,
        label,
      });

      return { activePackageId: pkgId, readiness: result, snapshot: snap };
    },
    readPoint,
  );
  if (installationConfirmations.targetBlockHash) {
    assert.equal(
      snapshot.blockHash.toLowerCase(),
      installationConfirmations.targetBlockHash.toLowerCase(),
      `${label}: canonical snapshot block hash drifted from confirmed installation block`,
    );
  }

  return {
    ready: readiness.ready,
    activePackageId: activePackageId.toString(),
    findingsCount: readiness.findings.length,
    requiredConfirmations: confirmations,
    observedConfirmations: installationConfirmations.observedConfirmations,
    verifiedBlockNumber: Number(snapshot.blockNumber),
    verifiedBlockHash: snapshot.blockHash,
    headBlockNumber: Number(installationConfirmations.headBlockNumber),
    confirmationWaitMs: installationConfirmations.waitMs,
    canonicalBlockHash: typeof readiness.point === 'object' ? readiness.point.blockHash : snapshot.blockHash,
  };
}
