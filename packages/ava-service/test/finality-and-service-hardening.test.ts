import assert from 'node:assert/strict';
import { createConnection, type AddressInfo } from 'node:net';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeFunctionData, encodeFunctionResult, keccak256, parseAbi, TransactionReceiptNotFoundError, zeroHash, type Abi, type Address, type Hex, type PublicClient } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { AvaSdk, avaAbis, correctionsAbi, executionAbi, type CoreAddresses } from '@ava-protocol/sdk';
import { AvaQuery } from '../src/query.ts';
import { resolveChainPolicy } from '../src/chain-policy.ts';
import { buildAvaService } from '../src/server.ts';

const SAMPLE_ABI = parseAbi(['event Ping(uint256 indexed id)']);
const SAMPLE_ADDRESS = '0x0000000000000000000000000000000000000099' as Address;
const ZERO_BLOOM = `0x${'00'.repeat(256)}` as Hex;

function fakeBlock(number: bigint) {
  const hash = `0x${number.toString(16).padStart(64, '0')}` as Hex;
  const parentHash = `0x${(number > 0n ? number - 1n : 0n).toString(16).padStart(64, '0')}` as Hex;
  return { number, hash, parentHash, logsBloom: ZERO_BLOOM, timestamp: 1_700_000_000n + number };
}

test('resolveChainPolicy validates finalityTag and defaults to latest', () => {
  assert.equal(resolveChainPolicy().finalityTag, 'latest');
  assert.equal(
    resolveChainPolicy({ chainId: 84532, expectedGenesisHash: `0x${'ab'.repeat(32)}`, finalityTag: 'finalized' }).finalityTag,
    'finalized',
  );
  assert.throws(
    () => resolveChainPolicy({ chainId: 31337, finalityTag: 'pending' as never }),
    /finalityTag must be latest, safe, or finalized/,
  );
});

test('AvaQuery configures WAL/synchronous/user_version pragmas, creates source+event index, and bounds sync by finalityTag', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-finality-'));
  const databasePath = join(dir, 'query.sqlite');
  let finalityBlockNum: bigint | null = 4n;
  const client = {
    getChainId: async () => 31337,
    getBlockNumber: async () => 10n,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
      if (args.blockTag === 'finalized') {
        if (finalityBlockNum === null) return { number: null, hash: null };
        return fakeBlock(finalityBlockNum);
      }
      return fakeBlock(args.blockNumber ?? 10n);
    },
    getLogs: async () => [],
  } as unknown as PublicClient;

  const query = new AvaQuery({
    client,
    databasePath,
    sources: { sample: { address: SAMPLE_ADDRESS, abi: SAMPLE_ABI } },
    confirmations: 2, // depthTarget = 10 - 1 = 9, but finalized = 4 -> target must cap at 4!
    finalityTag: 'finalized',
  });
  try {
    const health = await query.sync();
    assert.equal(health.status, 'synced');
    assert.equal(health.headBlock, '10');
    assert.equal(health.confirmationTarget, '4');
    assert.equal(health.indexedBlock, '4');

    // Verify SQLite pragmas and composite index exist on disk.
    const inspectDb = new DatabaseSync(databasePath);
    try {
      const journal = inspectDb.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
      const userVersion = inspectDb.prepare('PRAGMA user_version').get() as { user_version: number };
      const idx = inspectDb.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'q_events_source_event_order'",
      ).get() as { name?: string } | undefined;
      assert.equal(journal.journal_mode.toLowerCase(), 'wal');
      assert.equal(userVersion.user_version, 1);
      assert.equal(idx?.name, 'q_events_source_event_order');
    } finally {
      inspectDb.close();
    }

    // Sync fails if the RPC cannot supply the finalized block.
    finalityBlockNum = null;
    await assert.rejects(() => query.sync(), /finalized finality block unavailable/);
  } finally {
    query.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('buildAvaService supports opt-in cached readFreshness, requireAuthOnReads, /metrics, and onError', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-finality-srv-'));
  const databasePath = join(dir, 'service.sqlite');
  const token = 'finality-service-bearer-token-32-chars-min';
  const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) =>
    [name, `0x${(i + 1).toString(16).padStart(40, '0')}`])) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const abiByAddr = new Map<string, Abi>(Object.entries(avaAbis).map(([n, a]) =>
    [addresses[n as keyof CoreAddresses].toLowerCase(), a]));
  abiByAddr.set(correctionAddr, correctionsAbi);
  abiByAddr.set(executionAddr, executionAbi);

  let blockNumberCalls = 0;
  let failNextSync = false;
  const client = {
    getChainId: async () => 31337,
    getCode: async () => '0x6000',
    getBlockNumber: async () => {
      blockNumberCalls += 1;
      if (failNextSync) throw new Error('SYNTHETIC_RPC_DOWN');
      return 1n;
    },
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
      const num = args.blockNumber ?? 1n;
      return {
        number: num,
        hash: num === 0n ? zeroHash : (`0x${'11'.repeat(32)}` as Hex),
        parentHash: zeroHash,
        logsBloom: ZERO_BLOOM,
        timestamp: 1_700_000_000n + num,
      };
    },
    getLogs: async () => [],
    readContract: async (args: { functionName: string }) => links[args.functionName],
    request: async (args: { method: string; params?: unknown[] }) => {
      if (args.method === 'eth_call') {
        const tx = (args.params?.[0] ?? {}) as { to?: string; data?: Hex };
        const abi = abiByAddr.get((tx.to ?? '').toLowerCase());
        if (abi && tx.data) {
          const { functionName } = decodeFunctionData({ abi, data: tx.data });
          const target = links[functionName];
          if (target) return encodeFunctionResult({ abi, functionName, result: target });
        }
      }
      throw new Error(`Unexpected request ${args.method}`);
    },
  } as unknown as PublicClient;

  const observedErrors: { method: string; url: string }[] = [];
  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses }),
    databasePath,
    token,
    readFreshness: 'cached',
    requireAuthOnReads: true,
    enableMetricsEndpoint: true,
    onError: (_err, ctx) => observedErrors.push(ctx),
  });
  try {
    const assertSecurityHeaders = (headers: Record<string, unknown>, label: string) => {
      assert.equal(headers['cache-control'], 'no-store', `${label}: cache-control`);
      assert.equal(headers['x-content-type-options'], 'nosniff', `${label}: x-content-type-options`);
      assert.equal(headers['cross-origin-resource-policy'], 'same-origin', `${label}: cross-origin-resource-policy`);
    };

    // Check that keepAliveTimeout is shorter than headersTimeout, headersTimeout is at most requestTimeout,
    // and connectionsCheckingInterval is initialized low enough to enforce headersTimeout on schedule.
    assert.equal(service.app.server.keepAliveTimeout, 5_000);
    assert.equal(service.app.server.headersTimeout, 10_000);
    assert.equal(service.app.server.requestTimeout, 30_000);
    const { connectionsCheckingInterval } = service.app.server as { connectionsCheckingInterval?: number };
    assert.equal(connectionsCheckingInterval, 5_000);
    assert.ok(connectionsCheckingInterval <= service.app.server.headersTimeout);
    assert.ok(service.app.server.keepAliveTimeout < service.app.server.headersTimeout);
    assert.ok(service.app.server.headersTimeout <= service.app.server.requestTimeout);

    // Health and Prometheus metrics are readable without a token.
    const healthRes = await service.app.inject({ method: 'GET', url: '/health', headers: { host: '127.0.0.1' } });
    assert.equal(healthRes.statusCode, 200);
    assertSecurityHeaders(healthRes.headers, 'GET /health');
    const metricsRes = await service.app.inject({ method: 'GET', url: '/metrics', headers: { host: '127.0.0.1' } });
    assert.equal(metricsRes.statusCode, 200);
    assertSecurityHeaders(metricsRes.headers, 'GET /metrics');
    assert.match(metricsRes.body, /ava_service_synced 1/);
    assert.match(metricsRes.body, /ava_service_indexed_block 1/);

    // With read authentication enabled, GET /v1/events rejects unauthenticated requests and includes security headers.
    // The same applies to a percent-encoded request path.
    for (const bypassUrl of ['/v1/events', '/%761/events', '/v%31/events']) {
      const unauth = await service.app.inject({ method: 'GET', url: bypassUrl, headers: { host: '127.0.0.1' } });
      assert.equal(unauth.statusCode, 401, bypassUrl);
      assert.deepEqual(unauth.json(), { error: 'bearer_token_required' });
      assertSecurityHeaders(unauth.headers, `401 GET ${bypassUrl}`);
    }

    // Check security headers on host rejection, missing authentication, and authenticated missing routes.
    const badHost = await service.app.inject({ method: 'GET', url: '/health', headers: { host: 'evil.example' } });
    assert.equal(badHost.statusCode, 403);
    assertSecurityHeaders(badHost.headers, '403 bad host');
    const unauthNotFound = await service.app.inject({ method: 'GET', url: '/does-not-exist', headers: { host: '127.0.0.1' } });
    assert.equal(unauthNotFound.statusCode, 401);
    assert.deepEqual(unauthNotFound.json(), { error: 'bearer_token_required' });
    assertSecurityHeaders(unauthNotFound.headers, '401 unknown route');
    const notFound = await service.app.inject({
      method: 'GET',
      url: '/does-not-exist',
      headers: { host: '127.0.0.1', authorization: `Bearer ${token}` },
    });
    assert.equal(notFound.statusCode, 404);
    assertSecurityHeaders(notFound.headers, '404 unknown route');

    // Authenticated GET /v1/events (including percent-encoded variants) in 'cached' mode
    // returns 200 without an extra eth_blockNumber request.
    const callsBefore = blockNumberCalls;
    for (const validUrl of ['/v1/events', '/%761/events', '/v%31/events']) {
      const authEvents = await service.app.inject({
        method: 'GET',
        url: validUrl,
        headers: { host: '127.0.0.1', authorization: `Bearer ${token}` },
      });
      assert.equal(authEvents.statusCode, 200, validUrl);
      assertSecurityHeaders(authEvents.headers, `200 GET ${validUrl}`);
    }
    assert.equal(blockNumberCalls, callsBefore);

    // Read authentication also applies to absolute-form HTTP request targets.
    // Production timeout defaults were verified above; shorten headersTimeout and
    // connectionsCheckingInterval before listen() so the live partial-header 408 check
    // proves enforcement well before the 30s requestTimeout without waiting 10-15s.
    service.app.server.headersTimeout = 400;
    (service.app.server as { connectionsCheckingInterval?: number }).connectionsCheckingInterval = 50;
    await service.app.listen({ host: '127.0.0.1', port: 0 });
    const { port } = service.app.server.address() as AddressInfo;
    const rawHttp = (requestText: string) => new Promise<{ statusLine: string; body: string }>((resolve, reject) => {
      const socket = createConnection({ host: '127.0.0.1', port });
      const chunks: Buffer[] = [];
      socket.once('error', reject);
      socket.on('data', chunk => chunks.push(chunk as Buffer));
      socket.once('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        const sep = raw.indexOf('\r\n\r\n');
        const head = sep === -1 ? raw : raw.slice(0, sep);
        const body = sep === -1 ? '' : raw.slice(sep + 4);
        resolve({ statusLine: head.split('\r\n', 1)[0] ?? '', body });
      });
      socket.write(requestText);
    });
    const absUnauth = await rawHttp(
      `GET http://127.0.0.1:${port}/v1/events HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(absUnauth.statusLine, /^HTTP\/1\.1 401 /);
    assert.deepEqual(JSON.parse(absUnauth.body), { error: 'bearer_token_required' });
    const absAuth = await rawHttp(
      `GET http://127.0.0.1:${port}/v1/events HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(absAuth.statusLine, /^HTTP\/1\.1 200 /);
    const absHealth = await rawHttp(
      `GET http://127.0.0.1:${port}/health HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(absHealth.statusLine, /^HTTP\/1\.1 200 /);

    // A stalled partial-header request must hit headersTimeout well before the 30s requestTimeout.
    const startedAt = Date.now();
    const slowlorisResult = await new Promise<{ elapsedMs: number; head: string }>((resolve, reject) => {
      const socket = createConnection({ host: '127.0.0.1', port });
      const chunks: Buffer[] = [];
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error('partial-header connection stayed open past 5s (headersTimeout not enforced)'));
      }, 5_000);
      socket.once('error', err => {
        clearTimeout(timer);
        reject(err);
      });
      socket.on('data', chunk => chunks.push(chunk as Buffer));
      socket.once('close', () => {
        clearTimeout(timer);
        resolve({ elapsedMs: Date.now() - startedAt, head: Buffer.concat(chunks).toString('utf8') });
      });
      socket.write('GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n');
    });
    assert.ok(slowlorisResult.elapsedMs < 5_000, `expected timeout < 5s, got ${slowlorisResult.elapsedMs}ms`);
    assert.match(slowlorisResult.head, /^HTTP\/1\.1 408 /);

    // Unexpected RPC errors reach the observer while the HTTP response stays generic.
    failNextSync = true;
    const syncFail = await service.app.inject({
      method: 'POST',
      url: '/v1/sync',
      headers: { host: '127.0.0.1', authorization: `Bearer ${token}` },
    });
    assert.equal(syncFail.statusCode, 503);
    assertSecurityHeaders(syncFail.headers, '503 POST /v1/sync');
    assert.doesNotMatch(syncFail.body, /SYNTHETIC_RPC_DOWN/);
    assert.deepEqual(observedErrors, [{ method: 'POST', url: '/v1/sync' }]);
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('buildAvaService rejects an EIP-7702 delegated EOA as standalone offchainAnchorAddress', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-anchor-7702-'));
  const databasePath = join(dir, 'service.sqlite');
  const token = 'finality-service-bearer-token-32-chars-min';
  const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) =>
    [name, `0x${(i + 1).toString(16).padStart(40, '0')}`])) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const anchorAddr = '0x000000000000000000000000000000000000000c' as Address;
  const delegationCode = `0xef0100${'11'.repeat(20)}` as Hex;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const abiByAddr = new Map<string, Abi>(Object.entries(avaAbis).map(([n, a]) =>
    [addresses[n as keyof CoreAddresses].toLowerCase(), a]));
  abiByAddr.set(correctionAddr, correctionsAbi);
  abiByAddr.set(executionAddr, executionAbi);

  let anchorKernelReads = 0;
  const client = {
    getChainId: async () => 31337,
    getCode: async (args: { address: Address }) =>
      args.address.toLowerCase() === anchorAddr.toLowerCase() ? delegationCode : '0x6000',
    getBlockNumber: async () => 1n,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
      const num = args.blockNumber ?? 1n;
      return {
        number: num,
        hash: num === 0n ? zeroHash : (`0x${'11'.repeat(32)}` as Hex),
        parentHash: zeroHash,
        logsBloom: ZERO_BLOOM,
        timestamp: 1_700_000_000n + num,
      };
    },
    getLogs: async () => [],
    readContract: async (args: { address?: Address; functionName: string }) => {
      if (args.address?.toLowerCase() === anchorAddr.toLowerCase()) anchorKernelReads += 1;
      return links[args.functionName];
    },
    request: async (args: { method: string; params?: unknown[] }) => {
      if (args.method === 'eth_call') {
        const tx = (args.params?.[0] ?? {}) as { to?: string; data?: Hex };
        const abi = abiByAddr.get((tx.to ?? '').toLowerCase());
        if (abi && tx.data) {
          const { functionName } = decodeFunctionData({ abi, data: tx.data });
          const target = links[functionName];
          if (target) return encodeFunctionResult({ abi, functionName, result: target });
        }
      }
      throw new Error(`Unexpected request ${args.method}`);
    },
  } as unknown as PublicClient;

  try {
    await assert.rejects(
      () => buildAvaService({
        client,
        sdk: new AvaSdk({ chainId: 31337, addresses }),
        databasePath,
        token,
        enableOffchainReceipts: true,
        offchainAnchorAddress: anchorAddr,
      }),
      err => err instanceof Error && err.message === 'No code at offchainAnchor',
    );
    assert.equal(anchorKernelReads, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('128-char transaction keys work across submit/get/recover/replace while >128-char params and malformed URLs enforce host checks and security headers', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-param-length-'));
  const databasePath = join(dir, 'service.sqlite');
  const token = 'finality-service-bearer-token-32-chars-min';
  const signer = privateKeyToAccount(generatePrivateKey());
  const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) =>
    [name, `0x${(i + 1).toString(16).padStart(40, '0')}`])) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const abiByAddr = new Map<string, Abi>(Object.entries(avaAbis).map(([n, a]) =>
    [addresses[n as keyof CoreAddresses].toLowerCase(), a]));
  abiByAddr.set(correctionAddr, correctionsAbi);
  abiByAddr.set(executionAddr, executionAbi);

  const raw1 = await signer.signTransaction({
    type: 'eip1559',
    chainId: 31337,
    nonce: 0,
    to: addresses.applications,
    data: '0x12345678',
    gas: 100_000n,
    maxFeePerGas: 20_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  });
  const raw2 = await signer.signTransaction({
    type: 'eip1559',
    chainId: 31337,
    nonce: 0,
    to: addresses.applications,
    data: '0x12345678',
    gas: 100_000n,
    maxFeePerGas: 25_000_000_000n,
    maxPriorityFeePerGas: 2_000_000_000n,
  });
  const hash1 = keccak256(raw1);
  const hash2 = keccak256(raw2);
  const mempool = new Set<string>();

  const client = {
    getChainId: async () => 31337,
    getCode: async () => '0x6000',
    getBlockNumber: async () => 1n,
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
      const num = args.blockNumber ?? 1n;
      return {
        number: num,
        hash: num === 0n ? (`0x${'01'.repeat(32)}` as Hex) : (`0x${'11'.repeat(32)}` as Hex),
        parentHash: num === 0n ? zeroHash : (`0x${'01'.repeat(32)}` as Hex),
        logsBloom: ZERO_BLOOM,
        timestamp: 1_700_000_000n + num,
      };
    },
    getLogs: async () => [],
    readContract: async (args: { functionName: string }) => links[args.functionName],
    sendRawTransaction: async ({ serializedTransaction }: { serializedTransaction: Hex }) => {
      const txHash = keccak256(serializedTransaction);
      mempool.add(txHash.toLowerCase());
      return txHash;
    },
    getTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      throw new TransactionReceiptNotFoundError({ hash });
    },
    getTransaction: async ({ hash }: { hash: Hex }) => {
      assert.ok(mempool.has(hash.toLowerCase()), `unexpected getTransaction for ${hash}`);
      return { hash, blockHash: null, blockNumber: null };
    },
    request: async (args: { method: string; params?: unknown[] }) => {
      if (args.method === 'eth_call') {
        const tx = (args.params?.[0] ?? {}) as { to?: string; data?: Hex };
        const abi = abiByAddr.get((tx.to ?? '').toLowerCase());
        if (abi && tx.data) {
          const { functionName } = decodeFunctionData({ abi, data: tx.data });
          const target = links[functionName];
          if (target) return encodeFunctionResult({ abi, functionName, result: target });
        }
      }
      throw new Error(`Unexpected request ${args.method}`);
    },
  } as unknown as PublicClient;

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses }),
    databasePath,
    token,
    readFreshness: 'cached',
  });
  const assertSecurityHeaders = (headers: Record<string, unknown>, label: string) => {
    assert.equal(headers['cache-control'], 'no-store', `${label}: cache-control`);
    assert.equal(headers['x-content-type-options'], 'nosniff', `${label}: x-content-type-options`);
    assert.equal(headers['cross-origin-resource-policy'], 'same-origin', `${label}: cross-origin-resource-policy`);
  };

  try {
    const key128 = `tx:${'a'.repeat(125)}`;
    const key129 = `tx:${'a'.repeat(126)}`;
    assert.equal(key128.length, 128);
    assert.equal(key129.length, 129);
    const authHeaders = { host: '127.0.0.1', authorization: `Bearer ${token}` };

    const submitRes = await service.app.inject({
      method: 'POST',
      url: '/v1/transactions',
      headers: authHeaders,
      payload: { key: key128, serializedTransaction: raw1 },
    });
    assert.equal(submitRes.statusCode, 200, submitRes.body);
    assert.equal((submitRes.json() as { key: string; hash: string }).key, key128);
    assert.equal((submitRes.json() as { hash: string }).hash, hash1);

    const getRes = await service.app.inject({
      method: 'GET',
      url: `/v1/transactions/${key128}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(getRes.statusCode, 200, getRes.body);
    assert.equal((getRes.json() as { key: string; hash: string }).hash, hash1);

    // Percent-encoded 128-char key (130 wire chars via encodeURIComponent, matching AvaServiceClient) also routes cleanly.
    const encodedGetRes = await service.app.inject({
      method: 'GET',
      url: `/v1/transactions/${encodeURIComponent(key128)}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(encodedGetRes.statusCode, 200, encodedGetRes.body);
    assert.equal((encodedGetRes.json() as { key: string; hash: string }).key, key128);
    assert.equal((encodedGetRes.json() as { key: string; hash: string }).hash, hash1);

    const recoverRes = await service.app.inject({
      method: 'POST',
      url: `/v1/transactions/${key128}/recover`,
      headers: authHeaders,
      payload: { serializedTransaction: raw1 },
    });
    assert.equal(recoverRes.statusCode, 200, recoverRes.body);
    assert.equal((recoverRes.json() as { hash: string }).hash, hash1);

    const replaceRes = await service.app.inject({
      method: 'POST',
      url: `/v1/transactions/${key128}/replace`,
      headers: authHeaders,
      payload: { serializedTransaction: raw2 },
    });
    assert.equal(replaceRes.statusCode, 200, replaceRes.body);
    assert.equal((replaceRes.json() as { hash: string }).hash, hash2);

    const getAfterReplace = await service.app.inject({
      method: 'GET',
      url: `/v1/transactions/${key128}`,
      headers: { host: '127.0.0.1' },
    });
    assert.equal(getAfterReplace.statusCode, 200, getAfterReplace.body);
    assert.equal((getAfterReplace.json() as { hash: string }).hash, hash2);

    // 129-char param and malformed URL return 400 invalid_request with all 3 security headers on local host.
    for (const req of [
      { method: 'GET' as const, url: `/v1/transactions/${key129}`, headers: { host: '127.0.0.1' } },
      { method: 'POST' as const, url: `/v1/transactions/${key129}/recover`, headers: authHeaders, payload: { serializedTransaction: raw1 } },
      { method: 'POST' as const, url: `/v1/transactions/${key129}/replace`, headers: authHeaders, payload: { serializedTransaction: raw2 } },
      { method: 'GET' as const, url: '/v1/transactions/%E0%A4%A', headers: { host: '127.0.0.1' } },
    ]) {
      const res = await service.app.inject(req);
      assert.equal(res.statusCode, 400, `${req.method} ${req.url}: ${res.body}`);
      assert.deepEqual(res.json(), { error: 'invalid_request' });
      assertSecurityHeaders(res.headers, `400 ${req.method} ${req.url}`);
    }

    // Non-local Host is rejected with 403 local_host_required AND all 3 security headers even on frameworkErrors paths.
    for (const badUrl of [`/v1/transactions/${key129}`, '/v1/transactions/%E0%A4%A']) {
      const res = await service.app.inject({
        method: 'GET',
        url: badUrl,
        headers: { host: 'evil.example' },
      });
      assert.equal(res.statusCode, 403, `${badUrl}: ${res.body}`);
      assert.deepEqual(res.json(), { error: 'local_host_required' });
      assertSecurityHeaders(res.headers, `403 evil host ${badUrl}`);
    }
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('buildAvaService rejects cross-origin browser GETs and frameworkErrors via Origin and Sec-Fetch-Site without triggering sync', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-origin-guard-'));
  const databasePath = join(dir, 'service.sqlite');
  const token = 'finality-service-bearer-token-32-chars-min';
  const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) =>
    [name, `0x${(i + 1).toString(16).padStart(40, '0')}`])) as CoreAddresses;
  const correctionAddr = '0x000000000000000000000000000000000000000a' as Address;
  const executionAddr = '0x000000000000000000000000000000000000000b' as Address;
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddr,
    EXECUTION: executionAddr,
  };
  const abiByAddr = new Map<string, Abi>(Object.entries(avaAbis).map(([n, a]) =>
    [addresses[n as keyof CoreAddresses].toLowerCase(), a]));
  abiByAddr.set(correctionAddr, correctionsAbi);
  abiByAddr.set(executionAddr, executionAbi);

  let blockNumberCalls = 0;
  const client = {
    getChainId: async () => 31337,
    getCode: async () => '0x6000',
    getBlockNumber: async () => {
      blockNumberCalls += 1;
      return 1n;
    },
    getBlock: async (args: { blockNumber?: bigint; blockTag?: string }) => {
      const num = args.blockNumber ?? 1n;
      return {
        number: num,
        hash: num === 0n ? zeroHash : (`0x${'11'.repeat(32)}` as Hex),
        parentHash: zeroHash,
        logsBloom: ZERO_BLOOM,
        timestamp: 1_700_000_000n + num,
      };
    },
    getLogs: async () => [],
    readContract: async (args: { functionName: string }) => links[args.functionName],
    request: async (args: { method: string; params?: unknown[] }) => {
      if (args.method === 'eth_call') {
        const tx = (args.params?.[0] ?? {}) as { to?: string; data?: Hex };
        const abi = abiByAddr.get((tx.to ?? '').toLowerCase());
        if (abi && tx.data) {
          const { functionName } = decodeFunctionData({ abi, data: tx.data });
          const target = links[functionName];
          if (target) return encodeFunctionResult({ abi, functionName, result: target });
        }
      }
      throw new Error(`Unexpected request ${args.method}`);
    },
  } as unknown as PublicClient;

  // Default readFreshness: 'sync' so any admitted GET /v1/events triggers blockNumberCalls.
  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses }),
    databasePath,
    token,
  });
  try {
    const assertSecurityHeaders = (headers: Record<string, unknown>, label: string) => {
      assert.equal(headers['cache-control'], 'no-store', `${label}: cache-control`);
      assert.equal(headers['x-content-type-options'], 'nosniff', `${label}: x-content-type-options`);
      assert.equal(headers['cross-origin-resource-policy'], 'same-origin', `${label}: cross-origin-resource-policy`);
    };

    const callsBefore = blockNumberCalls;
    const rejectedCases: Array<{ label: string; url: string; headers: Record<string, string | string[]> }> = [
      { label: 'evil origin on /v1/events', url: '/v1/events', headers: { host: '127.0.0.1:8787', origin: 'https://evil.example' } },
      { label: 'prefix-spoof origin', url: '/v1/events', headers: { host: '127.0.0.1:8787', origin: 'http://127.0.0.1.evil.example' } },
      { label: 'null origin', url: '/v1/events', headers: { host: '127.0.0.1:8787', origin: 'null' } },
      { label: 'empty origin', url: '/v1/events', headers: { host: '127.0.0.1:8787', origin: '' } },
      { label: 'comma-joined origin', url: '/v1/events', headers: { host: '127.0.0.1:8787', origin: 'http://127.0.0.1:3000, https://evil.example' } },
      { label: 'array origin', url: '/v1/events', headers: { host: '127.0.0.1:8787', origin: ['http://127.0.0.1:3000', 'https://evil.example'] } },
      { label: 'sec-fetch-site cross-site', url: '/v1/events', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'cross-site' } },
      { label: 'sec-fetch-site Cross-Site mixed case', url: '/v1/events', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'Cross-Site' } },
      { label: 'sec-fetch-site array cross-site', url: '/v1/events', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': ['same-origin', 'cross-site'] } },
      { label: 'sec-fetch-site comma cross-site', url: '/v1/events', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'same-origin, cross-site' } },
      { label: 'sec-fetch-site empty', url: '/v1/events', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': '' } },
      { label: 'sec-fetch-site unknown token', url: '/v1/events', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'unknown' } },
      { label: 'evil origin on /health', url: '/health', headers: { host: '127.0.0.1:8787', origin: 'https://evil.example' } },
      { label: 'cross-site on frameworkErrors bad url', url: '/v1/transactions/%E0%A4%A', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'cross-site' } },
      { label: 'evil origin on frameworkErrors bad url', url: '/v1/transactions/%E0%A4%A', headers: { host: '127.0.0.1:8787', origin: 'https://evil.example' } },
    ];
    for (const c of rejectedCases) {
      const res = await service.app.inject({ method: 'GET', url: c.url, headers: c.headers });
      assert.equal(res.statusCode, 403, `${c.label}: expected 403, got ${res.statusCode} ${res.body}`);
      assert.deepEqual(res.json(), { error: 'cross_origin_forbidden' }, c.label);
      assertSecurityHeaders(res.headers, c.label);
    }
    assert.equal(blockNumberCalls, callsBefore, 'rejected cross-origin GETs must never trigger RPC sync');

    // Non-browser clients (no Origin/Sec-Fetch-Site) and local loopback browser requests succeed.
    const allowedCases: Array<{ label: string; headers: Record<string, string> }> = [
      { label: 'non-browser client', headers: { host: '127.0.0.1:8787' } },
      { label: 'loopback origin 127.0.0.1:3000', headers: { host: '127.0.0.1:8787', origin: 'http://127.0.0.1:3000' } },
      { label: 'loopback origin localhost', headers: { host: '127.0.0.1:8787', origin: 'http://localhost' } },
      { label: 'loopback origin [::1]:8443', headers: { host: '127.0.0.1:8787', origin: 'https://[::1]:8443' } },
      { label: 'sec-fetch-site same-origin', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'same-origin' } },
      { label: 'sec-fetch-site same-site', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'same-site' } },
      { label: 'sec-fetch-site none', headers: { host: '127.0.0.1:8787', 'sec-fetch-site': 'none' } },
    ];
    for (const c of allowedCases) {
      const res = await service.app.inject({ method: 'GET', url: '/v1/events', headers: c.headers });
      assert.equal(res.statusCode, 200, `${c.label}: expected 200, got ${res.statusCode} ${res.body}`);
      assertSecurityHeaders(res.headers, c.label);
    }
    assert.ok(blockNumberCalls > callsBefore, 'allowed GET /v1/events should still trigger sync in sync mode');
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});
