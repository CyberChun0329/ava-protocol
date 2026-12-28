import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import {
  createPublicClient, custom, decodeFunctionData, encodeAbiParameters, encodeEventTopics, encodeFunctionResult,
  keccak256, toHex, zeroHash, type Abi, type Address, type Hex, type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaSdk, avaAbis, correctionsAbi, executionAbi, kernelAbi, rpcClient, type CoreAddresses,
} from '@ava-protocol/sdk';
import { AvaQuery } from '../src/query.ts';
import { buildAvaService } from '../src/server.ts';

const address = (n: number) => toHex(BigInt(n), { size: 20 });
const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const correctionAddress = address(90), executionAddress = address(91);
const token = 'multichain-policy-test-token-at-least-32-chars';
const appId = keccak256(toHex('policy.multichain.app.v1'));
const account = privateKeyToAccount(generatePrivateKey());

function mockChain(chainId: number, genesisHash: Hex) {
  const block1Hash = keccak256(toHex(`block1:${chainId}:${genesisHash}`));
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
    [correctionAddress.toLowerCase()]: correctionsAbi,
    [executionAddress.toLowerCase()]: executionAbi,
  };
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
  };
  const mined = new Set<string>();
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return toHex(chainId);
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [raw] = params as [string];
          if (raw === '0x0') return { number: '0x0', hash: genesisHash, parentHash: zeroHash, timestamp: '0x1', transactions: [] };
          return { number: '0x1', hash: block1Hash, parentHash: genesisHash, timestamp: '0x2', transactions: [...mined] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          if (filter.blockHash === genesisHash) return [];
          return [{
            address: addresses.kernel, blockNumber: '0x1', blockHash: block1Hash,
            transactionHash: block1Hash, transactionIndex: '0x0', logIndex: '0x0', removed: false,
            topics: encodeEventTopics({
              abi: kernelAbi, eventName: 'GovernedObjectRegistered',
              args: { id: 1n, appId, objectTypeKey: zeroHash },
            }),
            data: encodeAbiParameters(
              [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }],
              [block1Hash, 0n, zeroHash, 1n, zeroHash, addresses.kernel],
            ),
          }];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = abis[to.toLowerCase()]!;
          const decoded = decodeFunctionData({ abi, data });
          if (decoded.functionName === 'getGovernedObject') {
            return encodeFunctionResult({
              abi, functionName: 'getGovernedObject',
              result: {
                id: 1n, appId, workflowKey: zeroHash, packageId: 1n, objectTypeKey: zeroHash,
                objectCommitment: block1Hash, parentObjectId: 0n, subjectId: zeroHash, evidenceReceiptId: 1n,
                disclosurePolicyId: 1n, metadataHash: zeroHash, uri: `chain:${chainId}`, authorityId: zeroHash,
                registeredBy: addresses.kernel, registeredAt: 2n,
              },
            });
          }
          return encodeFunctionResult({ abi, functionName: decoded.functionName, result: links[decoded.functionName] });
        }
        if (method === 'eth_sendRawTransaction') {
          const h = keccak256((params as [Hex])[0]).toLowerCase();
          mined.add(h);
          return h;
        }
        if (method === 'eth_getTransactionReceipt') {
          const [h] = params as [Hex];
          if (!mined.has(h.toLowerCase())) return null;
          return {
            transactionHash: h, blockHash: block1Hash, blockNumber: '0x1',
            from: account.address, to: addresses.kernel, transactionIndex: toHex([...mined].indexOf(h.toLowerCase())), contractAddress: null,
            cumulativeGasUsed: '0x5208', gasUsed: '0x5208', effectiveGasPrice: '0x1',
            logsBloom: `0x${'00'.repeat(256)}`, status: '0x1', type: '0x0', logs: [],
          };
        }
        if (method === 'eth_getTransactionByHash') return null;
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });
  return { client, block1Hash };
}

test('rpcClient allows loopback HTTP/HTTPS and requires explicit HTTPS opt-in for remote RPC endpoints', () => {
  assert.ok(rpcClient('http://127.0.0.1:8545'));
  assert.ok(rpcClient('http://localhost:8545'));
  assert.ok(rpcClient('https://127.0.0.1:8545'));
  assert.throws(() => rpcClient('https://sepolia.base.org'), /Remote HTTPS RPC requires explicit allowRemoteHttps/);
  assert.throws(() => rpcClient('http://sepolia.base.org', { allowRemoteHttps: true }), /HTTPS required for remote RPC/);
  assert.throws(() => rpcClient('https://user:pass@sepolia.base.org', { allowRemoteHttps: true }), /RPC URL credentials/);
  assert.ok(rpcClient('https://sepolia.base.org', { allowRemoteHttps: true }));
});

test('read-only service checks genesis and disables relay on two synthetic chains and a simulated Base Sepolia chain', async () => {
  const dir = await mkdtemp(resolve('.tmp/multichain-policy-'));
  const chains = [
    { chainId: 31338, genesisHash: `0x${'38'.repeat(32)}` as Hex },
    { chainId: 31339, genesisHash: `0x${'39'.repeat(32)}` as Hex },
    { chainId: 84532, genesisHash: `0x${'84'.repeat(32)}` as Hex },
  ];
  try {
    // A non-local chain requires an expected genesis hash.
    const { client: sepoliaClient } = mockChain(84532, chains[2].genesisHash);
    const sepoliaSdk = new AvaSdk({ chainId: 84532, addresses });
    await assert.rejects(
      buildAvaService({
        client: sepoliaClient, sdk: sepoliaSdk, databasePath: join(dir, 'no-gen.sqlite'), token,
        chainPolicy: { chainId: 84532 },
      }),
      /expectedGenesisHash/,
    );
    // A wrong genesis pin leaves the fresh database usable with the correct hash.
    const badGenDb = join(dir, 'bad-gen.sqlite');
    await assert.rejects(
      buildAvaService({
        client: sepoliaClient, sdk: sepoliaSdk, databasePath: badGenDb, token,
        chainPolicy: { chainId: 84532, expectedGenesisHash: `0x${'ff'.repeat(32)}` },
      }),
      /genesis hash mismatch/i,
    );
    const recoveredFromBadGen = await buildAvaService({
      client: sepoliaClient, sdk: sepoliaSdk, databasePath: badGenDb, token,
      chainPolicy: { chainId: 84532, expectedGenesisHash: chains[2].genesisHash },
    });
    await recoveredFromBadGen.app.close();

    // Run the two synthetic chains alongside the Base Sepolia fixture and check each service independently.
    const services = await Promise.all(chains.map(async ({ chainId, genesisHash }) => {
      const { client } = mockChain(chainId, genesisHash);
      const sdk = new AvaSdk({ chainId, addresses });
      return buildAvaService({
        client, sdk, databasePath: join(dir, `chain-${chainId}.sqlite`), token,
        chainPolicy: { chainId, expectedGenesisHash: genesisHash },
      });
    }));
    try {
      for (let i = 0; i < chains.length; i++) {
        const { chainId, genesisHash } = chains[i];
        const s = services[i];
        const health = (await s.app.inject('/health')).json();
        assert.equal(health.status, 'synced');
        assert.equal(health.chainId, chainId);
        assert.equal(health.genesisHash, genesisHash);
        const objects = (await s.app.inject(`/v1/objects?appId=${appId}`)).json();
        assert.equal(objects.items.length, 1);
        assert.equal(objects.items[0].uri, `chain:${chainId}`);
        // Read-only mode rejects relay writes.
        const submit = await s.app.inject({
          method: 'POST', url: '/v1/transactions',
          headers: { authorization: `Bearer ${token}` },
          payload: { key: 'ro:1', serializedTransaction: '0xabcd' },
        });
        assert.equal(submit.statusCode, 403);
        assert.deepEqual(submit.json(), { error: 'relay_disabled_read_only' });
      }
    } finally {
      await Promise.all(services.map(s => s.app.close()));
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('chains outside the relay allowlist require explicit opt-in and testnet relay still checks the chain ID', async () => {
  const dir = await mkdtemp(resolve('.tmp/policy-mainnet-guard-'));
  try {
    // Ethereum, Base, and zkSync fixtures can index in read-only mode. Relay requires explicit opt-in for all three.
    for (const mainnetId of [1, 8453, 324]) {
      const genesis = toHex(BigInt(mainnetId), { size: 32 });
      const { client } = mockChain(mainnetId, genesis);
      const sdk = new AvaSdk({ chainId: mainnetId, addresses });
      await assert.rejects(
        buildAvaService({
          client, sdk, databasePath: join(dir, `mainnet-${mainnetId}.sqlite`), token,
          chainPolicy: { chainId: mainnetId, expectedGenesisHash: genesis, mode: 'relay' },
        }),
        /allowMainnetRelay/,
      );
      const ro = await buildAvaService({
        client, sdk, databasePath: join(dir, `mainnet-ro-${mainnetId}.sqlite`), token,
        chainPolicy: { chainId: mainnetId, expectedGenesisHash: genesis },
      });
      await ro.app.close();
    }

    // The Base Sepolia relay accepts transactions signed for chain 84532 and rejects chain 31337.
    const sepoliaGenesis = `0x${'84'.repeat(32)}` as Hex;
    const { client } = mockChain(84532, sepoliaGenesis);
    const sdk = new AvaSdk({ chainId: 84532, addresses });
    const relay = await buildAvaService({
      client, sdk, databasePath: join(dir, 'sepolia-relay.sqlite'), token,
      chainPolicy: { chainId: 84532, expectedGenesisHash: sepoliaGenesis, mode: 'relay' },
    });
    try {
      const wrongChainRaw = await account.signTransaction({ type: 'legacy', chainId: 31337, to: addresses.kernel, nonce: 0, gas: 21000n, gasPrice: 1n, data: '0x1234' });
      const refused = await relay.app.inject({
        method: 'POST', url: '/v1/transactions',
        headers: { authorization: `Bearer ${token}` },
        payload: { key: 'sep:wrong', serializedTransaction: wrongChainRaw },
      });
      assert.equal(refused.statusCode, 400);
      assert.deepEqual(refused.json(), { error: 'invalid_transaction' });

      const sepoliaRaw = await account.signTransaction({ type: 'legacy', chainId: 84532, to: addresses.kernel, nonce: 0, gas: 21000n, gasPrice: 1n, data: '0x1234' });
      const accepted = await relay.app.inject({
        method: 'POST', url: '/v1/transactions',
        headers: { authorization: `Bearer ${token}` },
        payload: { key: 'sep:ok', serializedTransaction: sepoliaRaw },
      });
      assert.equal(accepted.statusCode, 200, accepted.body);
      assert.equal(accepted.json().hash, keccak256(sepoliaRaw));
      assert.equal(accepted.json().status, 'confirmed');
    } finally {
      await relay.app.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('a pruned node can use a finalised anchor and must reject a change to its hash', async () => {
  const dir = await mkdtemp(resolve('.tmp', 'policy-anchor-'));
  const anchorHeight = 55_000_000n;
  const anchorHash = keccak256(toHex('base-sepolia:anchor:55000000'));
  const blockNextHash = keccak256(toHex('base-sepolia:block:55000001'));
  const prunedClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return toHex(84532);
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return toHex(anchorHeight + 1n);
        if (method === 'eth_getBlockByNumber') {
          const [raw] = params as [string];
          if (raw === 'latest') {
            return { number: toHex(anchorHeight + 1n), hash: blockNextHash, parentHash: anchorHash, timestamp: '0x12', transactions: [], logsBloom: `0x${'00'.repeat(256)}` };
          }
          const num = BigInt(raw);
          if (num < anchorHeight) throw new Error('pruned history unavailable: requested 0, earliest available 55000000');
          if (num === anchorHeight) {
            return { number: toHex(anchorHeight), hash: anchorHash, parentHash: zeroHash, timestamp: '0x10', transactions: [], logsBloom: `0x${'00'.repeat(256)}` };
          }
          return { number: toHex(anchorHeight + 1n), hash: blockNextHash, parentHash: anchorHash, timestamp: '0x12', transactions: [], logsBloom: `0x${'00'.repeat(256)}` };
        }
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi: Abi | undefined = to.toLowerCase() === correctionAddress.toLowerCase()
            ? correctionsAbi
            : to.toLowerCase() === executionAddress.toLowerCase()
              ? executionAbi
              : Object.entries(addresses).map(([k, v]) => [v.toLowerCase(), avaAbis[k as keyof CoreAddresses] as Abi] as const)
                  .find(([addr]) => addr === to.toLowerCase())?.[1];
          assert.ok(abi, `unexpected target ${to}`);
          const { functionName } = decodeFunctionData({ abi, data });
          const links: Record<string, Address> = {
            APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
            AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
            EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
            GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
            CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
          };
          return encodeFunctionResult({ abi, functionName, result: links[functionName]! });
        }
        throw new Error(`unexpected RPC method ${method}`);
      },
    }, { retryCount: 0 }),
  });

  try {
    const sdk = new AvaSdk({ chainId: 84532, addresses });
    const dbPath = join(dir, 'pruned.sqlite');

    // A nonzero anchor height requires an expected hash.
    await assert.rejects(
      () => buildAvaService({
        client: prunedClient,
        sdk,
        databasePath: dbPath,
        token,
        startBlock: anchorHeight,
        chainPolicy: { chainId: 84532, mode: 'read-only', chainAnchorBlock: anchorHeight },
      }),
      /expectedGenesisHash/i,
    );

    // Start indexing at a pinned finalized block using an RPC fixture that cannot serve block zero.
    const service = await buildAvaService({
      client: prunedClient,
      sdk,
      databasePath: dbPath,
      token,
      startBlock: anchorHeight,
      logFetchMode: 'range',
      chainPolicy: { chainId: 84532, mode: 'read-only', chainAnchorBlock: anchorHeight, expectedGenesisHash: anchorHash },
    });
    try {
      const health = await service.app.inject({ method: 'GET', url: '/health' });
      assert.equal(health.statusCode, 200);
      assert.equal(health.json().chainId, 84532);
      assert.equal(health.json().genesisHash, anchorHash);
      assert.equal(health.json().indexedBlock, (anchorHeight + 1n).toString());
    } finally {
      await service.app.close();
    }

    // Reopening the database with a different anchor height is rejected.
    await assert.rejects(
      () => buildAvaService({
        client: prunedClient,
        sdk,
        databasePath: dbPath,
        token,
        startBlock: anchorHeight,
        chainPolicy: {
          chainId: 84532,
          mode: 'read-only',
          chainAnchorBlock: anchorHeight + 1n,
          expectedGenesisHash: blockNextHash,
        },
      }),
      /chain identity mismatch/i,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaQuery range mode bisects span-limited RPC windows adaptively and reports syncMetrics', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-range-bisect-'));
  try {
    const genesisHash = `0x${'b1'.repeat(32)}` as Hex;
    const blockHash = (n: bigint): Hex => `0x${n.toString(16).padStart(64, '0')}` as Hex;
    const emptyBloom = `0x${'00'.repeat(256)}` as Hex;
    let head = 16n;
    const getLogsCalls: { fromBlock?: bigint; toBlock?: bigint; blockHash?: Hex; rejected?: boolean }[] = [];

    const spanLimitedClient = {
      async getChainId() { return 84532; },
      async getBlockNumber() { return head; },
      async getBlock(args: { blockNumber?: bigint }) {
        const n = args.blockNumber ?? 0n;
        return {
          number: n,
          hash: n === 0n ? genesisHash : blockHash(n),
          parentHash: n <= 1n ? genesisHash : blockHash(n - 1n),
          logsBloom: emptyBloom,
        };
      },
      async getLogs(args: { fromBlock?: bigint; toBlock?: bigint; blockHash?: Hex }) {
        if (args.fromBlock !== undefined && args.toBlock !== undefined) {
          const span = Number(args.toBlock - args.fromBlock + 1n);
          if (span > 5) {
            getLogsCalls.push({ ...args, rejected: true });
            throw new Error('eth_getLogs range exceeds 5 blocks');
          }
          getLogsCalls.push({ ...args, rejected: false });
          return [];
        }
        getLogsCalls.push({ blockHash: args.blockHash, rejected: false });
        return [];
      },
    } as unknown as PublicClient;

    const query = new AvaQuery({
      client: spanLimitedClient,
      databasePath: join(dir, 'bisect.sqlite'),
      sources: { kernel: { address: `0x${'11'.repeat(20)}` as Address, abi: avaAbis.kernel as Abi } },
      startBlock: 1n,
      syncBatchSize: 16,
      logFetchMode: 'range',
      expectedChainId: 84532,
      expectedGenesisHash: genesisHash,
    });

    try {
      const firstHealth = await query.sync();
      assert.equal(firstHealth.status, 'synced');
      assert.equal(firstHealth.indexedBlock, '16');
      assert.ok(firstHealth.syncMetrics, 'syncMetrics must be populated');
      assert.equal(firstHealth.syncMetrics.logFetchMode, 'range');
      assert.equal(firstHealth.syncMetrics.rangeFallbacks, 0);
      assert.ok(firstHealth.syncMetrics.rangeBisections >= 2);
      assert.equal(firstHealth.syncMetrics.effectiveRangeSpan, 4);
      assert.equal(firstHealth.syncMetrics.bloomSkippedBlocks, 16);
      assert.equal(firstHealth.syncMetrics.bloomVerifiedBlocks, 0);
      assert.equal(firstHealth.syncMetrics.lagBlocks, '0');

      const rejectedAfterFirst = getLogsCalls.filter(c => c.rejected).length;
      const callsAfterFirst = getLogsCalls.length;

      // The next window uses the learned span of four blocks and completes without a range rejection.
      head = 32n;
      const secondHealth = await query.sync();
      assert.equal(secondHealth.indexedBlock, '32');
      assert.equal(getLogsCalls.filter(c => c.rejected).length, rejectedAfterFirst, 'second window must not re-hit span rejections');
      assert.equal(getLogsCalls.length - callsAfterFirst, 4, '16 blocks at learned span 4 should take exactly 4 range calls');
      assert.equal(secondHealth.syncMetrics?.rangeFallbacks, 0);
      assert.equal(secondHealth.syncMetrics?.bloomSkippedBlocks, 32);
      assert.equal(secondHealth.syncMetrics?.lagBlocks, '0');
    } finally {
      query.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaQuery retries HTTP 429 with bounded backoff and reports exhaustion', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-rpc-429-'));
  try {
    const genesisHash = `0x${'c2'.repeat(32)}` as Hex;
    const blockHash = (n: bigint): Hex => `0x${n.toString(16).padStart(64, '0')}` as Hex;
    const emptyBloom = `0x${'00'.repeat(256)}` as Hex;
    let remainingLog429s = 2;
    let remainingBlock429s = 1;

    const rateLimitedClient = {
      async getChainId() { return 84532; },
      async getBlockNumber() { return 4n; },
      async getBlock(args: { blockNumber?: bigint }) {
        const n = args.blockNumber ?? 0n;
        if (n === 2n && remainingBlock429s > 0) {
          remainingBlock429s -= 1;
          const err = new Error('HTTP 429 Too Many Requests') as Error & { status?: number };
          err.status = 429;
          throw err;
        }
        return {
          number: n,
          hash: n === 0n ? genesisHash : blockHash(n),
          parentHash: n <= 1n ? genesisHash : blockHash(n - 1n),
          logsBloom: emptyBloom,
        };
      },
      async getLogs() {
        if (remainingLog429s > 0) {
          remainingLog429s -= 1;
          const err = new Error('rate limit exceeded (429)') as Error & { status?: number };
          err.status = 429;
          throw err;
        }
        return [];
      },
    } as unknown as PublicClient;

    const query = new AvaQuery({
      client: rateLimitedClient,
      databasePath: join(dir, 'retry-ok.sqlite'),
      sources: { kernel: { address: `0x${'22'.repeat(20)}` as Address, abi: avaAbis.kernel as Abi } },
      startBlock: 1n,
      syncBatchSize: 4,
      logFetchMode: 'range',
      expectedChainId: 84532,
      expectedGenesisHash: genesisHash,
      rpcMaxRetries: 3,
      rpcRetryBaseDelayMs: 1,
    });
    try {
      const health = await query.sync();
      assert.equal(health.status, 'synced');
      assert.equal(health.indexedBlock, '4');
      assert.equal(health.syncMetrics?.rpcRetries, 3);
      assert.equal(health.syncMetrics?.rangeBisections, 0);
      assert.equal(health.syncMetrics?.rangeFallbacks, 0);
    } finally {
      query.close();
    }

    // When rate-limit retries are exhausted, sync returns the error and keeps the current range span.
    let always429Count = 0;
    const exhaustedClient = {
      async getChainId() { return 84532; },
      async getBlockNumber() { return 4n; },
      async getBlock(args: { blockNumber?: bigint }) {
        const n = args.blockNumber ?? 0n;
        return {
          number: n,
          hash: n === 0n ? genesisHash : blockHash(n),
          parentHash: n <= 1n ? genesisHash : blockHash(n - 1n),
          logsBloom: emptyBloom,
        };
      },
      async getLogs() {
        always429Count += 1;
        const err = new Error('HTTP 429 Too Many Requests') as Error & { status?: number };
        err.status = 429;
        throw err;
      },
    } as unknown as PublicClient;

    const strictQuery = new AvaQuery({
      client: exhaustedClient,
      databasePath: join(dir, 'retry-exhausted.sqlite'),
      sources: { kernel: { address: `0x${'22'.repeat(20)}` as Address, abi: avaAbis.kernel as Abi } },
      startBlock: 1n,
      syncBatchSize: 4,
      logFetchMode: 'range',
      expectedChainId: 84532,
      expectedGenesisHash: genesisHash,
      rpcMaxRetries: 1,
      rpcRetryBaseDelayMs: 1,
    });
    try {
      await assert.rejects(() => strictQuery.sync(), /429/);
      assert.equal(strictQuery.health().status, 'unavailable');
      assert.equal(always429Count, 2, '1 initial attempt + 1 retry = 2 calls, no futile bisection on 429');
    } finally {
      strictQuery.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaQuery fails fast without bisecting on RPC outages and recovers effectiveRangeSpan after sustained healthy chunks', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-range-recovery-'));
  try {
    const genesisHash = `0x${'d3'.repeat(32)}` as Hex;
    const blockHash = (n: bigint): Hex => `0x${n.toString(16).padStart(64, '0')}` as Hex;
    const emptyBloom = `0x${'00'.repeat(256)}` as Hex;
    let head = 16n;
    let mode: 'outage-502' | 'outage-econnrefused' | 'outage-rpc-internal' | 'span-limit' | 'healthy' = 'outage-502';
    let getLogsCalls = 0;

    const client = {
      async getChainId() { return 84532; },
      async getBlockNumber() { return head; },
      async getBlock(args: { blockNumber?: bigint }) {
        const n = args.blockNumber ?? 0n;
        return {
          number: n,
          hash: n === 0n ? genesisHash : blockHash(n),
          parentHash: n <= 1n ? genesisHash : blockHash(n - 1n),
          logsBloom: emptyBloom,
        };
      },
      async getLogs(args: { fromBlock?: bigint; toBlock?: bigint }) {
        getLogsCalls += 1;
        if (mode === 'outage-502') {
          const err = new Error('HTTP 502 Bad Gateway') as Error & { status?: number };
          err.status = 502;
          throw err;
        }
        if (mode === 'outage-econnrefused') {
          const err = new Error('connect ECONNREFUSED 127.0.0.1:8545') as Error & { code?: string };
          err.code = 'ECONNREFUSED';
          throw err;
        }
        if (mode === 'outage-rpc-internal') {
          const err = new Error('Internal JSON-RPC error') as Error & { code?: number };
          err.code = -32603;
          throw err;
        }
        if (mode === 'span-limit' && args.fromBlock !== undefined && args.toBlock !== undefined) {
          const span = Number(args.toBlock - args.fromBlock + 1n);
          if (span > 4) {
            const err = new Error('eth_getLogs block range exceeds max') as Error & { code?: number };
            err.code = -32005;
            throw err;
          }
        }
        return [];
      },
    } as unknown as PublicClient;

    const query = new AvaQuery({
      client,
      databasePath: join(dir, 'recovery.sqlite'),
      sources: { kernel: { address: `0x${'33'.repeat(20)}` as Address, abi: avaAbis.kernel as Abi } },
      startBlock: 1n,
      syncBatchSize: 16,
      logFetchMode: 'range',
      expectedChainId: 84532,
      expectedGenesisHash: genesisHash,
      rpcMaxRetries: 0,
    });

    try {
      // An outage rejects the first getLogs call and leaves the range span unchanged.
      for (const outageMode of ['outage-502', 'outage-econnrefused', 'outage-rpc-internal'] as const) {
        mode = outageMode;
        const callsBefore = getLogsCalls;
        await assert.rejects(() => query.sync());
        assert.equal(getLogsCalls - callsBefore, 1, `${outageMode} must fail fast in 1 getLogs call`);
        const health = query.health();
        assert.equal(health.syncMetrics?.effectiveRangeSpan, 16, `${outageMode} must preserve effectiveRangeSpan`);
        assert.equal(health.syncMetrics?.rangeBisections, 0);
        assert.equal(health.syncMetrics?.rangeFallbacks, 0);
      }

      // A provider range limit reduces the span to four blocks, producing four successful chunks in blocks 1 through 16.
      mode = 'span-limit';
      const afterBisect = await query.sync();
      assert.equal(afterBisect.indexedBlock, '16');
      assert.equal(afterBisect.syncMetrics?.effectiveRangeSpan, 4);

      // Remove the RPC limit. Three more 16-block windows bring the total to 16 consecutive successful chunks.
      mode = 'healthy';
      head = 64n;
      const afterFirstRecovery = await query.sync();
      assert.equal(afterFirstRecovery.indexedBlock, '64');
      assert.equal(afterFirstRecovery.syncMetrics?.effectiveRangeSpan, 8, '16 consecutive healthy chunks must step effectiveRangeSpan from 4 to 8');

      // After 16 successful eight-block chunks, the range returns to the configured span of 16 blocks.
      head = 192n;
      const afterFullRecovery = await query.sync();
      assert.equal(afterFullRecovery.indexedBlock, '192');
      assert.equal(afterFullRecovery.syncMetrics?.effectiveRangeSpan, 16, '16 more healthy chunks must recover effectiveRangeSpan to syncBatchSize');
    } finally {
      query.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('AvaQuery counts rangeFallbacks once when a range-span recovery probe fails mid-window', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-range-fallback-count-'));
  try {
    const genesisHash = `0x${'d4'.repeat(32)}` as Hex;
    const blockHash = (n: bigint): Hex => `0x${n.toString(16).padStart(64, '0')}` as Hex;
    const emptyBloom = `0x${'00'.repeat(256)}` as Hex;
    let head = 64n;
    const rangeCalls: Array<{ fromBlock: bigint; toBlock: bigint }> = [];

    const client = {
      async getChainId() { return 84532; },
      async getBlockNumber() { return head; },
      async getBlock(args: { blockNumber?: bigint }) {
        const n = args.blockNumber ?? 0n;
        return {
          number: n,
          hash: n === 0n ? genesisHash : blockHash(n),
          parentHash: n <= 1n ? genesisHash : blockHash(n - 1n),
          logsBloom: emptyBloom,
        };
      },
      async getLogs(args: { fromBlock?: bigint; toBlock?: bigint }) {
        if (args.fromBlock !== undefined && args.toBlock !== undefined) {
          rangeCalls.push({ fromBlock: args.fromBlock, toBlock: args.toBlock });
          const err = new Error('eth_getLogs block range exceeds max') as Error & { code?: number };
          err.code = -32005;
          throw err;
        }
        return [];
      },
    } as unknown as PublicClient;

    const query = new AvaQuery({
      client,
      databasePath: join(dir, 'fallback-count.sqlite'),
      sources: { kernel: { address: `0x${'44'.repeat(20)}` as Address, abi: avaAbis.kernel as Abi } },
      startBlock: 1n,
      syncBatchSize: 4,
      logFetchMode: 'range',
      expectedChainId: 84532,
      expectedGenesisHash: genesisHash,
      rpcMaxRetries: 0,
    });

    try {
      // Window 1 (blocks 1..4) bisects and falls back once (span -> 1); windows 2..16 record 15 more fallbacks.
      const beforeProbe = await query.sync();
      assert.equal(beforeProbe.indexedBlock, '64');
      assert.equal(beforeProbe.syncMetrics?.effectiveRangeSpan, 1);
      assert.equal(beforeProbe.syncMetrics?.rangeFallbacks, 16);

      // Window 17 (blocks 65..68) triggers a 2-block recovery probe (65..66) that fails mid-window.
      rangeCalls.length = 0;
      head = 68n;
      const afterProbe = await query.sync();
      assert.equal(afterProbe.indexedBlock, '68');
      assert.deepEqual(rangeCalls, [{ fromBlock: 65n, toBlock: 66n }]);
      assert.equal(afterProbe.syncMetrics?.effectiveRangeSpan, 1);
      assert.equal(afterProbe.syncMetrics?.rangeFallbacks, 17, 'mid-window recovery probe failure must increment rangeFallbacks once');
    } finally {
      query.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
