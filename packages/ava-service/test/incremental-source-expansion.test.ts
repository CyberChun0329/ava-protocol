import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import {
  createPublicClient, custom, decodeFunctionData, encodeEventTopics, encodeFunctionResult, keccak256,
  parseAbi, stringToHex, toHex, zeroHash, type Abi, type Address, type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { AvaSdk, avaAbis, correctionsAbi, executionAbi, type CoreAddresses } from '@ava-protocol/sdk';
import { AvaQuery } from '../src/query.ts';
import { buildAvaService } from '../src/server.ts';

const appAbiA = parseAbi(['event EventA(uint256 indexed id, bytes32 indexed appId)']);
const appAbiB = parseAbi(['event EventB(uint256 indexed id, bytes32 indexed appId)']);
const address = (n: number) => toHex(BigInt(n), { size: 20 });
const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const correctionAddress = address(90), executionAddress = address(91);
const addrA = address(50), addrB = address(51);
const appIdA = keccak256(stringToHex('source.evo.a'));
const appIdB = keccak256(stringToHex('source.evo.b'));
const account = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
const token = 'source-expansion-token-at-least-32-chars';
const blockHash = (h: bigint) => toHex(h + 1n, { size: 32 });

function makeEvolutionChain(initialHead: bigint) {
  let head = initialHead;
  let failOnBlockForB: bigint | undefined;
  const broadcasts: Hex[] = [];
  const mined = new Set<string>();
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

  const logsAt = (n: bigint, allowed?: Set<string>) => {
    const out: Record<string, unknown>[] = [];
    if (n === 1n || n === 3n || n === 8n) {
      out.push({
        address: addrA, blockNumber: toHex(n), blockHash: blockHash(n),
        transactionHash: toHex(100n + n, { size: 32 }), transactionIndex: '0x0', logIndex: '0x0', removed: false,
        topics: encodeEventTopics({ abi: appAbiA, eventName: 'EventA', args: { id: n, appId: appIdA } }),
        data: '0x',
      });
    }
    if (n === 2n || n === 5n || n === 7n || n === 9n) {
      out.push({
        address: addrB, blockNumber: toHex(n), blockHash: blockHash(n),
        transactionHash: toHex(200n + n, { size: 32 }), transactionIndex: '0x0', logIndex: '0x1', removed: false,
        topics: encodeEventTopics({ abi: appAbiB, eventName: 'EventB', args: { id: n, appId: appIdB } }),
        data: '0x',
      });
    }
    return allowed ? out.filter(l => allowed.has(String(l.address).toLowerCase())) : out;
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return toHex(head);
        if (method === 'eth_getBlockByNumber') {
          const raw = (params as [string])[0];
          const n = raw === 'latest' ? head : BigInt(raw);
          return {
            number: toHex(n),
            hash: blockHash(n),
            parentHash: n === 0n ? zeroHash : blockHash(n - 1n),
            timestamp: toHex(1000n + n),
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ address?: Address | Address[]; blockHash?: Hex; fromBlock?: Hex; toBlock?: Hex }];
          const allowed = filter.address
            ? new Set((Array.isArray(filter.address) ? filter.address : [filter.address]).map(a => a.toLowerCase()))
            : undefined;
          if (filter.blockHash) {
            const n = BigInt(filter.blockHash) - 1n;
            if (failOnBlockForB === n && allowed?.has(addrB.toLowerCase())) {
              throw new Error('simulated mid-backfill outage');
            }
            return logsAt(n, allowed);
          }
          const from = BigInt(filter.fromBlock!), to = BigInt(filter.toBlock!);
          const out: Record<string, unknown>[] = [];
          for (let n = from; n <= to; n++) {
            if (failOnBlockForB === n && allowed?.has(addrB.toLowerCase())) {
              throw new Error('simulated mid-backfill outage');
            }
            out.push(...logsAt(n, allowed));
          }
          return out;
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = abis[to.toLowerCase()]!;
          const decoded = decodeFunctionData({ abi, data });
          return encodeFunctionResult({ abi, functionName: decoded.functionName, result: links[decoded.functionName] });
        }
        if (method === 'eth_sendRawTransaction') {
          const raw = (params as [Hex])[0];
          broadcasts.push(raw);
          const h = keccak256(raw).toLowerCase();
          mined.add(h);
          return h;
        }
        if (method === 'eth_getTransactionReceipt') {
          const [h] = params as [Hex];
          if (!mined.has(h.toLowerCase())) return null;
          return {
            transactionHash: h, blockHash: blockHash(head), blockNumber: toHex(head),
            from: account.address, to: addrA, transactionIndex: '0x0', contractAddress: null,
            cumulativeGasUsed: '0x5208', gasUsed: '0x5208', effectiveGasPrice: '0x1',
            logsBloom: `0x${'00'.repeat(256)}`, status: '0x1', type: '0x0', logs: [],
          };
        }
        if (method === 'eth_getTransactionByHash') return null;
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  return {
    client,
    broadcasts,
    setHead(h: bigint) { head = h; },
    setFailOnBlockForB(b: bigint | undefined) { failOnBlockForB = b; },
  };
}

test('adding sources preserves existing cursors and resumes backfill after an interruption', async () => {
  const dir = await mkdtemp(resolve('.tmp/source-evo-q-'));
  const dbPath = join(dir, 'query.sqlite');
  const chain = makeEvolutionChain(7n);
  const srcA = { appA: { address: addrA, abi: appAbiA } };
  const srcAB = { appA: { address: addrA, abi: appAbiA }, appB: { address: addrB, abi: appAbiB } };

  try {
    // Initial sync with appA only through block 7.
    const q1 = new AvaQuery({ client: chain.client, databasePath: dbPath, sources: srcA, syncBatchSize: 2 });
    await q1.sync();
    const firstPage = q1.events({ source: 'appA', limit: 1 });
    assert.equal(firstPage.items.length, 1);
    assert.equal(firstPage.items[0].args.id, '1');
    assert(firstPage.nextCursor);
    q1.close();

    // Adding sources requires allowSourceExpansion.
    assert.throws(() => new AvaQuery({ client: chain.client, databasePath: dbPath, sources: srcAB }), /configuration mismatch/);

    // Source expansion still rejects removal or modification of an existing source.
    assert.throws(
      () => new AvaQuery({ client: chain.client, databasePath: dbPath, sources: { appB: { address: addrB, abi: appAbiB } }, allowSourceExpansion: true }),
      /configuration mismatch/,
    );
    assert.throws(
      () => new AvaQuery({ client: chain.client, databasePath: dbPath, sources: { appA: { address: addrB, abi: appAbiA } }, allowSourceExpansion: true }),
      /configuration mismatch/,
    );

    // Interrupt backfill at block 5 and verify that the active configuration still names only the original source.
    chain.setFailOnBlockForB(5n);
    const q2 = new AvaQuery({ client: chain.client, databasePath: dbPath, sources: srcAB, syncBatchSize: 2, allowSourceExpansion: true });
    await assert.rejects(q2.sync(), /simulated mid-backfill outage/);
    assert.equal(q2.health().status, 'unavailable');
    q2.close();

    // Reopening with only the original sources is rejected during an unfinished backfill.
    assert.throws(
      () => new AvaQuery({ client: chain.client, databasePath: dbPath, sources: srcA }),
      /incomplete source expansion backfill/,
    );

    // After restart, backfill resumes and indexes appB's events at blocks 2, 5, and 7 once each.
    chain.setFailOnBlockForB(undefined);
    const q3 = new AvaQuery({ client: chain.client, databasePath: dbPath, sources: srcAB, syncBatchSize: 2, allowSourceExpansion: true });
    const synced = await q3.sync();
    assert.equal(synced.status, 'synced');
    assert.equal(synced.indexedBlock, '7');
    assert.deepEqual(q3.events({ source: 'appB' }).items.map(e => e.args.id), ['2', '5', '7']);
    // The pre-expansion cursor remains valid.
    const resumedPage = q3.events({ source: 'appA', after: firstPage.nextCursor, limit: 5 });
    assert.deepEqual(resumedPage.items.map(e => e.args.id), ['3']);

    // Advance the chain to index appA's block 8 event and appB's block 9 event.
    chain.setHead(9n);
    await q3.sync();
    assert.deepEqual(q3.events({ source: 'appA' }).items.map(e => e.args.id), ['1', '3', '8']);
    assert.deepEqual(q3.events({ source: 'appB' }).items.map(e => e.args.id), ['2', '5', '7', '9']);
    q3.close();

    // Subsequent reopen with finalized { appA, appB } works even without allowSourceExpansion flag.
    const q4 = new AvaQuery({ client: chain.client, databasePath: dbPath, sources: srcAB });
    await q4.sync();
    assert.deepEqual(q4.events({ source: 'appB' }).items.map(e => e.args.id), ['2', '5', '7', '9']);
    q4.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('buildAvaService keeps q_meta and t_meta consistent across crash-recovered incremental additionalSources expansion', async () => {
  const dir = await mkdtemp(resolve('.tmp/source-evo-srv-'));
  const dbPath = join(dir, 'service.sqlite');
  const chain = makeEvolutionChain(7n);
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const rawA = await account.signTransaction({ type: 'legacy', chainId: 31337, to: addrA, nonce: 0, gas: 21000n, gasPrice: 1n, data: '0x1234' });
  const rawB = await account.signTransaction({ type: 'legacy', chainId: 31337, to: addrB, nonce: 1, gas: 21000n, gasPrice: 1n, data: '0x5678' });

  try {
    // Start with appA only and submit tx to appA.
    const s1 = await buildAvaService({
      client: chain.client, sdk, databasePath: dbPath, token, syncBatchSize: 2,
      additionalSources: { appA: { address: addrA, abi: appAbiA } },
    });
    const txA = await s1.app.inject({
      method: 'POST', url: '/v1/transactions',
      headers: { authorization: `Bearer ${token}` },
      payload: { key: 'tx:a', serializedTransaction: rawA },
    });
    assert.equal(txA.statusCode, 200, txA.body);
    await s1.app.close();

    // An interrupted backfill leaves the relay's target set unchanged.
    chain.setFailOnBlockForB(5n);
    await assert.rejects(buildAvaService({
      client: chain.client, sdk, databasePath: dbPath, token, syncBatchSize: 2,
      allowSourceExpansion: true,
      additionalSources: { appA: { address: addrA, abi: appAbiA }, appB: { address: addrB, abi: appAbiB } },
    }), /simulated mid-backfill outage/);

    // Recovery startup completes backfill and expands t_meta.context targets atomically.
    chain.setFailOnBlockForB(undefined);
    const s2 = await buildAvaService({
      client: chain.client, sdk, databasePath: dbPath, token, syncBatchSize: 2,
      allowSourceExpansion: true,
      additionalSources: { appA: { address: addrA, abi: appAbiA }, appB: { address: addrB, abi: appAbiB } },
    });
    try {
      const eventsB = await s2.app.inject('/v1/events?source=appB');
      assert.equal(eventsB.statusCode, 200);
      assert.deepEqual(eventsB.json().items.map((e: { args: { id: string } }) => e.args.id), ['2', '5', '7']);
      // The relay preserves the old key and now accepts the new target.
      const priorTx = await s2.app.inject('/v1/transactions/tx:a');
      assert.equal(priorTx.statusCode, 200);
      assert.equal(priorTx.json().hash, keccak256(rawA));
      const txB = await s2.app.inject({
        method: 'POST', url: '/v1/transactions',
        headers: { authorization: `Bearer ${token}` },
        payload: { key: 'tx:b', serializedTransaction: rawB },
      });
      assert.equal(txB.statusCode, 200, txB.body);
      assert.equal(txB.json().hash, keccak256(rawB));
    } finally {
      await s2.app.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
