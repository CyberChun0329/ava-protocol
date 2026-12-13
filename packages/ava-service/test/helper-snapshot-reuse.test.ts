import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { test } from 'node:test';
import {
  createPublicClient, custom, decodeFunctionData, encodeAbiParameters, encodeEventTopics, encodeFunctionResult,
  keccak256, toHex, zeroAddress, zeroHash, type Abi, type AbiParameter, type Address, type Hex,
} from 'viem';
import {
  AvaSdk, AvaExtensions, avaAbis, avaExtensionAbis, correctionsAbi, executionAbi, type CoreAddresses,
} from '@ava-protocol/sdk';
import { buildAvaService } from '../src/server.ts';

const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const optional = { decisions: address(20), privacy: address(21) };
const correctionAddress = address(90), executionAddress = address(91);
const genesis = `0x${'11'.repeat(32)}` as Hex, block1 = `0x${'22'.repeat(32)}` as Hex;
const appId = keccak256(toHex('helper.service.app.v1'));
const token = 'helper-snapshot-reuse-token-at-least-32-chars';

function empty(p: AbiParameter): unknown {
  if (p.type.endsWith('[]')) return [];
  if ('components' in p) return Object.fromEntries(p.components.map(c => [c.name, empty(c)]));
  if (p.type === 'address') return zeroAddress;
  if (p.type === 'bool') return false;
  if (p.type === 'string') return '';
  if (p.type === 'bytes') return '0x';
  if (p.type.startsWith('bytes')) return `0x${'00'.repeat(Number(p.type.slice(5)))}`;
  return 0n;
}

const abis: Record<string, Abi> = {
  ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
  [optional.decisions.toLowerCase()]: avaExtensionAbis.decisions,
  [optional.privacy.toLowerCase()]: avaExtensionAbis.privacy,
  [correctionAddress.toLowerCase()]: correctionsAbi,
  [executionAddress.toLowerCase()]: executionAbi,
};

const reqEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestCreated')!;
const caseEvent = correctionsAbi.find(i => i.type === 'event' && i.name === 'CaseAccepted')!;
const block1Logs: unknown[] = [];
for (let i = 1; i <= 10; i++) {
  block1Logs.push({
    address: addresses.requests,
    topics: encodeEventTopics({ abi: [reqEvent], eventName: 'RequestCreated', args: { requestId: BigInt(i), recognisedStateId: 1n, appId } }),
    data: encodeAbiParameters([{ type: 'address' }], [address(50)]),
    blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, 'a')}`,
    transactionIndex: '0x0', logIndex: `0x${(i - 1).toString(16)}`, removed: false,
  });
  block1Logs.push({
    address: correctionAddress,
    topics: encodeEventTopics({ abi: [caseEvent], eventName: 'CaseAccepted', args: { caseId: BigInt(i), origin: addresses.requests, originCaseId: BigInt(i) } }),
    data: encodeAbiParameters([{ type: 'uint8' }], [1]),
    blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, 'b')}`,
    transactionIndex: '0x1', logIndex: `0x${(10 + i - 1).toString(16)}`, removed: false,
  });
}

test('startup and paged reads reuse immutable helpers only within the pinned snapshot', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'helper-srv-'));
  let counts: Record<string, number> = {};
  const pending = new Set<string>(), overlaps: string[][] = [];
  const bump = (k: string) => { counts[k] = (counts[k] ?? 0) + 1; };
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        bump(method);
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()];
        const { functionName, args = [] } = decodeFunctionData({ abi, data });
        bump(`fn:${functionName}`);
        pending.add(functionName); overlaps.push([...pending]);
        await setImmediate();
        pending.delete(functionName);
        const item = abi.find(i => i.type === 'function' && i.name === functionName)!;
        assert.equal(item.type, 'function');
        const vals = item.outputs.map(empty);
        let res: unknown = vals.length === 1 ? vals[0] : vals;
        const map: Record<string, unknown> = {
          APPLICATION_REGISTRY: addresses.applications, IDENTITY_REGISTRY: addresses.identities,
          AUTHORITY_MATRIX: addresses.authority, RULE_PACKAGE_REGISTRY: addresses.packages,
          EVIDENCE_REGISTRY: addresses.evidence, DISCLOSURE_REGISTRY: addresses.disclosure,
          GOVERNANCE_KERNEL: addresses.kernel, REQUEST_ALLOCATION: addresses.requests,
          CORRECTIONS: correctionAddress, EXECUTION: executionAddress,
          isAuthorisedSubject: false, isSplit: false,
        };
        if (functionName in map) res = map[functionName];
        else if (functionName === 'getRequest') res = { ...(res as object), id: args[0] };
        else if (functionName === 'getCase') res = { ...(res as object), id: args[0], origin: addresses.requests, input: { ...(res as any).input, appId } };
        return encodeFunctionResult({ abi, functionName, result: res });
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const extensions = new AvaExtensions(sdk, optional);
  const service = await buildAvaService({
    client, sdk, extensions, confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'), token,
  });
  try {
    // Startup verifies Core once and reuses the correction and execution helper addresses within one snapshot.
    assert.equal(counts['fn:CORRECTIONS'], 1, 'startup discovers CORRECTIONS once');
    assert.equal(counts['fn:EXECUTION'], 1, 'startup discovers EXECUTION once');
    assert.equal(counts.eth_getCode, 13, 'startup checks 9 Core + 2 helpers + 2 extensions code once');

    // A page of ten requests reads the execution helper address once and fetches requests and support concurrently.
    counts = {}; overlaps.length = 0;
    const reqPage = await service.app.inject(`/v1/requests?appId=${appId}&limit=10`);
    assert.equal(reqPage.statusCode, 200, reqPage.body);
    assert.equal(reqPage.json().items.length, 10);
    assert.equal(counts['fn:EXECUTION'], 1, '/v1/requests page discovers EXECUTION once for all 10 items');
    assert.ok(
      overlaps.some(names => names.includes('getRequest') && names.includes('validateCurrentSupport')),
      'request and support reads must overlap',
    );

    // Second /v1/requests call opens a fresh pinned scope (no persistent cache across requests).
    counts = {};
    const reqPage2 = await service.app.inject(`/v1/requests?appId=${appId}&limit=10`);
    assert.equal(reqPage2.statusCode, 200, reqPage2.body);
    assert.equal(counts['fn:EXECUTION'], 1, 'second /v1/requests opens a fresh helper scope');

    // A page of ten corrections reads the correction registry address once.
    counts = {};
    const corrPage = await service.app.inject(`/v1/corrections?appId=${appId}&limit=10`);
    assert.equal(corrPage.statusCode, 200, corrPage.body);
    assert.equal(corrPage.json().items.length, 10);
    assert.equal(counts['fn:CORRECTIONS'], 1, '/v1/corrections page discovers CORRECTIONS once for all 10 items');
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});
