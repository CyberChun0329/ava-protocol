import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createNetServer, type AddressInfo } from 'node:net';
import { chmod, link, mkdir, mkdtemp, readdir, rm, stat, unlink, writeFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';
import {
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  encodeFunctionResult,
  keccak256,
  parseAbi,
  toFunctionSelector,
  toHex,
  toRlp,
  zeroHash,
  type Abi,
  type AbiFunction,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  AvaExtensions,
  AvaReadError,
  AvaSdk,
  OffchainReceiptKind,
  avaAbis,
  avaExtensionAbis,
  correctionsAbi,
  decisionsAbi,
  executionAbi,
  explainDependenciesAbi,
  offchainAnchorAbi,
  requestsAbi,
  serializeSignedOffchainReceipt,
  signOffchainReceipt,
  type CoreAddresses,
  type OffchainReceipt,
} from '@ava-protocol/sdk';
import {
  generateTransferRecipientKey,
  LocalMaterialCustody,
  MaterialCustodyUnavailableError,
  openSealedTransfer,
} from '../src/custody.ts';
import { inspectAnvilState } from '../src/anvil-state.ts';
import { createBatchReaders, MULTICALL_CHUNK, resolveSettledSupports } from '../src/batch-readers.ts';
import { MAX_UINT256, parseUint256Decimal, parseUint256Hex } from '../src/chain-policy.ts';
import { mapBounded, mapChunksBounded, runBounded } from '../src/concurrency.ts';
import { stopProcess } from '../src/local-chain.ts';
import { resolveContainedProjectPath } from '../src/project-path.ts';
import { AvaOffchainStore, OffchainReceiptValidationError } from '../src/offchain-store.ts';
import { AvaQuery, QueryCursorError } from '../src/query.ts';
import { buildAvaService } from '../src/server.ts';
import { resolveSettledRead } from '../src/settled-read.ts';
import { createSigningReadDispatcher } from '../src/signing-read.ts';
import { assertArtifactCapacity, beginTestArtifacts } from '../src/test-artifacts.ts';
import { AvaTransactions, TransactionConflictError, TransactionValidationError } from '../src/transactions.ts';
import { defaultResult } from './_abi-defaults.ts';
import { execNode } from './_node-exec.ts';

const cliPath = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const TOKEN = 'hardening-regression-token-at-least-32-chars';
const SIGNER = privateKeyToAccount(generatePrivateKey());

const GENESIS = `0x${'11'.repeat(32)}` as Hex;
const BLOCK1 = `0x${'22'.repeat(32)}` as Hex;
const ZERO_BLOOM = `0x${'00'.repeat(256)}` as Hex;
const APP_ID = keccak256(toHex('hardening.regressions.app.v1'));
const WORKFLOW_KEY = keccak256(toHex('hardening.regressions.wf.v1'));
const AUTH_ID = keccak256(toHex('hardening.regressions.auth.v1'));
const ROLE_KEY = keccak256(toHex('hardening.regressions.role.v1'));
const ACTION_KEY = keccak256(toHex('hardening.regressions.action.v1'));

const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;

function fnSelector(abi: Abi, name: string): Hex {
  const item = abi.find((entry): entry is AbiFunction => entry.type === 'function' && entry.name === name);
  assert.ok(item, `missing selector fn ${name}`);
  return toFunctionSelector(item);
}

function makeCoreDeployment() {
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, addr(i + 1)]),
  ) as CoreAddresses;
  const corrections = addr(90);
  const execution = addr(91);
  const dependencies = addr(92);
  const delegation = addr(93);
  const decisions = addr(94);
  const offchainAnchor = addr(95);
  const multicall3 = addr(99);
  const links: Record<string, Address> = {
    APPLICATION_REGISTRY: addresses.applications,
    IDENTITY_REGISTRY: addresses.identities,
    AUTHORITY_MATRIX: addresses.authority,
    RULE_PACKAGE_REGISTRY: addresses.packages,
    EVIDENCE_REGISTRY: addresses.evidence,
    DISCLOSURE_REGISTRY: addresses.disclosure,
    GOVERNANCE_KERNEL: addresses.kernel,
    REQUEST_ALLOCATION: addresses.requests,
    CORRECTIONS: corrections,
    EXECUTION: execution,
    DEPENDENCIES: dependencies,
    DECISION_REGISTRY: decisions,
  };
  const abis: Record<string, Abi> = {
    ...Object.fromEntries(
      Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]]),
    ),
    [corrections.toLowerCase()]: correctionsAbi,
    [execution.toLowerCase()]: executionAbi,
    [dependencies.toLowerCase()]: explainDependenciesAbi,
    [delegation.toLowerCase()]: avaExtensionAbis.delegation,
    [decisions.toLowerCase()]: decisionsAbi,
    [offchainAnchor.toLowerCase()]: offchainAnchorAbi,
  };
  return { addresses, corrections, execution, dependencies, delegation, decisions, offchainAnchor, multicall3, links, abis };
}

describe('hardening regressions (isolated batch 1)', { concurrency: 4 }, () => {
test('/v1/requests/:id/explain flags ambiguity and refuses misattribution when multiple DecisionChosen logs follow delegated choose', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-explain-ambig-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const txHash = `0x${'ab'.repeat(32)}` as Hex;
  const delEvent = avaExtensionAbis.delegation.find(i => i.type === 'event' && i.name === 'DelegatedActionExecuted')!;
  const decEvent = decisionsAbi.find(i => i.type === 'event' && i.name === 'DecisionChosen')!;
  const reqCreatedEv = requestsAbi.find(i => i.type === 'event' && i.name === 'RequestCreated')!;
  const reqApprovedEv = requestsAbi.find(i => i.type === 'event' && i.name === 'RequestApproved')!;

  const chooseSelector = fnSelector(decisionsAbi, 'choose');
  const approveSelector = fnSelector(requestsAbi, 'approve');

  // Same-tx sequence:
  // log 9:  RequestCreated(7)
  // log 10: DelegatedActionExecuted(mandate=1, target=decisions, selector=choose)
  // log 11: DecisionChosen(decisionId=1, requestId=50)
  // log 12: DecisionChosen(decisionId=2, requestId=51)
  // log 13: DelegatedActionExecuted(mandate=2, target=requests, selector=approve)
  // log 14: RequestApproved(requestId=7)
  const block1Logs = [
    {
      address: dep.addresses.requests,
      topics: encodeEventTopics({ abi: [reqCreatedEv], eventName: 'RequestCreated', args: { requestId: 7n, recognisedStateId: 1n, appId: APP_ID } }),
      data: encodeAbiParameters([{ type: 'address' }], [SIGNER.address]),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0x9', removed: false,
    },
    {
      address: dep.delegation,
      topics: encodeEventTopics({
        abi: [delEvent],
        eventName: 'DelegatedActionExecuted',
        args: { mandateId: 1n, appId: APP_ID, principalSubjectId: AUTH_ID },
      }),
      data: encodeAbiParameters(
        [
          { type: 'address' }, { type: 'address' }, { type: 'address' }, { type: 'bytes4' },
          { type: 'bytes32' }, { type: 'uint32' },
        ],
        [SIGNER.address, addr(50), dep.decisions, chooseSelector, zeroHash, 1],
      ),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0xa', removed: false,
    },
    {
      address: dep.decisions,
      topics: encodeEventTopics({
        abi: [decEvent],
        eventName: 'DecisionChosen',
        args: { decisionId: 1n, requestId: 50n, optionKey: WORKFLOW_KEY },
      }),
      data: '0x',
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0xb', removed: false,
    },
    {
      address: dep.decisions,
      topics: encodeEventTopics({
        abi: [decEvent],
        eventName: 'DecisionChosen',
        args: { decisionId: 2n, requestId: 51n, optionKey: WORKFLOW_KEY },
      }),
      data: '0x',
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0xc', removed: false,
    },
    {
      address: dep.delegation,
      topics: encodeEventTopics({
        abi: [delEvent],
        eventName: 'DelegatedActionExecuted',
        args: { mandateId: 2n, appId: APP_ID, principalSubjectId: AUTH_ID },
      }),
      data: encodeAbiParameters(
        [
          { type: 'address' }, { type: 'address' }, { type: 'address' }, { type: 'bytes4' },
          { type: 'bytes32' }, { type: 'uint32' },
        ],
        [SIGNER.address, addr(51), dep.addresses.requests, approveSelector, zeroHash, 1],
      ),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0xd', removed: false,
    },
    {
      address: dep.addresses.requests,
      topics: encodeEventTopics({ abi: [reqApprovedEv], eventName: 'RequestApproved', args: { requestId: 7n, allocator: SIGNER.address } }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [AUTH_ID]),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0xe', removed: false,
    },
  ];

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const tag = (params as [string])[0];
          const isZero = tag === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            timestamp: isZero ? '0x3e8' : '0x3e9',
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash?.toLowerCase() === BLOCK1.toLowerCase() ? block1Logs : [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()];
          assert.ok(abi, `unexpected call target ${to}`);
          const { functionName, args = [] } = decodeFunctionData({ abi, data });
          if (functionName in dep.links) {
            return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
          }
          const base = defaultResult(abi, functionName);
          let res: unknown = base;
          if (functionName === 'getRequest' && to.toLowerCase() === dep.addresses.requests.toLowerCase()) {
            res = {
              ...(base as Record<string, unknown>),
              id: 7n,
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              packageId: 1n,
              creator: SIGNER.address,
              creatorAuthorityId: AUTH_ID,
              allocator: SIGNER.address,
              allocatorAuthorityId: AUTH_ID,
              input: {
                ...((base as Record<string, Record<string, unknown>>).input),
                recognisedStateId: 1n,
              },
            };
          } else if (functionName === 'getRecognisedState') {
            res = {
              ...(base as Record<string, unknown>),
              id: 1n,
              governedObjectId: 1n,
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              packageId: 1n,
              lastTransitionId: 1n,
            };
          } else if (functionName === 'getGovernedObject') {
            res = { ...(base as Record<string, unknown>), id: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n };
          } else if (functionName === 'getRecognisedStateTransition') {
            res = { ...(base as Record<string, unknown>), id: 1n, recognisedStateId: 1n };
          } else if (functionName === 'getApplication') {
            res = { ...(base as Record<string, unknown>), id: APP_ID, active: true };
          } else if (functionName === 'getRulePackage') {
            res = { ...(base as Record<string, unknown>), id: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY };
          } else if (functionName === 'getMandate') {
            res = { ...(base as Record<string, unknown>), id: args[0], appId: APP_ID, workflowKey: WORKFLOW_KEY, principalSubjectId: AUTH_ID, principalAccount: SIGNER.address, delegate: addr(51) };
          } else if (functionName === 'decisionRequestIdByExecution') {
            res = 50n;
          } else if (functionName === 'getDecision') {
            res = { ...(base as Record<string, unknown>), id: args[0], requestId: args[0] === 1n ? 50n : 51n, executionRequestId: args[0] === 1n ? 7n : 99n };
          } else if (functionName === 'validateCurrentSupport') {
            return '0x';
          }
          return encodeFunctionResult({ abi, functionName, result: res });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const extensions = new AvaExtensions(sdk, { delegation: dep.delegation, decisions: dep.decisions });
  const service = await buildAvaService({
    client,
    sdk,
    extensions,
    databasePath: join(dir, 'explain-ambig.sqlite'),
    token: TOKEN,
  });
  t.after(() => service.app.close());

  const res = await service.app.inject({
    method: 'GET',
    url: '/v1/requests/7/explain',
    headers: { host: '127.0.0.1' },
  });
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json() as {
    authorityChain: Array<{ role: string; delegation?: unknown }>;
    limitations: string[];
  };
  assert.equal(
    body.authorityChain.find(entry => entry.role === 'allocator')?.delegation,
    undefined,
    'ambiguous multiple DecisionChosen matches must not misattribute allocator delegation to mandate #2',
  );
  assert.ok(
    body.limitations.some(l => l.includes('Delegated execution attribution for RequestApproved') && l.includes('could not be uniquely determined')),
    `expected RequestApproved ambiguity limitation, got: ${JSON.stringify(body.limitations)}`,
  );
});
});

test('/v1/requests/:id/explain fails closed instead of returning 503 for malformed or zero mandateId values', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-explain-mandate-id-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const txHash = `0x${'cd'.repeat(32)}` as Hex;
  const delEvent = avaExtensionAbis.delegation.find(i => i.type === 'event' && i.name === 'DelegatedActionExecuted')!;
  const reqCreatedEv = requestsAbi.find(i => i.type === 'event' && i.name === 'RequestCreated')!;
  const createSelector = fnSelector(requestsAbi, 'createRequest');

  const block1Logs = [
    {
      address: dep.delegation,
      topics: encodeEventTopics({
        abi: [delEvent],
        eventName: 'DelegatedActionExecuted',
        args: { mandateId: 42n, appId: APP_ID, principalSubjectId: AUTH_ID },
      }),
      data: encodeAbiParameters(
        [
          { type: 'address' }, { type: 'address' }, { type: 'address' }, { type: 'bytes4' },
          { type: 'bytes32' }, { type: 'uint32' },
        ],
        [SIGNER.address, addr(50), dep.addresses.requests, createSelector, zeroHash, 1],
      ),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
    {
      address: dep.addresses.requests,
      topics: encodeEventTopics({ abi: [reqCreatedEv], eventName: 'RequestCreated', args: { requestId: 7n, recognisedStateId: 1n, appId: APP_ID } }),
      data: encodeAbiParameters([{ type: 'address' }], [SIGNER.address]),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: txHash, transactionIndex: '0x0', logIndex: '0x1', removed: false,
    },
  ];

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const tag = (params as [string])[0];
          const isZero = tag === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            timestamp: isZero ? '0x3e8' : '0x3e9',
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash?.toLowerCase() === BLOCK1.toLowerCase() ? block1Logs : [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()];
          assert.ok(abi, `unexpected call target ${to}`);
          const { functionName, args = [] } = decodeFunctionData({ abi, data });
          if (functionName in dep.links) {
            return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
          }
          const base = defaultResult(abi, functionName);
          let res: unknown = base;
          if (functionName === 'getRequest' && to.toLowerCase() === dep.addresses.requests.toLowerCase()) {
            res = {
              ...(base as Record<string, unknown>),
              id: 7n,
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              packageId: 1n,
              creator: SIGNER.address,
              creatorAuthorityId: AUTH_ID,
              input: {
                ...((base as Record<string, Record<string, unknown>>).input),
                recognisedStateId: 1n,
              },
            };
          } else if (functionName === 'getRecognisedState') {
            res = {
              ...(base as Record<string, unknown>),
              id: 1n,
              governedObjectId: 1n,
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              packageId: 1n,
              lastTransitionId: 1n,
            };
          } else if (functionName === 'getGovernedObject') {
            res = { ...(base as Record<string, unknown>), id: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n };
          } else if (functionName === 'getRecognisedStateTransition') {
            res = { ...(base as Record<string, unknown>), id: 1n, recognisedStateId: 1n };
          } else if (functionName === 'getApplication') {
            res = { ...(base as Record<string, unknown>), id: APP_ID, active: true };
          } else if (functionName === 'getRulePackage') {
            res = { ...(base as Record<string, unknown>), id: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY };
          } else if (functionName === 'getMandate') {
            res = {
              ...(base as Record<string, unknown>),
              id: args[0],
              appId: APP_ID,
              workflowKey: WORKFLOW_KEY,
              principalSubjectId: AUTH_ID,
              principalAccount: SIGNER.address,
              delegate: SIGNER.address,
              target: dep.addresses.requests,
              maxUses: 1,
              usedCount: 1,
              allowOffchainReceipts: false,
            };
          } else if (functionName === 'isMandateActive') {
            res = true;
          } else if (functionName === 'validateCurrentSupport') {
            return '0x';
          }
          return encodeFunctionResult({ abi, functionName, result: res });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const extensions = new AvaExtensions(sdk, { delegation: dep.delegation, decisions: dep.decisions });
  const service = await buildAvaService({
    client,
    sdk,
    extensions,
    databasePath: join(dir, 'explain-mandate-id.sqlite'),
    token: TOKEN,
  });
  t.after(() => service.app.close());

  const originalSourceEventsAtBlock = AvaQuery.prototype.sourceEventsAtBlock;
  let injectedMandateId: unknown = 42n;
  AvaQuery.prototype.sourceEventsAtBlock = function patched(source, event, blockNumber, limit, transactionHash) {
    const res = originalSourceEventsAtBlock.call(this, source, event, blockNumber, limit, transactionHash);
    if (source === 'delegation' && event === 'DelegatedActionExecuted') {
      return {
        ...res,
        items: res.items.map(item => ({
          ...item,
          args: { ...item.args, mandateId: injectedMandateId },
        })),
      };
    }
    return res;
  };
  t.after(() => { AvaQuery.prototype.sourceEventsAtBlock = originalSourceEventsAtBlock; });

  for (const [label, value, expectedMandateId] of [
    ['positive bigint', 42n, '42'],
    ['positive safe integer', 42, '42'],
    ['null', null, undefined],
    ['non-decimal string', 'abc', undefined],
    ['empty string', '', undefined],
    ['zero string', '0', undefined],
    ['leading-zero string', '01', undefined],
    ['zero number', 0, undefined],
    ['negative number', -1, undefined],
    ['float number', 1.5, undefined],
    ['unsafe integer', Number.MAX_SAFE_INTEGER + 1, undefined],
    ['zero bigint', 0n, undefined],
    ['negative bigint', -1n, undefined],
    ['overflow bigint', MAX_UINT256 + 1n, undefined],
  ] as const) {
    injectedMandateId = value;
    const res = await service.app.inject({
      method: 'GET',
      url: '/v1/requests/7/explain',
      headers: { host: '127.0.0.1' },
    });
    assert.equal(res.statusCode, 200, `${label}: ${res.body}`);
    const body = res.json() as {
      authorityChain: Array<{ role: string; delegation?: { mandateId?: string } }>;
      limitations: string[];
    };
    const creator = body.authorityChain.find(entry => entry.role === 'creator');
    if (expectedMandateId !== undefined) {
      assert.equal(creator?.delegation?.mandateId, expectedMandateId, label);
    } else {
      assert.equal(creator?.delegation, undefined, label);
      assert.ok(
        body.limitations.some(l => l.includes('Delegated execution attribution for RequestCreated at block 1 could not be uniquely determined from logs.')),
        `${label}: expected fail-closed limitation, got ${JSON.stringify(body.limitations)}`,
      );
    }
  }
});

describe('hardening regressions (isolated batch 1b)', { concurrency: 4 }, () => {

test('AvaQuery.sync skips LOG0 logs with empty topics when ABI defines no anonymous events', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-log0-sync-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const targetAddr = addr(42);
  const abi = parseAbi(['event Ping(uint256 indexed id)']);
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          if (filter.blockHash?.toLowerCase() === BLOCK1.toLowerCase()) {
            return [{
              address: targetAddr,
              topics: [],
              data: '0x1234',
              blockNumber: '0x1',
              blockHash: BLOCK1,
              transactionHash: `0x${'cc'.repeat(32)}`,
              transactionIndex: '0x0',
              logIndex: '0x0',
              removed: false,
            }];
          }
          return [];
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const query = new AvaQuery({
    client,
    databasePath: join(dir, 'log0.sqlite'),
    sources: { app: { address: targetAddr, abi } },
  });
  t.after(() => query.close());

  const health = await query.sync();
  assert.equal(health.status, 'synced');
  assert.equal(health.indexedBlock, '1');
  assert.equal(query.events().items.length, 0);
});

test('buildAvaService supports :memory: databasePath without chmod ENOENT leak', async t => {
  const dep = makeCoreDeployment();
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x0';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          return { number: '0x0', hash: GENESIS, parentHash: zeroHash, timestamp: '0x3e8', logsBloom: ZERO_BLOOM, transactions: [] };
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses: dep.addresses }),
    databasePath: ':memory:',
    token: TOKEN,
  });
  t.after(() => service.app.close());

  const health = await service.app.inject({ method: 'GET', url: '/health', headers: { host: '127.0.0.1' } });
  assert.equal(health.statusCode, 200);
});

test('CLI closes service stores and truncates WAL if app.listen fails with EADDRINUSE', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-cli-listen-fail-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const tokenPath = resolve(dir, 'relay.token');
  await writeFile(tokenPath, `${TOKEN}\n`);
  const dep = makeCoreDeployment();

  // Occupy a port so cli.ts app.listen fails with EADDRINUSE after buildAvaService succeeds.
  const blocker = createNetServer();
  blocker.listen(0, '127.0.0.1');
  await once(blocker, 'listening');
  t.after(() => new Promise<void>(r => blocker.close(() => r())));
  const occupiedPort = (blocker.address() as AddressInfo).port;

  const rpcServer = createHttpServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { id: number; method: string; params?: unknown[] };
    let result: unknown;
    if (body.method === 'eth_chainId') result = '0x7a69';
    else if (body.method === 'eth_getCode') result = '0x6000';
    else if (body.method === 'eth_blockNumber') result = '0x1';
    else if (body.method === 'eth_getLogs') result = [];
    else if (body.method === 'eth_getBlockByNumber') {
      const isZero = (body.params?.[0] as string) === '0x0';
      result = { number: isZero ? '0x0' : '0x1', hash: isZero ? GENESIS : BLOCK1, parentHash: isZero ? zeroHash : GENESIS, transactions: [] };
    } else if (body.method === 'eth_call') {
      const call = body.params?.[0] as { to: Address; data: Hex };
      const abi = dep.abis[call.to.toLowerCase()]!;
      const { functionName } = decodeFunctionData({ abi, data: call.data });
      result = encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
    }
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }));
  });
  rpcServer.listen(0, '127.0.0.1');
  await once(rpcServer, 'listening');
  t.after(() => new Promise<void>(r => rpcServer.close(() => r())));

  const dbPath = resolve(dir, 'listen-fail.sqlite');
  await writeFile(resolve(dir, 'cfg.json'), JSON.stringify({
    rpcUrl: `http://127.0.0.1:${(rpcServer.address() as AddressInfo).port}`,
    tokenPath,
    databasePath: dbPath,
    port: occupiedPort,
    deployment: { chainId: 31337, addresses: dep.addresses },
  }));

  const child = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), cliPath, 'cfg.json'], {
    cwd: dir,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
  const [exitCode] = await once(child, 'exit') as [number | null];
  assert.notEqual(exitCode, 0);
  assert.match(stderr, /EADDRINUSE/);

  let walSize = 0;
  try {
    walSize = (await stat(`${dbPath}-wal`)).size;
  } catch (err) {
    assert.equal((err as NodeJS.ErrnoException).code, 'ENOENT');
  }
  assert.equal(walSize, 0, 'WAL must be absent or truncated to 0 bytes after app.listen failure');
});

test('POST /v1/offchain/receipts retries direct read on undecoded subcall revert and returns 400', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-offchain-revert-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  let subjectCalls = 0;
  let onErrorCalls = 0;

  const evalCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = dep.abis[to.toLowerCase()]!;
    const { functionName } = decodeFunctionData({ abi, data });
    if (functionName in dep.links) {
      return { ok: true, data: encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! }) };
    }
    if (functionName === 'isAuthorisedSubject') {
      return { ok: true, data: encodeFunctionResult({ abi, functionName, result: true }) };
    }
    if (functionName === 'isReceiptRevoked') {
      return { ok: true, data: encodeFunctionResult({ abi, functionName, result: false }) };
    }
    if (functionName === 'materializedIdByDigest') {
      return { ok: true, data: encodeFunctionResult({ abi, functionName, result: 0n }) };
    }
    if (functionName === 'requireActiveSubjectReference') {
      return { ok: false, data: '0x12345678' };
    }
    if (functionName === 'getVerifiedPackageContext') {
      return {
        ok: true,
        data: encodeFunctionResult({
          abi,
          functionName,
          result: {
            packageId: 1n,
            appId: APP_ID,
            workflowKey: WORKFLOW_KEY,
            version: 1n,
            compatibilityKey: zeroHash,
            authorityId: AUTH_ID,
          },
        }),
      };
    }
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: defaultResult(abi, functionName) }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            timestamp: '0x6553f100',
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const r = evalCall(to, data);
          if (!r.ok) {
            subjectCalls += 1;
            // First attempt returns a non-code-3 undecoded revert; direct retry returns RPC code 3 revert.
            if (subjectCalls === 1) {
              throw { code: -32603, message: 'execution reverted', data: r.data };
            }
            throw { code: 3, message: 'execution reverted', data: r.data };
          }
          return r.data;
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const service = await buildAvaService({
    client,
    sdk,
    databasePath: join(dir, 'offchain-revert.sqlite'),
    token: TOKEN,
    enableOffchainReceipts: true,
    offchainAnchorAddress: dep.offchainAnchor,
    onError: () => { onErrorCalls += 1; },
  });
  t.after(() => service.app.close());

  const receipt: OffchainReceipt = {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: keccak256(toHex('hardening.regressions.subject.v1')),
    commitment: keccak256(toHex('offchain-revert-commit')),
    scopeHash: keccak256(toHex('offchain-revert-scope')),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('offchain-revert-nonce')),
    uri: 'ava://offchain/revert-retry',
  };
  const signed = await signOffchainReceipt(SIGNER, { chainId: 31337, verifyingContract: dep.offchainAnchor }, receipt);

  const res = await service.app.inject({
    method: 'POST',
    url: '/v1/offchain/receipts',
    headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    payload: {
      receipt: {
        ...signed,
        receipt: {
          ...signed.receipt,
          packageId: signed.receipt.packageId.toString(),
          issuedAt: signed.receipt.issuedAt.toString(),
          expiresAt: signed.receipt.expiresAt.toString(),
        },
      },
    },
  });
  assert.equal(res.statusCode, 400, `expected 400 invalid_offchain_receipt, got ${res.statusCode}: ${res.body}`);
  assert.deepEqual(res.json(), { error: 'invalid_offchain_receipt' });
  assert.equal(subjectCalls, 2, 'should retry direct read once to verify EVM revert');
  assert.equal(onErrorCalls, 0, 'contract revert must not invoke onError');
});

test('AvaTransactions.submit rejects local sender/nonce conflict before firing any RPCs even during RPC outage', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-tx-nonce-conflict-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const target = addr(1);
  let rpcOutage = false;
  let rpcCountAfterOutage = 0;

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (rpcOutage) {
          rpcCountAfterOutage += 1;
          throw new Error('RPC unavailable');
        }
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_getBlockByNumber') {
          return { number: '0x0', hash: GENESIS, parentHash: zeroHash, transactions: [] };
        }
        if (method === 'eth_sendRawTransaction') return keccak256((params as [Hex])[0]);
        if (method === 'eth_getTransactionReceipt') return null;
        if (method === 'eth_getTransactionByHash') return { hash: (params as [Hex])[0] };
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const relay = new AvaTransactions({
    client,
    databasePath: join(dir, 'tx-nonce-conflict.sqlite'),
    allowedTargets: [target],
  });
  t.after(() => relay.close());

  const tx1 = await SIGNER.signTransaction({
    chainId: 31337, to: target, nonce: 0, gas: 21_000n, maxFeePerGas: 100n, maxPriorityFeePerGas: 10n, type: 'eip1559',
  });
  const tx2 = await SIGNER.signTransaction({
    chainId: 31337, to: target, nonce: 0, gas: 21_000n, maxFeePerGas: 200n, maxPriorityFeePerGas: 20n, type: 'eip1559',
  });

  await relay.submit('k1', tx1);

  rpcOutage = true;
  await assert.rejects(
    relay.submit('k2', tx2),
    err => err instanceof TransactionConflictError,
  );
  assert.equal(rpcCountAfterOutage, 0, 'guaranteed local nonce conflict must not issue any RPC calls');
});

test('/v1/recognitions/:id/impact aborts remaining dependency RPC chunks when client disconnects', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-impact-abort-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const objEv = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'GovernedObjectRegistered')!;
  const stateEv = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;

  const block1Logs: Record<string, unknown>[] = [
    {
      address: dep.addresses.kernel,
      topics: encodeEventTopics({ abi: [stateEv], eventName: 'RecognisedStateFormed', args: { id: 1n, governedObjectId: 1n, appId: APP_ID } }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, 1n, SIGNER.address],
      ),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: `0x${'d1'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
  ];
  // 20 downstream candidate objects (> fallback concurrency 8) so multiple waves of getDependencies run.
  for (let i = 2; i <= 21; i++) {
    block1Logs.push({
      address: dep.addresses.kernel,
      topics: encodeEventTopics({ abi: [objEv], eventName: 'GovernedObjectRegistered', args: { id: BigInt(i), appId: APP_ID, objectTypeKey: WORKFLOW_KEY } }),
      data: encodeAbiParameters(
        [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }],
        [zeroHash, 0n, AUTH_ID, 1n, AUTH_ID, SIGNER.address],
      ),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: `0x${i.toString(16).padStart(64, 'e')}`, transactionIndex: '0x0', logIndex: toHex(i), removed: false,
    });
  }

  let getDependenciesCalls = 0;
  let releaseFirstWave!: () => void;
  const firstWaveStarted = new Promise<void>(resolveReady => {
    releaseFirstWave = resolveReady;
  });
  let unblockWave!: () => void;
  const waveGate = new Promise<void>(r => { unblockWave = r; });

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return { number: isZero ? '0x0' : '0x1', hash: isZero ? GENESIS : BLOCK1, parentHash: isZero ? zeroHash : GENESIS, logsBloom: ZERO_BLOOM, transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash?.toLowerCase() === BLOCK1.toLowerCase() ? block1Logs : [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          if (functionName in dep.links) {
            return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
          }
          if (functionName === 'getRecognisedState') {
            const base = defaultResult(abi, functionName) as Record<string, unknown>;
            return encodeFunctionResult({
              abi,
              functionName,
              result: { ...base, id: 1n, governedObjectId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n, lastTransitionId: 1n },
            });
          }
          if (functionName === 'getDependencies') {
            getDependenciesCalls += 1;
            if (getDependenciesCalls === 1) releaseFirstWave();
            await waveGate;
            return encodeFunctionResult({ abi, functionName, result: [] });
          }
          return encodeFunctionResult({ abi, functionName, result: defaultResult(abi, functionName) });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses: dep.addresses }),
    databasePath: join(dir, 'impact-abort.sqlite'),
    token: TOKEN,
    readFreshness: 'cached',
  });
  await service.app.listen({ host: '127.0.0.1', port: 0 });
  t.after(() => { unblockWave(); return service.app.close(); });

  const origin = service.app.listeningOrigin;
  const ac = new AbortController();
  const pendingFetch = fetch(`${origin}/v1/recognitions/1/impact`, { signal: ac.signal }).catch(() => {});

  await firstWaveStarted;
  // Abort client connection while wave 1 (8 concurrent calls) is in flight; remaining chunks must not start.
  ac.abort();
  await pendingFetch;
  await new Promise(r => setTimeout(r, 50));
  unblockWave();
  await new Promise(r => setTimeout(r, 80));

  assert.ok(
    getDependenciesCalls < 20,
    `expected client abort to cancel remaining dependency chunks, but all ${getDependenciesCalls}/20 getDependencies calls ran`,
  );
});

test('callCustody converts synchronous spawn failure into MaterialCustodyUnavailableError', async () => {
  await assert.rejects(
    generateTransferRecipientKey({
      recipientKeyFile: 'recipient.json',
      custodyBin: process.execPath,
      // Null byte in cwd causes Node child_process.spawn to throw synchronously (ERR_INVALID_ARG_VALUE).
      rootDirectory: '/tmp/\0invalid-custody-root',
    }),
    err => err instanceof MaterialCustodyUnavailableError
      && err.name === 'DraftCustodyUnavailableError'
      && err.message === 'Draft custody request failed (E_CUSTODY)',
  );
});

test('createSigningReadDispatcher preserves `this` receiver when calling client.request', async () => {
  const actor = addr(10);
  const target = addr(20);
  class ClassBasedClient {
    readonly chainHex = '0x7a69';
    async request(this: ClassBasedClient, args: { method: string }): Promise<unknown> {
      assert.equal(args.method, 'eth_chainId');
      return this.chainHex;
    }
  }
  const client = new ClassBasedClient() as unknown as Pick<PublicClient, 'request'>;
  const dispatch = createSigningReadDispatcher({ client, allowedTargets: [target] });
  assert.deepEqual(await dispatch(actor, { method: 'eth_chainId' }), { result: '0x7a69' });
});

test('HEAD /health and HEAD /metrics do not require bearer auth', async t => {
  const dep = makeCoreDeployment();
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x0';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          return { number: '0x0', hash: GENESIS, parentHash: zeroHash, logsBloom: ZERO_BLOOM, transactions: [] };
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const dir = await mkdtemp(resolve(tmpdir(), 'ava-head-auth-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses: dep.addresses }),
    databasePath: join(dir, 'head-auth.sqlite'),
    token: TOKEN,
    requireAuthOnReads: false,
    enableMetricsEndpoint: true,
  });
  t.after(() => service.app.close());

  const headHealth = await service.app.inject({ method: 'HEAD', url: '/health', headers: { host: '127.0.0.1' } });
  assert.equal(headHealth.statusCode, 200);
  const headMetrics = await service.app.inject({ method: 'HEAD', url: '/metrics', headers: { host: '127.0.0.1' } });
  assert.equal(headMetrics.statusCode, 200);
  const postSync = await service.app.inject({ method: 'POST', url: '/v1/sync', headers: { host: '127.0.0.1' } });
  assert.equal(postSync.statusCode, 401);
});

test('stopProcess escalates to SIGKILL if child ignores SIGTERM', async t => {
  const child = spawn(
    process.execPath,
    ['-e', "process.on('SIGTERM', () => {}); console.log('ready'); setInterval(() => {}, 1000);"],
    { stdio: ['ignore', 'pipe', 'ignore'] },
  );
  t.after(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); });

  await new Promise<void>((resolveReady, rejectReady) => {
    child.stdout!.once('data', () => resolveReady());
    child.once('exit', () => rejectReady(new Error('child exited unexpectedly')));
  });

  const outcome = await Promise.race([
    (stopProcess as (proc: typeof child, graceMs?: number) => Promise<void>)(child, 150).then(() => 'stopped' as const),
    new Promise<'timeout'>(r => setTimeout(() => r('timeout'), 1500)),
  ]);
  assert.equal(outcome, 'stopped', 'stopProcess must escalate to SIGKILL instead of hanging forever');
  assert.equal(child.signalCode, 'SIGKILL');
});

test('CLI startup errors before buildAvaService redact tokenPath and malformed rpcUrl credentials', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-cli-redact-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const secretTokenName = 'super-secret-token-path-xyz987.tok';
  const cfgMissingToken = resolve(dir, 'missing-token.json');
  const validTokenPath = resolve(dir, 'ok.token');
  const cfgBadRpc = resolve(dir, 'bad-rpc.json');
  await Promise.all([
    writeFile(cfgMissingToken, JSON.stringify({
      rpcUrl: 'http://127.0.0.1:8545',
      tokenPath: resolve(dir, secretTokenName),
      databasePath: resolve(dir, 'a.sqlite'),
      deployment: { chainId: 31337, addresses: dep.addresses },
    })),
    writeFile(validTokenPath, `${TOKEN}\n`),
    writeFile(cfgBadRpc, JSON.stringify({
      rpcUrl: 'https://user:topSecretRpcPass42@bad host',
      tokenPath: validTokenPath,
      databasePath: resolve(dir, 'b.sqlite'),
      deployment: { chainId: 31337, addresses: dep.addresses },
    })),
  ]);
  const tsxImport = import.meta.resolve('tsx');
  const [res1, res2] = await Promise.all([
    execNode(['--import', tsxImport, cliPath, 'missing-token.json'], { cwd: dir }),
    execNode(['--import', tsxImport, cliPath, 'bad-rpc.json'], { cwd: dir }),
  ]);
  assert.notEqual(res1.status, 0);
  assert.match(res1.stderr, /ava_service_startup_error/);
  assert.doesNotMatch(res1.stderr, new RegExp(secretTokenName));
  assert.notEqual(res2.status, 0);
  assert.match(res2.stderr, /ava_service_startup_error/);
  assert.doesNotMatch(res2.stderr, /topSecretRpcPass42/);
});

test('resolveContainedProjectPath fails closed with errorMessage on non-ENOENT lstat errors (EACCES)', async t => {
  if (process.getuid?.() === 0) {
    t.skip('EACCES test requires non-root user');
    return;
  }
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-path-eacces-'));
  const locked = resolve(dir, 'locked');
  await mkdir(locked, { recursive: true });
  await writeFile(resolve(locked, 'secret.json'), '{}');
  await chmod(locked, 0o000);
  t.after(async () => {
    await chmod(locked, 0o700).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  });

  const probe = await execNode(
    [
      '--import', import.meta.resolve('tsx'),
      '--input-type=module',
      '-e',
      `import assert from 'node:assert/strict';
       import { resolveContainedProjectPath } from ${JSON.stringify(fileURLToPath(new URL('../src/project-path.ts', import.meta.url)))};
       await assert.rejects(
         resolveContainedProjectPath('locked/secret.json', 'CONTAINMENT_FAILED'),
         err => err instanceof Error && err.message === 'CONTAINMENT_FAILED',
       );`,
    ],
    { cwd: dir },
  );
  assert.equal(probe.status, 0, probe.stderr);
});

test('AvaQuery.recognisedStateIdsFormedForObjects bounds rows per object in SQL without dynamic statement churn', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-bfs-batch-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const kernelAddr = addr(7);
  const stateEv = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const block1Logs: Record<string, unknown>[] = [];
  const block2Logs: Record<string, unknown>[] = [];
  let logIndex = 0;
  // Object 10 gets 18 formed states (> 16 cap) in block 1; Object 11 gets 2 in block 1 and 1 in block 2; Object 12 gets 0.
  for (let s = 1; s <= 18; s++) {
    block1Logs.push({
      address: kernelAddr,
      topics: encodeEventTopics({ abi: [stateEv], eventName: 'RecognisedStateFormed', args: { id: BigInt(s), governedObjectId: 10n, appId: APP_ID } }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, BigInt(s), SIGNER.address],
      ),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: `0x${'a1'.repeat(32)}`, transactionIndex: '0x0', logIndex: toHex(logIndex++), removed: false,
    });
  }
  for (const s of [100n, 101n]) {
    block1Logs.push({
      address: kernelAddr,
      topics: encodeEventTopics({ abi: [stateEv], eventName: 'RecognisedStateFormed', args: { id: s, governedObjectId: 11n, appId: APP_ID } }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, s, SIGNER.address],
      ),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: `0x${'a2'.repeat(32)}`, transactionIndex: '0x0', logIndex: toHex(logIndex++), removed: false,
    });
  }
  const block2 = `0x${'33'.repeat(32)}` as Hex;
  block2Logs.push({
    address: kernelAddr,
    topics: encodeEventTopics({ abi: [stateEv], eventName: 'RecognisedStateFormed', args: { id: 102n, governedObjectId: 11n, appId: APP_ID } }),
    data: encodeAbiParameters(
      [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
      [1n, 1, 1, 102n, SIGNER.address],
    ),
    blockNumber: '0x2', blockHash: block2, transactionHash: `0x${'a3'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x0', removed: false,
  });

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x2';
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [string])[0]);
          const hash = n === 0n ? GENESIS : n === 1n ? BLOCK1 : block2;
          const parentHash = n === 0n ? zeroHash : n === 1n ? GENESIS : BLOCK1;
          return { number: toHex(n), hash, parentHash, logsBloom: ZERO_BLOOM, transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          if (filter.blockHash?.toLowerCase() === BLOCK1.toLowerCase()) return block1Logs;
          if (filter.blockHash?.toLowerCase() === block2.toLowerCase()) return block2Logs;
          return [];
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const query = new AvaQuery({
    client,
    databasePath: join(dir, 'bfs.sqlite'),
    sources: { kernel: { address: kernelAddr, abi: avaAbis.kernel } },
  });
  t.after(() => query.close());
  await query.sync();

  const stmtCacheBefore = (query as unknown as { stmtCache: Map<string, unknown> }).stmtCache.size;
  const bounded = query.recognisedStateIdsFormedForObjects([10n, 11n, 12n, 10n], 1n, 16);
  const unbounded = query.recognisedStateIdsFormedForObjects([10n, 11n], undefined, 16);
  const stmtCacheAfter = (query as unknown as { stmtCache: Map<string, unknown> }).stmtCache.size;
  assert.equal(stmtCacheAfter, stmtCacheBefore, 'batched formed-state lookup must use static statements without churning dynamic stmtCache');

  assert.equal(bounded.size, 3);
  const res10 = bounded.get(10n)!;
  assert.equal(res10.truncated, true);
  assert.deepEqual(res10.items, Array.from({ length: 16 }, (_, i) => BigInt(i + 1)));
  const res11Bounded = bounded.get(11n)!;
  assert.equal(res11Bounded.truncated, false);
  assert.deepEqual(res11Bounded.items, [100n, 101n]);
  const res12 = bounded.get(12n)!;
  assert.equal(res12.truncated, false);
  assert.deepEqual(res12.items, []);

  assert.deepEqual(unbounded.get(11n)!.items, [100n, 101n, 102n]);
});

test('AvaQuery range mode pushes trailing 1-block window slices to blockHash-pinned fallback', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-range-single-block-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const targetAddr = addr(42);
  const abi = parseAbi(['event Ping(uint256 indexed id)']);
  const rangeCalls: [bigint, bigint][] = [];
  const blockHashCalls: Hex[] = [];
  const bh = (n: bigint) => toHex(n + 1n, { size: 32 });

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x4'; // blocks 0..4 (5 blocks total)
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [string])[0]);
          return { number: toHex(n), hash: bh(n), parentHash: n === 0n ? zeroHash : bh(n - 1n), logsBloom: ZERO_BLOOM, transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex; fromBlock?: Hex; toBlock?: Hex }];
          if (filter.blockHash) {
            blockHashCalls.push(filter.blockHash);
            return [];
          }
          const from = BigInt(filter.fromBlock!);
          const to = BigInt(filter.toBlock!);
          rangeCalls.push([from, to]);
          // Force bisection down to effectiveRangeSpan=2 for any range > 2 blocks.
          if (to - from + 1n > 2n) {
            throw { code: -32602, message: 'block range exceeds max' };
          }
          return [];
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const query = new AvaQuery({
    client,
    databasePath: join(dir, 'range-single-block.sqlite'),
    sources: { app: { address: targetAddr, abi } },
    syncBatchSize: 5,
    logFetchMode: 'range',
  });
  t.after(() => query.close());

  const health = await query.sync();
  assert.equal(health.status, 'synced');
  assert.equal(health.indexedBlock, '4');
  // No single-block number-based range getLogs call should ever be issued.
  assert.equal(
    rangeCalls.some(([from, to]) => from === to),
    false,
    `expected zero 1-block number-based range calls, got: ${JSON.stringify(rangeCalls.map(([from, to]) => [from.toString(), to.toString()]))}`,
  );
  // Trailing 1-block slice (block 4) must be fetched via blockHash-pinned getLogs.
  assert.ok(blockHashCalls.some(h => h.toLowerCase() === bh(4n).toLowerCase()));
});

test('openSealedTransfer rejects unstable receipt getters and reads envelopeBase64 getter at most once', async () => {
  let receiptReads = 0;
  let envelopeReads = 0;
  const validReceipt = {
    appId: `0x${'01'.repeat(32)}`,
    caseId: `0x${'02'.repeat(32)}`,
    ciphertextHash: `0x${'03'.repeat(32)}`,
    materialClass: `0x${'04'.repeat(32)}`,
    policyId: 1,
    resourceId: `0x${'05'.repeat(32)}`,
    uri: `ava-private:v1:${'05'.repeat(32)}`,
  };
  const flippingTransfer: Record<string, unknown> = {
    version: 1,
    suite: 'x25519-mlkem768',
    recipientKeyId: `0x${'11'.repeat(32)}`,
    x25519EphemeralPublicKeyBase64: 'A'.repeat(44),
    mlkem768CiphertextBase64: 'A'.repeat(1452),
    wrapNonceBase64: 'A'.repeat(16),
    wrappedContentKeyBase64: 'A'.repeat(64),
  };
  Object.defineProperty(flippingTransfer, 'receipt', {
    enumerable: true,
    get() {
      receiptReads += 1;
      return receiptReads === 1 ? { ...validReceipt } : null;
    },
  });
  Object.defineProperty(flippingTransfer, 'envelopeBase64', {
    enumerable: true,
    get() {
      envelopeReads += 1;
      return 'AAAA';
    },
  });

  await assert.rejects(
    openSealedTransfer({ recipientKeyFile: 'k.json' }, flippingTransfer as never),
    err => err instanceof MaterialCustodyUnavailableError,
  );
  assert.equal(receiptReads, 2, 'unstable receipt getter must be detected and rejected');
  assert.equal(envelopeReads, 0, 'envelopeBase64 must not be read after unstable receipt rejection');
});

test('resolveSettledRead returns value on success and retries direct on undecoded revert', async () => {
  const ok = await resolveSettledRead({ status: 'success', result: 42n }, async () => 0n);
  assert.deepEqual(ok, { ok: true, value: 42n });

  const client = createPublicClient({
    transport: custom({
      request: async () => {
        throw { code: -32603, message: 'execution reverted', data: '0x12345678' };
      },
    }),
  });
  let undecodedErr: unknown;
  try {
    await client.readContract({
      address: addr(2),
      abi: avaAbis.identities,
      functionName: 'requireActiveSubjectReference',
      args: [AUTH_ID, APP_ID],
    });
  } catch (e) {
    undecodedErr = e;
  }
  let retried = 0;
  const recovered = await resolveSettledRead({ status: 'failure', error: undecodedErr }, async () => {
    retried += 1;
    return 'recovered';
  });
  assert.equal(retried, 1);
  assert.deepEqual(recovered, { ok: true, value: 'recovered' });
});
});

test('beginTestArtifacts removes empty failed run directories while retaining non-empty diagnostic artifacts up to the 3-run cap', async t => {
  const projectRoot = await mkdtemp(resolve(tmpdir(), 'ava-test-artifacts-'));
  const previousEnv = process.env.AVA_TEST_OUTPUT_ROOT;
  delete process.env.AVA_TEST_OUTPUT_ROOT;
  const errors: string[] = [];
  const origConsoleError = console.error;
  const origConsoleLog = console.log;
  console.error = (...args: unknown[]) => { errors.push(args.map(String).join(' ')); };
  console.log = () => {};
  t.after(async () => {
    console.error = origConsoleError;
    console.log = origConsoleLog;
    if (previousEnv === undefined) delete process.env.AVA_TEST_OUTPUT_ROOT;
    else process.env.AVA_TEST_OUTPUT_ROOT = previousEnv;
    await rm(projectRoot, { recursive: true, force: true });
  });

  // 5 consecutive failed runs that write nothing inside ownedDirectory must not trip the 3-run cap.
  for (let i = 0; i < 5; i += 1) {
    const run = await beginTestArtifacts(projectRoot);
    assert.equal(run.owned, true);
    await run.finish(false);
  }
  assert.equal(errors.length, 0, `empty failed runs must not log retention notices, got: ${JSON.stringify(errors)}`);
  assert.deepEqual(await readdir(resolve(projectRoot, '.tmp/test-runs')), []);

  // Failed runs that write real diagnostic files retain their directories, log retention, and count toward the 3-run cap.
  for (let i = 1; i <= 3; i += 1) {
    const run = await beginTestArtifacts(projectRoot);
    await writeFile(resolve(run.directory, `failure-${i}.log`), `diagnostic-${i}\n`);
    await run.finish(false);
  }
  assert.equal(errors.length, 3);
  assert.ok(errors.every(line => line.includes('Check artifacts retained for diagnosis')));
  assert.equal((await readdir(resolve(projectRoot, '.tmp/test-runs'))).length, 3);

  await assert.rejects(
    beginTestArtifacts(projectRoot),
    /3 retained or active test runs occupy \.tmp\/test-runs/,
  );
});

describe('hardening regressions (isolated batch 2)', { concurrency: 4 }, () => {
test('POST /v1/offchain/receipts rejects oversized decimal strings immediately without quadratic BigInt parsing', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-offchain-bigint-cap-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            timestamp: '0x6553f100',
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses: dep.addresses }),
    databasePath: join(dir, 'bigint-cap.sqlite'),
    token: TOKEN,
    enableOffchainReceipts: true,
    offchainAnchorAddress: dep.offchainAnchor,
  });
  t.after(() => service.app.close());

  const baseReceipt: OffchainReceipt = {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: AUTH_ID,
    commitment: keccak256(toHex('bigint-cap-commit')),
    scopeHash: keccak256(toHex('bigint-cap-scope')),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('bigint-cap-nonce')),
    uri: 'ava://offchain/bigint-cap',
  };
  const signed = await signOffchainReceipt(SIGNER, { chainId: 31337, verifyingContract: dep.offchainAnchor }, baseReceipt);
  const oversizedDecimal = '9'.repeat(120_000);

  await service.app.ready();
  for (const field of ['packageId', 'issuedAt', 'expiresAt'] as const) {
    const payloadEnvelope = {
      ...signed,
      receipt: {
        ...signed.receipt,
        packageId: signed.receipt.packageId.toString(),
        issuedAt: signed.receipt.issuedAt.toString(),
        expiresAt: signed.receipt.expiresAt.toString(),
        [field]: oversizedDecimal,
      },
    };
    const started = performance.now();
    await assert.rejects(
      service.offchainStore!.submit(payloadEnvelope),
      err => err instanceof OffchainReceiptValidationError && err.message === `Invalid serialized bigint field ${field}`,
    );
    const res = await service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
      payload: { receipt: payloadEnvelope },
    });
    const elapsedMs = performance.now() - started;
    assert.equal(res.statusCode, 400);
    assert.deepEqual(res.json(), { error: 'invalid_offchain_receipt' });
    assert.ok(elapsedMs < 250, `expected fast bounded rejection for ${field}, took ${elapsedMs.toFixed(1)}ms`);
  }
});

test('AvaOffchainStore skips duplicate subject reference read for self-subject receipts and uses partial SQLite indexes', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-offchain-self-subject-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const observedCalls: string[] = [];
  let rejectDistinctSubject = false;

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            timestamp: '0x6553f100',
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          observedCalls.push(functionName);
          if (functionName === 'isAuthorisedSubject') return encodeFunctionResult({ abi, functionName, result: true });
          if (functionName === 'isReceiptRevoked') return encodeFunctionResult({ abi, functionName, result: false });
          if (functionName === 'materializedIdByDigest') return encodeFunctionResult({ abi, functionName, result: 0n });
          if (functionName === 'requireActiveSubjectReference') {
            if (rejectDistinctSubject) throw { code: 3, message: 'execution reverted', data: '0x12345678' };
            return '0x';
          }
          if (functionName === 'getVerifiedPackageContext') {
            return encodeFunctionResult({
              abi,
              functionName,
              result: {
                packageId: 1n,
                appId: APP_ID,
                workflowKey: WORKFLOW_KEY,
                version: 1n,
                compatibilityKey: zeroHash,
                authorityId: AUTH_ID,
              },
            });
          }
          return encodeFunctionResult({ abi, functionName, result: defaultResult(abi, functionName) });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const dbPath = join(dir, 'self-subject.sqlite');
  const store = new AvaOffchainStore({
    client,
    databasePath: dbPath,
    chainId: 31337,
    authorityMatrixAddress: dep.addresses.authority,
    identityRegistryAddress: dep.addresses.identities,
    rulePackageRegistryAddress: dep.addresses.packages,
    anchorAddress: dep.offchainAnchor,
  });
  t.after(() => store.close());

  const domain = { chainId: 31337, verifyingContract: dep.offchainAnchor };
  const selfReceipt = await signOffchainReceipt(SIGNER, domain, {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID.toUpperCase().replace(/^0X/, '0x') as Hex,
    signer: SIGNER.address,
    subjectId: AUTH_ID.toLowerCase() as Hex,
    commitment: keccak256(toHex('self-subject-commit')),
    scopeHash: zeroHash,
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('self-subject-nonce')),
    uri: 'ava://offchain/self-subject',
  });
  await store.submit(selfReceipt);
  assert.equal(
    observedCalls.includes('requireActiveSubjectReference'),
    false,
    `self-subject receipt should skip requireActiveSubjectReference, saw: ${JSON.stringify(observedCalls)}`,
  );

  observedCalls.length = 0;
  const distinctSubjectId = keccak256(toHex('hardening.regressions.distinct-subject.v1'));
  const distinctReceipt = await signOffchainReceipt(SIGNER, domain, {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: distinctSubjectId,
    commitment: keccak256(toHex('distinct-subject-commit')),
    scopeHash: zeroHash,
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('distinct-subject-nonce')),
    uri: 'ava://offchain/distinct-subject',
  });
  rejectDistinctSubject = true;
  await assert.rejects(
    store.submit(distinctReceipt),
    err => err instanceof OffchainReceiptValidationError && err.message.includes('Subject reference is not active'),
  );
  assert.ok(observedCalls.includes('requireActiveSubjectReference'));

  // Verify partial index definitions and zero-SCAN / zero-TEMP-B-TREE query plans.
  const inspectDb = new DatabaseSync(dbPath, { readOnly: true });
  t.after(() => inspectDb.close());
  const unbatchedDef = inspectDb.prepare(
    "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'o_receipts_unbatched_order'",
  ).get() as { sql?: string } | undefined;
  const batchIdDef = inspectDb.prepare(
    "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'o_receipts_batch_id'",
  ).get() as { sql?: string } | undefined;
  assert.match(unbatchedDef?.sql ?? '', /WHERE\s+status\s*=\s*'signed'/i);
  assert.match(batchIdDef?.sql ?? '', /WHERE\s+batch_id\s+IS\s+NOT\s+NULL/i);

  const unbatchedPlan = (inspectDb.prepare(
    "EXPLAIN QUERY PLAN SELECT digest, issued_at FROM o_receipts WHERE status = 'signed' AND app_id = ? AND workflow_key = ? AND package_id = ? ORDER BY created_at ASC, digest ASC LIMIT 50",
  ).all(APP_ID.toLowerCase(), WORKFLOW_KEY.toLowerCase(), '1') as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(unbatchedPlan, /o_receipts_unbatched_order/);
  assert.doesNotMatch(unbatchedPlan, /\bSCAN\b|TEMP B-TREE/i);

  const batchPlan = (inspectDb.prepare(
    "EXPLAIN QUERY PLAN UPDATE o_receipts SET status = 'anchored' WHERE batch_id = ? AND status = 'batched'",
  ).all('batch-1') as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(batchPlan, /o_receipts_batch_id/);
  assert.doesNotMatch(batchPlan, /\bSCAN\b|TEMP B-TREE/i);

  // Verify (workflow_key, status, created_at, ...) indexes cover receipts and batches without SCAN or TEMP B-TREE.
  const wfStatusReceiptPlan = (inspectDb.prepare(
    'EXPLAIN QUERY PLAN SELECT * FROM o_receipts WHERE workflow_key = ? AND status = ? ORDER BY created_at ASC, digest ASC LIMIT 50',
  ).all(WORKFLOW_KEY.toLowerCase(), 'signed') as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(wfStatusReceiptPlan, /o_receipts_workflow_status_created/);
  assert.doesNotMatch(wfStatusReceiptPlan, /\bSCAN\b|TEMP B-TREE/i);

  const wfStatusBatchPlan = (inspectDb.prepare(
    'EXPLAIN QUERY PLAN SELECT * FROM o_batches WHERE workflow_key = ? AND status = ? ORDER BY created_at ASC, batch_id ASC LIMIT 50',
  ).all(WORKFLOW_KEY.toLowerCase(), 'prepared') as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(wfStatusBatchPlan, /o_batches_workflow_status_order/);
  assert.doesNotMatch(wfStatusBatchPlan, /\bSCAN\b|TEMP B-TREE/i);
});

test('POST /v1/offchain/receipts skips stale pre-reorg liveQuery reconciliation and accepts case-insensitive localhost Host', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-prereorg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dep = makeCoreDeployment();
  const domain = { chainId: 31337, verifyingContract: dep.offchainAnchor };
  const receipt = await signOffchainReceipt(SIGNER, domain, {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: AUTH_ID,
    commitment: keccak256(toHex('prereorg-commit')),
    scopeHash: zeroHash,
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('prereorg-nonce')),
    uri: 'ava://offchain/prereorg',
  });

  const receipt2 = await signOffchainReceipt(SIGNER, domain, {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: AUTH_ID,
    commitment: keccak256(toHex('prereorg-commit-2')),
    scopeHash: zeroHash,
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('prereorg-nonce-2')),
    uri: 'ava://offchain/prereorg-2',
  });

  const block1Old = keccak256(toHex('block1-old-fork'));
  const block1New = keccak256(toHex('block1-new-fork'));
  let reorged = false;

  const revokedLog = {
    address: dep.offchainAnchor,
    blockNumber: '0x1',
    blockHash: block1Old,
    transactionHash: keccak256(toHex('revoke-tx-old-fork')),
    transactionIndex: '0x0',
    logIndex: '0x0',
    removed: false,
    topics: encodeEventTopics({
      abi: offchainAnchorAbi,
      eventName: 'OffchainReceiptRevoked',
      args: { receiptDigest: receipt.digest, appId: APP_ID, actor: SIGNER.address },
    }),
    data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('pre-reorg-revoke-reason'))]),
  };
  const revokedLog2 = {
    address: dep.offchainAnchor,
    blockNumber: '0x1',
    blockHash: block1Old,
    transactionHash: keccak256(toHex('revoke-tx-old-fork')),
    transactionIndex: '0x0',
    logIndex: '0x1',
    removed: false,
    topics: encodeEventTopics({
      abi: offchainAnchorAbi,
      eventName: 'OffchainReceiptRevoked',
      args: { receiptDigest: receipt2.digest, appId: APP_ID, actor: SIGNER.address },
    }),
    data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('pre-reorg-revoke-reason-2'))]),
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [raw] = params as [string];
          const n = raw === 'latest' ? 1n : BigInt(raw);
          if (n === 0n) {
            return { number: '0x0', hash: GENESIS, parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: '0x6553f100', transactions: [] };
          }
          return {
            number: '0x1',
            hash: reorged ? block1New : block1Old,
            parentHash: GENESIS,
            logsBloom: ZERO_BLOOM,
            timestamp: '0x6553f110',
            transactions: [],
          };
        }
        if (method === 'eth_getBlockByHash') {
          const [h] = params as [Hex];
          if (h.toLowerCase() === GENESIS.toLowerCase()) {
            return { number: '0x0', hash: GENESIS, parentHash: zeroHash, logsBloom: ZERO_BLOOM, timestamp: '0x6553f100', transactions: [] };
          }
          const activeHash = reorged ? block1New : block1Old;
          if (h.toLowerCase() === activeHash.toLowerCase()) {
            return { number: '0x1', hash: activeHash, parentHash: GENESIS, logsBloom: ZERO_BLOOM, timestamp: '0x6553f110', transactions: [] };
          }
          return null;
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          if (filter.blockHash?.toLowerCase() === block1Old.toLowerCase()) return [revokedLog, revokedLog2];
          return [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()];
          assert.ok(abi, `unexpected eth_call target ${to}`);
          const { functionName } = decodeFunctionData({ abi, data });
          if (functionName in dep.links) {
            return encodeFunctionResult({ abi, functionName, result: dep.links[functionName] });
          }
          if (functionName === 'isAuthorisedSubject') return encodeFunctionResult({ abi, functionName, result: true });
          if (functionName === 'isReceiptRevoked') return encodeFunctionResult({ abi, functionName, result: !reorged });
          if (functionName === 'materializedIdByDigest') return encodeFunctionResult({ abi, functionName, result: 0n });
          if (functionName === 'getVerifiedPackageContext') {
            return encodeFunctionResult({
              abi,
              functionName,
              result: { ...(defaultResult(abi, functionName) as object), appId: APP_ID, workflowKey: WORKFLOW_KEY },
            });
          }
          return encodeFunctionResult({ abi, functionName, result: defaultResult(abi, functionName) });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const service = await buildAvaService({
    client,
    sdk,
    databasePath: join(dir, 'service.sqlite'),
    token: TOKEN,
    enableOffchainReceipts: true,
    offchainAnchorAddress: dep.offchainAnchor,
  });
  t.after(() => service.app.close());

  // liveQuery has indexed the old fork's OffchainReceiptRevoked event at block1Old.
  assert.equal(service.query.eventsByReceiptDigest('offchainAnchor', receipt.digest).length, 1);

  // Chain reorgs to block1New where the receipt is NOT revoked, before service.sync() runs.
  reorged = true;

  // Case-insensitive Host header (LOCALHOST:8080) is accepted; non-local host still gets 403.
  const badHost = await service.app.inject({
    method: 'GET',
    url: '/health',
    headers: { host: 'evil.localhost:8080' },
  });
  assert.equal(badHost.statusCode, 403);

  const submitPayload = { receipt: JSON.parse(JSON.stringify(receipt, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))) };
  const submitRes = await service.app.inject({
    method: 'POST',
    url: '/v1/offchain/receipts',
    headers: { host: 'LOCALHOST:8080', authorization: `Bearer ${TOKEN}` },
    payload: submitPayload,
  });
  assert.equal(submitRes.statusCode, 200, submitRes.body);
  assert.equal(submitRes.json().substrate, 'signed-receipt', 'freshly verified receipt must not be corrupted by pre-reorg stale events');
  assert.equal(service.offchainStore?.get(receipt.digest)?.substrate, 'signed-receipt');

  // Identical idempotent retry before service.sync() must STILL preserve 'signed-receipt' and SQLite status='signed'.
  const retryRes = await service.app.inject({
    method: 'POST',
    url: '/v1/offchain/receipts',
    headers: { host: 'LOCALHOST:8080', authorization: `Bearer ${TOKEN}` },
    payload: submitPayload,
  });
  assert.equal(retryRes.statusCode, 200, retryRes.body);
  assert.equal(retryRes.json().substrate, 'signed-receipt', 'idempotent retry must not bypass pre-reorg reconciliation guard');
  assert.equal(service.offchainStore?.get(receipt.digest)?.substrate, 'signed-receipt');
  const dbCheck = (service.offchainStore as unknown as { db: DatabaseSync }).db;
  const statusRow = dbCheck.prepare('SELECT status, verified_block_number, verified_block_hash FROM o_receipts WHERE digest = ?')
    .get(receipt.digest.toLowerCase()) as { status: string; verified_block_number: string; verified_block_hash: string } | undefined;
  assert.equal(statusRow?.status, 'signed');
  assert.equal(statusRow?.verified_block_number, '1');
  assert.equal(statusRow?.verified_block_hash, block1New.toLowerCase());

  // True concurrent duplicate submissions of a brand-new receipt in the pre-reorg window also stay protected.
  const submitPayload2 = { receipt: JSON.parse(JSON.stringify(receipt2, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))) };
  const [dupA, dupB] = await Promise.all([
    service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: 'LOCALHOST:8080', authorization: `Bearer ${TOKEN}` },
      payload: submitPayload2,
    }),
    service.app.inject({
      method: 'POST',
      url: '/v1/offchain/receipts',
      headers: { host: 'LOCALHOST:8080', authorization: `Bearer ${TOKEN}` },
      payload: submitPayload2,
    }),
  ]);
  assert.equal(dupA.statusCode, 200, dupA.body);
  assert.equal(dupB.statusCode, 200, dupB.body);
  assert.equal(dupA.json().substrate, 'signed-receipt');
  assert.equal(dupB.json().substrate, 'signed-receipt');
  const statusRow2 = dbCheck.prepare('SELECT status, verified_block_number, verified_block_hash FROM o_receipts WHERE digest = ?')
    .get(receipt2.digest.toLowerCase()) as { status: string; verified_block_number: string; verified_block_hash: string } | undefined;
  assert.equal(statusRow2?.status, 'signed');
  assert.equal(statusRow2?.verified_block_number, '1');
  assert.equal(statusRow2?.verified_block_hash, block1New.toLowerCase());

  // After canonical sync rolls back block1Old and indexes block1New, the receipt stays signed-receipt.
  await service.sync();
  const getRes = await service.app.inject({
    method: 'GET',
    url: `/v1/offchain/receipts/${receipt.digest}`,
    headers: { host: 'LocalHost:8080' },
  });
  assert.equal(getRes.statusCode, 200);
  assert.equal(getRes.json().substrate, 'signed-receipt');

  // Backward-compatible ALTER TABLE migration for legacy DBs lacking verified_block_* columns.
  const legacyPath = join(dir, 'legacy-offchain.sqlite');
  const legacyDb = new DatabaseSync(legacyPath);
  legacyDb.exec(`
    CREATE TABLE o_receipts (
      digest TEXT PRIMARY KEY,
      app_id TEXT NOT NULL,
      workflow_key TEXT NOT NULL,
      package_id TEXT NOT NULL,
      kind INTEGER NOT NULL,
      signer TEXT NOT NULL,
      authority_id TEXT NOT NULL,
      role_key TEXT NOT NULL,
      action_key TEXT NOT NULL,
      issued_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      envelope_json TEXT NOT NULL,
      status TEXT NOT NULL,
      batch_id TEXT,
      leaf_index INTEGER,
      created_at TEXT NOT NULL
    );
  `);
  legacyDb.close();
  const migratedStore = new AvaOffchainStore({
    client,
    databasePath: legacyPath,
    chainId: 31337,
    authorityMatrixAddress: dep.addresses.authority,
    anchorAddress: dep.offchainAnchor,
  });
  t.after(() => migratedStore.close());
  let migratedSnapshot: { blockNumber: bigint; blockHash: Hex } | undefined;
  await migratedStore.submit(receipt, { onVerified: s => { migratedSnapshot = s; } });
  assert.deepEqual(migratedSnapshot, { blockNumber: 1n, blockHash: block1New });
  let retryMigratedSnapshot: { blockNumber: bigint; blockHash: Hex } | undefined;
  await migratedStore.submit(receipt, { onVerified: s => { retryMigratedSnapshot = s; } });
  assert.ok(retryMigratedSnapshot, 'idempotent retry must report persisted verified snapshot');
  assert.equal(retryMigratedSnapshot.blockNumber, 1n);
  assert.equal(retryMigratedSnapshot.blockHash.toLowerCase(), block1New.toLowerCase());
});

test('CustodyWorker enforces maxPending queue cap and zeroes IPC wire buffers', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-custody-queue-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const mockBin = join(dir, 'mock-custody.mjs');
  await writeFile(mockBin, [
    `#!${process.execPath}`,
    'import readline from "node:readline";',
    'const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });',
    'for await (const line of rl) {',
    '  const req = JSON.parse(line);',
    '  const delayMs = Number(req.delayMs ?? 0);',
    '  if (delayMs > 0) await new Promise(r => setTimeout(r, delayMs));',
    '  process.stdout.write(JSON.stringify({ ok: true, result: { mode: "legacy", writeVaultVersion: 2, echo: req.tag ?? "ok" } }) + "\\n");',
    '}',
  ].join('\n'), { mode: 0o755 });
  await chmod(mockBin, 0o755);

  const keyFile = join(dir, 'master.key');
  await writeFile(keyFile, '00'.repeat(32), { mode: 0o600 });

  assert.throws(
    () => new LocalMaterialCustody({
      appId: APP_ID,
      vaultPath: join(dir, 'vault'),
      masterKeyFile: keyFile,
      custodyBin: mockBin,
      rootDirectory: dir,
      maxPending: 0,
    }),
    err => err instanceof MaterialCustodyUnavailableError && err.name === 'DraftCustodyUnavailableError',
  );

  const custody = new LocalMaterialCustody({
    appId: APP_ID,
    vaultPath: join(dir, 'vault'),
    masterKeyFile: keyFile,
    custodyBin: mockBin,
    rootDirectory: dir,
    maxPending: 2,
  });

  type WorkerHandle = {
    requestFrameWithGeneration: (input: Buffer, opts?: { timeoutMs?: number }) => Promise<{ result: Record<string, unknown> }>;
  };
  const worker = (custody as unknown as { worker: WorkerHandle }).worker;

  const mkFrame = (tag: string, delayMs: number) => Buffer.from(`${JSON.stringify({ tag, delayMs, secret: 'TOP_SECRET_PLAINTEXT' })}\n`, 'utf8');
  const f1 = mkFrame('first', 60);
  const f2 = mkFrame('second', 10);
  const f3 = mkFrame('third', 10);
  const f4Overflow = mkFrame('overflow', 10);

  const p1 = worker.requestFrameWithGeneration(f1);
  const p2 = worker.requestFrameWithGeneration(f2);
  const p3 = worker.requestFrameWithGeneration(f3);
  await assert.rejects(
    worker.requestFrameWithGeneration(f4Overflow),
    err => err instanceof MaterialCustodyUnavailableError && err.name === 'DraftCustodyUnavailableError',
  );
  assert.equal(f4Overflow.every(b => b === 0), true, 'rejected overflow frame buffer must be zeroed');

  const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
  assert.equal(r1.result.echo, 'first');
  assert.equal(r2.result.echo, 'second');
  assert.equal(r3.result.echo, 'third');
  assert.equal(f1.every(b => b === 0), true, 'completed frame f1 buffer must be zeroed');
  assert.equal(f2.every(b => b === 0), true, 'completed frame f2 buffer must be zeroed');
  assert.equal(f3.every(b => b === 0), true, 'completed frame f3 buffer must be zeroed');
});

test('AvaQuery ensures indexes on runEventQuery/sourceEvents, avoids TEMP B-TREE on formed IDs, and uses per-block blockHash fetching for backfill', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-query-opt-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const abiA = parseAbi(['event PingA(uint256 indexed id)']);
  const abiB = parseAbi(['event PingB(uint256 indexed id)']);
  const addrA = addr(101);
  const addrB = addr(102);
  let rangeCalls = 0;
  let blockHashCalls = 0;
  let dropRangeLogsForB = false;
  const bh = (n: bigint) => toHex(n + 10n, { size: 32 });

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x8';
        if (method === 'eth_getBlockByNumber') {
          const [raw] = params as [string];
          const n = BigInt(raw);
          return {
            number: toHex(n),
            hash: bh(n),
            parentHash: n === 0n ? zeroHash : bh(n - 1n),
            logsBloom: ZERO_BLOOM,
            timestamp: toHex(1000n + n),
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ address?: Address | Address[]; blockHash?: Hex; fromBlock?: Hex; toBlock?: Hex }];
          const allowed = new Set((Array.isArray(filter.address) ? filter.address : [filter.address!]).map(a => a.toLowerCase()));
          if (filter.blockHash) {
            blockHashCalls += 1;
            const n = BigInt(filter.blockHash) - 10n;
            if (n === 3n && allowed.has(addrB.toLowerCase())) {
              return [{
                address: addrB, blockNumber: '0x3', blockHash: bh(3n),
                transactionHash: keccak256(toHex('b3')), transactionIndex: '0x0', logIndex: '0x0', removed: false,
                topics: encodeEventTopics({ abi: abiB, eventName: 'PingB', args: { id: 3n } }), data: '0x',
              }];
            }
            return [];
          }
          rangeCalls += 1;
          if (dropRangeLogsForB && allowed.has(addrB.toLowerCase())) return [];
          const from = BigInt(filter.fromBlock!);
          const to = BigInt(filter.toBlock!);
          const out: Record<string, unknown>[] = [];
          for (let n = from; n <= to; n++) {
            if (n === 3n && allowed.has(addrB.toLowerCase())) {
              out.push({
                address: addrB, blockNumber: '0x3', blockHash: bh(3n),
                transactionHash: keccak256(toHex('b3')), transactionIndex: '0x0', logIndex: '0x0', removed: false,
                topics: encodeEventTopics({ abi: abiB, eventName: 'PingB', args: { id: 3n } }), data: '0x',
              });
            }
          }
          return out;
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  // 1. Fresh empty DB creates event indexes immediately on runEventQuery (events()) and sourceEvents().
  const dbPath1 = join(dir, 'empty1.sqlite');
  const qEmpty1 = new AvaQuery({ client, databasePath: dbPath1, sources: { srcA: { address: addrA, abi: abiA } } });
  t.after(() => qEmpty1.close());
  assert.deepEqual(qEmpty1.events({ source: 'srcA' }).items, []);
  const db1 = (qEmpty1 as unknown as { db: DatabaseSync }).db;
  assert.ok(db1.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'q_events_source_height'").get());

  const dbPath2 = join(dir, 'empty2.sqlite');
  const qEmpty2 = new AvaQuery({ client, databasePath: dbPath2, sources: { srcA: { address: addrA, abi: abiA } } });
  t.after(() => qEmpty2.close());
  assert.deepEqual(qEmpty2.sourceEvents('srcA'), []);
  const db2 = (qEmpty2 as unknown as { db: DatabaseSync }).db;
  assert.ok(db2.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'q_events_source_height'").get());

  // 2. Verify SQL_FORMED_IDS_BY_OBJECTS uses index without TEMP B-TREE and preserves ordering.
  const planFormed = (db1.prepare(`
    EXPLAIN QUERY PLAN
    SELECT ids.value AS obj_id,
      (SELECT json_group_array(val) FROM (
        SELECT json_extract(e.args, '$.id') AS val
        FROM q_events e
        WHERE e.source = 'kernel'
          AND e.event = 'RecognisedStateFormed'
          AND CAST(json_extract(e.args, '$.governedObjectId') AS TEXT) = ids.value
          AND e.height <= ?
        ORDER BY e.height ASC, e.log_index ASC
        LIMIT ?
      )) AS vals
    FROM json_each(?) AS ids
  `).all('0'.repeat(77) + '9', 17, JSON.stringify(['1', '2'])) as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(planFormed, /q_events_kernel_formed_by_object/);
  assert.doesNotMatch(planFormed, /TEMP B-TREE/i);

  // 3. Source expansion backfill uses per-block blockHash eth_getLogs even when logFetchMode is 'range'
  //    (q_blocks does not store logsBloom, so lagging range log indexes cannot silently omit events).
  const backfillDb = join(dir, 'backfill.sqlite');
  const qInit = new AvaQuery({
    client, databasePath: backfillDb,
    sources: { srcA: { address: addrA, abi: abiA } },
    logFetchMode: 'range', syncBatchSize: 16,
  });
  await qInit.sync();
  qInit.close();

  rangeCalls = 0;
  blockHashCalls = 0;
  dropRangeLogsForB = true;
  const qExpanded = new AvaQuery({
    client, databasePath: backfillDb,
    sources: { srcA: { address: addrA, abi: abiA }, srcB: { address: addrB, abi: abiB } },
    allowSourceExpansion: true,
    logFetchMode: 'range', syncBatchSize: 16,
  });
  t.after(() => qExpanded.close());
  await qExpanded.sync();
  assert.equal(rangeCalls, 0, 'backfill must not rely on unverified range getLogs without stored logsBloom');
  assert.equal(blockHashCalls, 9, 'backfill across 9 canonical blocks should query each block by blockHash');
  const bEvents = qExpanded.sourceEvents('srcB');
  assert.equal(bEvents.length, 1);
  assert.equal(bEvents[0]?.args.id, '3');
});

test('assertArtifactCapacity handles concurrent .tmp churn without ENOENT failure and deduplicates hardlinks', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-artifact-cap-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const tmpDir = join(dir, '.tmp');
  await mkdir(join(tmpDir, 'nested'), { recursive: true });
  const fileA = join(tmpDir, 'nested', 'data.bin');
  const fileB = join(tmpDir, 'nested', 'data-hardlink.bin');
  await writeFile(fileA, Buffer.alloc(16_384, 7));
  const bytesSingle = await assertArtifactCapacity(dir, 100_000_000);
  assert.ok(bytesSingle > 0);
  await link(fileA, fileB);
  const bytesHardlink = await assertArtifactCapacity(dir, 100_000_000);
  assert.equal(bytesHardlink, bytesSingle, 'hardlinked inodes must not be double-counted');

  // Rapidly create and remove ephemeral files while walking .tmp concurrently.
  let churning = true;
  const churn = (async () => {
    let i = 0;
    while (churning) {
      const p = join(tmpDir, `ephemeral-${i++}.tmp`);
      await writeFile(p, 'x').catch(() => {});
      await unlink(p).catch(() => {});
    }
  })();
  try {
    for (let k = 0; k < 10; k++) {
      const measured = await assertArtifactCapacity(dir, 100_000_000);
      assert.ok(Number.isSafeInteger(measured) && measured >= 0);
    }
  } finally {
    churning = false;
    await churn;
  }

  await assert.rejects(
    assertArtifactCapacity(dir, 1),
    /Artifact capacity reached/,
  );
});

test('AvaTransactions checks active hash first and bounds replacement receipt RPC concurrency', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-tx-replace-bound-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const target = addr(55);
  let activeMinedHash: Hex | undefined;
  let inFlightReceipts = 0;
  let maxInFlightReceipts = 0;
  const queriedHashes: Hex[] = [];

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_blockNumber') return '0x5';
        if (method === 'eth_getBlockByNumber') {
          const [raw] = params as [string];
          const n = BigInt(raw);
          return {
            number: toHex(n),
            hash: n === 0n ? GENESIS : BLOCK1,
            parentHash: zeroHash,
            timestamp: '0x1',
            transactions: activeMinedHash && n === 1n ? [activeMinedHash] : [],
          };
        }
        if (method === 'eth_sendRawTransaction') {
          const [raw] = params as [Hex];
          return keccak256(raw);
        }
        if (method === 'eth_getTransactionReceipt') {
          const [hash] = params as [Hex];
          queriedHashes.push(hash.toLowerCase() as Hex);
          inFlightReceipts += 1;
          if (inFlightReceipts > maxInFlightReceipts) maxInFlightReceipts = inFlightReceipts;
          await new Promise(r => setTimeout(r, 15));
          inFlightReceipts -= 1;
          if (activeMinedHash && hash.toLowerCase() === activeMinedHash.toLowerCase()) {
            return {
              transactionHash: activeMinedHash,
              blockHash: BLOCK1,
              blockNumber: '0x1',
              from: SIGNER.address,
              to: target,
              transactionIndex: '0x0',
              contractAddress: null,
              cumulativeGasUsed: '0x5208',
              gasUsed: '0x5208',
              effectiveGasPrice: '0x1',
              logsBloom: ZERO_BLOOM,
              status: '0x1',
              type: '0x2',
              logs: [],
            };
          }
          return null;
        }
        if (method === 'eth_getTransactionByHash') return null;
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const relay = new AvaTransactions({
    client,
    databasePath: join(dir, 'tx.sqlite'),
    allowedTargets: [target],
    confirmations: 1,
    chainId: 31337,
  });
  t.after(() => relay.close());

  const signTx = (feeGwei: bigint) => SIGNER.signTransaction({
    chainId: 31337,
    type: 'eip1559',
    nonce: 0,
    to: target,
    data: '0x',
    gas: 21_000n,
    maxFeePerGas: feeGwei * 1_000_000_000n,
    maxPriorityFeePerGas: feeGwei * 1_000_000_000n,
  });

  // Submit initial tx and 6 replacements (7 total hashes at nonce 0).
  const initialRaw = await signTx(10n);
  await relay.submit('k-replace', initialRaw);
  let lastRaw = initialRaw;
  for (let i = 1; i <= 6; i++) {
    lastRaw = await signTx(BigInt(10 * (2 ** i)));
    await relay.replace('k-replace', lastRaw);
  }
  const activeHash = keccak256(lastRaw).toLowerCase() as Hex;

  // 1. When active hash is unmined, 6 replacement receipt checks run with bounded concurrency <= 4.
  queriedHashes.length = 0;
  maxInFlightReceipts = 0;
  const unmined = await relay.get('k-replace');
  assert.equal(unmined?.hash, activeHash);
  assert.equal(queriedHashes.length, 7);
  assert.ok(maxInFlightReceipts <= 4, `expected bounded replacement receipt concurrency <= 4, saw ${maxInFlightReceipts}`);

  // 2. When active hash is mined, replacement hashes are NOT queried at all.
  queriedHashes.length = 0;
  activeMinedHash = activeHash;
  const confirmed = await relay.get('k-replace');
  assert.equal(confirmed?.status, 'confirmed');
  assert.deepEqual(queriedHashes, [activeHash]);
});

test('batch-readers chunks large multicalls at MULTICALL_CHUNK (128)', async () => {
  const dep = makeCoreDeployment();
  const multicallAddr = addr(200);
  const multicall3Abi = parseAbi([
    'function aggregate3((address target, bool allowFailure, bytes callData)[] calls) view returns ((bool success, bytes returnData)[])',
  ]);
  const observedBatchSizes: number[] = [];

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          assert.equal(to.toLowerCase(), multicallAddr.toLowerCase());
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          observedBatchSizes.push(calls.length);
          const results = calls.map(c => {
            const abi = dep.abis[c.target.toLowerCase()]!;
            const { functionName } = decodeFunctionData({ abi, data: c.callData });
            const res = functionName === 'EXECUTION'
              ? dep.execution
              : defaultResult(abi, functionName);
            return { success: true, returnData: encodeFunctionResult({ abi, functionName, result: res }) };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses }, { multicallAddress: multicallAddr });
  const readers = createBatchReaders({
    client,
    sdk,
    correctionsAddress: dep.corrections,
    executionAddress: dep.execution,
  });

  // 60 requests * 4 calls/request + 1 EXECUTION call = 241 calls -> must split into chunks <= 128.
  const ids = Array.from({ length: 60 }, (_, i) => String(i + 1));
  const res = await readers.batchRequests(ids, { blockHash: BLOCK1, requireCanonical: true });
  assert.equal(res.length, 60);
  assert.ok(observedBatchSizes.length >= 2, `expected multiple chunks, saw ${JSON.stringify(observedBatchSizes)}`);
  assert.ok(observedBatchSizes.every(size => size <= MULTICALL_CHUNK), `chunk exceeded ${MULTICALL_CHUNK}: ${JSON.stringify(observedBatchSizes)}`);
});

test('source-expansion backfill after tip rollback forces full offchainAnchor reconciliation for historical anchor and revocation events', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-backfill-rollback-offchain-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'service.sqlite');

  const dep = makeCoreDeployment();
  const bh = (n: bigint, salt = 'main') => (n === 0n ? GENESIS : keccak256(toHex(`${salt}:${n}`)));
  const anchoredEv = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainBatchAnchored')!;
  const revokedEv = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainReceiptRevoked')!;
  let head = 4n;
  let forkSalt = 'forkA';
  let block2AnchorLogs: Record<string, unknown>[] = [];

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return toHex(head);
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string];
          const n = tag === 'latest' ? head : BigInt(tag);
          const salt = n <= 3n ? 'common' : forkSalt;
          const parentSalt = n - 1n <= 3n ? 'common' : forkSalt;
          return {
            number: toHex(n),
            hash: bh(n, salt),
            parentHash: n === 0n ? zeroHash : bh(n - 1n, parentSalt),
            timestamp: toHex(1_700_000_000n + n),
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ address?: Address | Address[]; blockHash?: Hex }];
          const allowed = filter.address
            ? new Set((Array.isArray(filter.address) ? filter.address : [filter.address]).map(a => a.toLowerCase()))
            : undefined;
          if (filter.blockHash?.toLowerCase() === bh(2n, 'common').toLowerCase()) {
            return allowed
              ? block2AnchorLogs.filter(l => allowed.has(String(l.address).toLowerCase()))
              : block2AnchorLogs;
          }
          return [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          if (functionName in dep.links) {
            return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
          }
          if (functionName === 'isAuthorisedSubject') {
            return encodeFunctionResult({ abi, functionName, result: true });
          }
          if (functionName === 'isReceiptRevoked') {
            return encodeFunctionResult({ abi, functionName, result: false });
          }
          if (functionName === 'materializedIdByDigest') {
            return encodeFunctionResult({ abi, functionName, result: 0n });
          }
          if (functionName === 'getVerifiedPackageContext') {
            return encodeFunctionResult({
              abi,
              functionName,
              result: {
                packageId: 1n,
                appId: APP_ID,
                workflowKey: WORKFLOW_KEY,
                version: 1n,
                compatibilityKey: zeroHash,
                authorityId: AUTH_ID,
              },
            });
          }
          return encodeFunctionResult({ abi, functionName, result: defaultResult(abi, functionName) });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  // Phase 1: Index blocks 0..4 without offchainAnchor in AvaQuery sources.
  const initialService = await buildAvaService({
    client,
    sdk,
    databasePath: dbPath,
    token: TOKEN,
  });
  await initialService.app.close();

  // Seed two admitted receipts and one prepared batch in the shared SQLite file before enabling offchainAnchor expansion.
  const preStore = new AvaOffchainStore({
    client,
    databasePath: dbPath,
    chainId: 31337,
    authorityMatrixAddress: dep.addresses.authority,
    identityRegistryAddress: dep.addresses.identities,
    rulePackageRegistryAddress: dep.addresses.packages,
    anchorAddress: dep.offchainAnchor,
  });
  const domain = { chainId: 31337, verifyingContract: dep.offchainAnchor };
  const makeRec = (label: string): OffchainReceipt => ({
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: AUTH_ID,
    commitment: keccak256(toHex(`backfill-commit:${label}`)),
    scopeHash: keccak256(toHex(`backfill-scope:${label}`)),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex(`backfill-nonce:${label}`)),
    uri: `ava://backfill/${label}`,
  });
  const rAnchored = await signOffchainReceipt(SIGNER, domain, makeRec('r1'));
  const rRevoked = await signOffchainReceipt(SIGNER, domain, makeRec('r2'));
  let preparedRoot: Hex;
  try {
    await preStore.submit(rAnchored);
    await preStore.submit(rRevoked);
    const batch = preStore.prepareBatch({
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_KEY,
      authorityId: AUTH_ID,
    });
    preparedRoot = batch.merkleRoot;
  } finally {
    preStore.close();
  }

  // Historical block 2 emitted OffchainBatchAnchored + OffchainReceiptRevoked on-chain.
  const b2Hash = bh(2n, 'common');
  block2AnchorLogs = [
    {
      address: dep.offchainAnchor,
      topics: encodeEventTopics({
        abi: [anchoredEv],
        eventName: 'OffchainBatchAnchored',
        args: { batchId: 5n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
        [1n, preparedRoot, 2, SIGNER.address],
      ),
      blockNumber: '0x2',
      blockHash: b2Hash,
      transactionHash: `0x${'a1'.repeat(32)}`,
      transactionIndex: '0x0',
      logIndex: '0x0',
      removed: false,
    },
    {
      address: dep.offchainAnchor,
      topics: encodeEventTopics({
        abi: [revokedEv],
        eventName: 'OffchainReceiptRevoked',
        args: { appId: zeroHash, receiptDigest: rRevoked.digest, actor: SIGNER.address },
      }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('backfill-revoked'))]),
      blockNumber: '0x2',
      blockHash: b2Hash,
      transactionHash: `0x${'a2'.repeat(32)}`,
      transactionIndex: '0x1',
      logIndex: '0x1',
      removed: false,
    },
  ];

  // Phase 2: Tip rolls back from block 4 to block 3 at the exact moment offchainAnchor is added via allowSourceExpansion.
  // Rollback fires onCommitted(block 3) BEFORE backfill; backfill then fires onCommitted(block 3, { backfilled: true }).
  head = 3n;
  forkSalt = 'forkB';
  const expandedService = await buildAvaService({
    client,
    sdk,
    databasePath: dbPath,
    token: TOKEN,
    enableOffchainReceipts: true,
    offchainAnchorAddress: dep.offchainAnchor,
    allowSourceExpansion: true,
  });
  t.after(() => expandedService.app.close());

  const anchoredAfter = expandedService.offchainStore!.get(rAnchored.digest);
  const revokedAfter = expandedService.offchainStore!.get(rRevoked.digest);
  assert.equal(anchoredAfter?.substrate, 'anchored-receipt', 'backfilled OffchainBatchAnchored must be reconciled after tip rollback');
  assert.equal(anchoredAfter?.chainBatchId, '5');
  assert.equal(revokedAfter?.substrate, 'revoked', 'backfilled OffchainReceiptRevoked must be reconciled after tip rollback');
});
});

test('failed backfill offchain reconciliation clears persisted checkpoint and retries full reset across restart', async t => {
  for (const restartHead of [10n, 11n]) {
    const dir = await mkdtemp(join(tmpdir(), `ava-backfill-fail-retry-${restartHead}-`));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const dbPath = join(dir, 'service.sqlite');

    const dep = makeCoreDeployment();
    const bh = (n: bigint) => (n === 0n ? GENESIS : keccak256(toHex(`backfill-retry:${n}`)));
    const anchoredEv = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainBatchAnchored')!;
    const revokedEv = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainReceiptRevoked')!;
    let head = 10n;
    let block2AnchorLogs: Record<string, unknown>[] = [];

    const client = createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method, params }) => {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_blockNumber') return toHex(head);
          if (method === 'eth_getCode') {
            const [target] = params as [Address];
            return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
          }
          if (method === 'eth_getBlockByNumber') {
            const [tag] = params as [string];
            const n = tag === 'latest' ? head : BigInt(tag);
            return {
              number: toHex(n),
              hash: bh(n),
              parentHash: n === 0n ? zeroHash : bh(n - 1n),
              timestamp: toHex(1_700_000_000n + n),
              logsBloom: ZERO_BLOOM,
              transactions: [],
            };
          }
          if (method === 'eth_getLogs') {
            const [filter] = params as [{ address?: Address | Address[]; blockHash?: Hex }];
            const allowed = filter.address
              ? new Set((Array.isArray(filter.address) ? filter.address : [filter.address]).map(a => a.toLowerCase()))
              : undefined;
            if (filter.blockHash?.toLowerCase() === bh(2n).toLowerCase()) {
              return allowed
                ? block2AnchorLogs.filter(l => allowed.has(String(l.address).toLowerCase()))
                : block2AnchorLogs;
            }
            return [];
          }
          if (method === 'eth_call') {
            const [{ to, data }] = params as [{ to: Address; data: Hex }];
            const abi = dep.abis[to.toLowerCase()]!;
            const { functionName } = decodeFunctionData({ abi, data });
            if (functionName in dep.links) {
              return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
            }
            if (functionName === 'isAuthorisedSubject') {
              return encodeFunctionResult({ abi, functionName, result: true });
            }
            if (functionName === 'isReceiptRevoked') {
              return encodeFunctionResult({ abi, functionName, result: false });
            }
            if (functionName === 'materializedIdByDigest') {
              return encodeFunctionResult({ abi, functionName, result: 0n });
            }
            if (functionName === 'getVerifiedPackageContext') {
              return encodeFunctionResult({
                abi,
                functionName,
                result: {
                  packageId: 1n,
                  appId: APP_ID,
                  workflowKey: WORKFLOW_KEY,
                  version: 1n,
                  compatibilityKey: zeroHash,
                  authorityId: AUTH_ID,
                },
              });
            }
            return encodeFunctionResult({ abi, functionName, result: defaultResult(abi, functionName) });
          }
          throw new Error(`Unexpected RPC ${method}`);
        },
      }, { retryCount: 0 }),
    });

    const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
    const initialService = await buildAvaService({
      client,
      sdk,
      databasePath: dbPath,
      token: TOKEN,
    });
    await initialService.app.close();

    const preStore = new AvaOffchainStore({
      client,
      databasePath: dbPath,
      chainId: 31337,
      authorityMatrixAddress: dep.addresses.authority,
      identityRegistryAddress: dep.addresses.identities,
      rulePackageRegistryAddress: dep.addresses.packages,
      anchorAddress: dep.offchainAnchor,
    });
    const domain = { chainId: 31337, verifyingContract: dep.offchainAnchor };
    const makeRec = (label: string): OffchainReceipt => ({
      version: 'ava.offchain-receipt.v1',
      kind: OffchainReceiptKind.Attestation,
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: 1n,
      roleKey: ROLE_KEY,
      actionKey: ACTION_KEY,
      authorityId: AUTH_ID,
      signer: SIGNER.address,
      subjectId: AUTH_ID,
      commitment: keccak256(toHex(`backfill-retry-commit:${label}`)),
      scopeHash: keccak256(toHex(`backfill-retry-scope:${label}`)),
      parentReceiptHash: zeroHash,
      issuedAt: 1_700_000_000n,
      expiresAt: 1_700_086_400n,
      nonce: keccak256(toHex(`backfill-retry-nonce:${label}`)),
      uri: `ava://backfill-retry/${label}`,
    });
    const rAnchored = await signOffchainReceipt(SIGNER, domain, makeRec('r1'));
    const rRevoked = await signOffchainReceipt(SIGNER, domain, makeRec('r2'));
    let preparedRoot: Hex;
    try {
      await preStore.submit(rAnchored);
      await preStore.submit(rRevoked);
      preparedRoot = preStore.prepareBatch({
        appId: APP_ID,
        workflowKey: WORKFLOW_KEY,
        packageId: 1n,
        roleKey: ROLE_KEY,
        authorityId: AUTH_ID,
      }).merkleRoot;
      preStore.setReconcileCheckpoint({ block: 10n, hash: bh(10n) });
    } finally {
      preStore.close();
    }

    block2AnchorLogs = [
      {
        address: dep.offchainAnchor,
        topics: encodeEventTopics({
          abi: [anchoredEv],
          eventName: 'OffchainBatchAnchored',
          args: { batchId: 5n, appId: APP_ID, workflowKey: WORKFLOW_KEY },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'address' }],
          [1n, preparedRoot, 2, SIGNER.address],
        ),
        blockNumber: '0x2',
        blockHash: bh(2n),
        transactionHash: `0x${'b1'.repeat(32)}`,
        transactionIndex: '0x0',
        logIndex: '0x0',
        removed: false,
      },
      {
        address: dep.offchainAnchor,
        topics: encodeEventTopics({
          abi: [revokedEv],
          eventName: 'OffchainReceiptRevoked',
          args: { appId: zeroHash, receiptDigest: rRevoked.digest, actor: SIGNER.address },
        }),
        data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('backfill-retry-revoked'))]),
        blockNumber: '0x2',
        blockHash: bh(2n),
        transactionHash: `0x${'b2'.repeat(32)}`,
        transactionIndex: '0x1',
        logIndex: '0x1',
        removed: false,
      },
    ];

    const originalReconcile = AvaOffchainStore.prototype.reconcileEvents;
    let injectedOnce = false;
    AvaOffchainStore.prototype.reconcileEvents = function patched(events, options) {
      if (!injectedOnce && options?.fullReset === true && options.checkpoint && this.get(rAnchored.digest) !== undefined) {
        injectedOnce = true;
        throw new Error('injected transient backfill reconcile failure');
      }
      return originalReconcile.call(this, events, options);
    };
    try {
      await assert.rejects(
        () => buildAvaService({
          client,
          sdk,
          databasePath: dbPath,
          token: TOKEN,
          enableOffchainReceipts: true,
          offchainAnchorAddress: dep.offchainAnchor,
          allowSourceExpansion: true,
        }),
        /injected transient backfill reconcile failure/,
      );
    } finally {
      AvaOffchainStore.prototype.reconcileEvents = originalReconcile;
    }
    assert.equal(injectedOnce, true, `head=${restartHead}: backfill must invoke fullReset reconcileEvents`);

    const db = new DatabaseSync(dbPath);
    try {
      const pending = db.prepare("SELECT value FROM q_meta WHERE key = 'pending_backfill'").get();
      const checkpoint = db.prepare("SELECT value FROM o_meta WHERE key = 'reconcile_checkpoint'").get() as { value?: string } | undefined;
      assert.equal(pending, undefined);
      assert.equal(checkpoint?.value ?? '', '', `head=${restartHead}: failed backfill reconcile must clear persisted checkpoint`);
    } finally {
      db.close();
    }

    head = restartHead;
    const restarted = await buildAvaService({
      client,
      sdk,
      databasePath: dbPath,
      token: TOKEN,
      enableOffchainReceipts: true,
      offchainAnchorAddress: dep.offchainAnchor,
    });
    try {
      const anchoredAfter = restarted.offchainStore!.get(rAnchored.digest);
      const revokedAfter = restarted.offchainStore!.get(rRevoked.digest);
      assert.equal(anchoredAfter?.substrate, 'anchored-receipt', `head=${restartHead}: backfilled OffchainBatchAnchored must reconcile on restart`);
      assert.equal(anchoredAfter?.chainBatchId, '5');
      assert.equal(revokedAfter?.substrate, 'revoked', `head=${restartHead}: backfilled OffchainReceiptRevoked must reconcile on restart`);
    } finally {
      await restarted.app.close();
    }
  }
});

describe('hardening regressions (isolated batch 2b)', { concurrency: 4 }, () => {

test('POST /v1/offchain/receipts reconciles canonical revocation when verifiedAt snapshot is orphaned by a concurrent reorg', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-offchain-orphan-reorg-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const block2ForkA = keccak256(toHex('orphan-reorg:forkA:2'));
  const block2ForkB = keccak256(toHex('orphan-reorg:forkB:2'));
  const revokedEv = offchainAnchorAbi.find(e => e.type === 'event' && e.name === 'OffchainReceiptRevoked')!;
  const domain = { chainId: 31337, verifyingContract: dep.offchainAnchor };
  const receipt: OffchainReceipt = {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: AUTH_ID,
    commitment: keccak256(toHex('orphan-reorg-commit')),
    scopeHash: keccak256(toHex('orphan-reorg-scope')),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('orphan-reorg-nonce')),
    uri: 'ava://offchain/orphan-reorg',
  };
  const signed = await signOffchainReceipt(SIGNER, domain, receipt);

  const forkBLogs = [
    {
      address: dep.offchainAnchor,
      topics: encodeEventTopics({
        abi: [revokedEv],
        eventName: 'OffchainReceiptRevoked',
        args: { appId: APP_ID, receiptDigest: signed.digest, actor: SIGNER.address },
      }),
      data: encodeAbiParameters([{ type: 'bytes32' }], [keccak256(toHex('revoked-on-fork-b'))]),
      blockNumber: '0x2',
      blockHash: block2ForkB,
      transactionHash: `0x${'f2'.repeat(32)}`,
      transactionIndex: '0x0',
      logIndex: '0x0',
      removed: false,
    },
  ];

  // Serve stale Fork A only for the two getBlock calls inside store.submit's withCanonicalSnapshot,
  // then return canonical Fork B for the post-submit sync().
  let serveStaleForkACount = 0;

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x2';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_getBlockByNumber') {
          const [tag] = params as [string];
          if (tag === '0x0') {
            return { number: '0x0', hash: GENESIS, parentHash: zeroHash, timestamp: toHex(1_700_000_000n), logsBloom: ZERO_BLOOM, transactions: [] };
          }
          if (tag === '0x1') {
            return { number: '0x1', hash: BLOCK1, parentHash: GENESIS, timestamp: toHex(1_700_000_001n), logsBloom: ZERO_BLOOM, transactions: [] };
          }
          const hash2 = serveStaleForkACount > 0 ? (serveStaleForkACount -= 1, block2ForkA) : block2ForkB;
          return { number: '0x2', hash: hash2, parentHash: BLOCK1, timestamp: toHex(1_700_000_002n), logsBloom: ZERO_BLOOM, transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          if (filter.blockHash?.toLowerCase() === block2ForkB.toLowerCase()) return forkBLogs;
          return [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          if (functionName in dep.links) return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
          if (functionName === 'isAuthorisedSubject') return encodeFunctionResult({ abi, functionName, result: true });
          if (functionName === 'isReceiptRevoked') return encodeFunctionResult({ abi, functionName, result: false });
          if (functionName === 'materializedIdByDigest') return encodeFunctionResult({ abi, functionName, result: 0n });
          if (functionName === 'getVerifiedPackageContext') {
            return encodeFunctionResult({
              abi,
              functionName,
              result: { packageId: 1n, appId: APP_ID, workflowKey: WORKFLOW_KEY, version: 1n, compatibilityKey: zeroHash, authorityId: AUTH_ID },
            });
          }
          return encodeFunctionResult({ abi, functionName, result: defaultResult(abi, functionName) });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses: dep.addresses }),
    databasePath: join(dir, 'orphan-reorg.sqlite'),
    token: TOKEN,
    enableOffchainReceipts: true,
    offchainAnchorAddress: dep.offchainAnchor,
    readFreshness: 'cached',
  });
  t.after(() => service.app.close());

  // liveQuery is already synced to canonical Fork B (block 2 = block2ForkB, containing OffchainReceiptRevoked at block 2).
  assert.equal(service.query.health().indexedBlockHash, block2ForkB);

  // Arm stale Fork A for the 2 getBlock reads inside store.submit (latest + confirmCanonicalSnapshot),
  // so submit() verifies at orphaned block2ForkA while liveQuery holds canonical block2ForkB.
  serveStaleForkACount = 2;
  const res = await service.app.inject({
    method: 'POST',
    url: '/v1/offchain/receipts',
    headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    payload: { receipt: serializeSignedOffchainReceipt(signed) },
  });
  assert.equal(res.statusCode, 200, res.body);
  assert.equal(res.json().substrate, 'revoked', 'orphaned verifiedAt must sync and reconcile canonical block-2 revocation');
  assert.equal(service.offchainStore!.get(signed.digest)?.substrate, 'revoked');
});

test('HTTP transaction routes accept ~80 KiB raw payloads up to 128 KiB while keeping 150 KB global bodyLimit on other routes and constant-time bearer auth', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-large-tx-bodylimit-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getCode') {
          const [target] = params as [Address];
          return target.toLowerCase() === SIGNER.address.toLowerCase() ? '0x' : '0x6000';
        }
        if (method === 'eth_getLogs') return [];
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return { number: isZero ? '0x0' : '0x1', hash: isZero ? GENESIS : BLOCK1, parentHash: isZero ? zeroHash : GENESIS, timestamp: '0x6553f100', logsBloom: ZERO_BLOOM, transactions: [] };
        }
        if (method === 'eth_sendRawTransaction') return keccak256((params as [Hex])[0]);
        if (method === 'eth_getTransactionReceipt') return null;
        if (method === 'eth_getTransactionByHash') return { hash: (params as [Hex])[0] };
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName } = decodeFunctionData({ abi, data });
          return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const service = await buildAvaService({
    client,
    sdk: new AvaSdk({ chainId: 31337, addresses: dep.addresses }),
    databasePath: join(dir, 'large-tx.sqlite'),
    token: TOKEN,
    enableOffchainReceipts: true,
    offchainAnchorAddress: dep.offchainAnchor,
  });
  t.after(() => service.app.close());

  // Constant-time SHA-256 bearer check rejects missing, shorter, longer, and same-length wrong tokens.
  for (const auth of [undefined, 'Bearer short', `Bearer ${TOKEN}extra`, `Bearer ${'x'.repeat(TOKEN.length)}`]) {
    const res = await service.app.inject({
      method: 'POST',
      url: '/v1/sync',
      headers: { host: '127.0.0.1', ...(auth ? { authorization: auth } : {}) },
    });
    assert.equal(res.statusCode, 401);
    assert.deepEqual(res.json(), { error: 'bearer_token_required' });
  }

  // Construct an ~85 KiB raw EIP-1559 transaction (>150 KB JSON body, >140,000 old rawTxSchema cap, <=128 KiB Ethereum limit).
  const largeData = `0x${'ab'.repeat(85 * 1024)}` as Hex;
  const rawTx1 = await SIGNER.signTransaction({
    type: 'eip1559',
    chainId: 31337,
    nonce: 0,
    to: dep.addresses.kernel,
    data: largeData,
    gas: 2_000_000n,
    maxFeePerGas: 100n,
    maxPriorityFeePerGas: 10n,
  });
  const rawTx2 = await SIGNER.signTransaction({
    type: 'eip1559',
    chainId: 31337,
    nonce: 0,
    to: dep.addresses.kernel,
    data: largeData,
    gas: 2_000_000n,
    maxFeePerGas: 200n,
    maxPriorityFeePerGas: 20n,
  });
  assert.ok(rawTx1.length > 170_000 && rawTx1.length <= 262_146);

  const submitRes = await service.app.inject({
    method: 'POST',
    url: '/v1/transactions',
    headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    payload: { key: 'large-tx-1', serializedTransaction: rawTx1 },
  });
  assert.equal(submitRes.statusCode, 200, submitRes.body);
  assert.equal(submitRes.json().hash, keccak256(rawTx1));

  const recoverRes = await service.app.inject({
    method: 'POST',
    url: '/v1/transactions/large-tx-1/recover',
    headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    payload: { serializedTransaction: rawTx1 },
  });
  assert.equal(recoverRes.statusCode, 200, recoverRes.body);
  assert.equal(recoverRes.json().hash, keccak256(rawTx1));

  const replaceRes = await service.app.inject({
    method: 'POST',
    url: '/v1/transactions/large-tx-1/replace',
    headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}` },
    payload: { serializedTransaction: rawTx2 },
  });
  assert.equal(replaceRes.statusCode, 200, replaceRes.body);
  assert.equal(replaceRes.json().hash, keccak256(rawTx2));

  // Non-transaction routes still enforce the 150 KB global bodyLimit.
  const oversizeOtherRes = await service.app.inject({
    method: 'POST',
    url: '/v1/offchain/receipts',
    headers: { host: '127.0.0.1', authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
    payload: JSON.stringify({ receipt: 'x'.repeat(160_000) }),
  });
  assert.equal(oversizeOtherRes.statusCode, 400);
  assert.deepEqual(oversizeOtherRes.json(), { error: 'invalid_request' });
});
});

test('beginTestArtifacts creates AVA_TEST_OUTPUT_ROOT with 0o700 and checks artifact capacity only inside .local or .tmp', async t => {
  const projectRoot = await mkdtemp(resolve(tmpdir(), 'ava-test-artifacts-env-'));
  const externalRoot = await mkdtemp(resolve(tmpdir(), 'ava-test-artifacts-ext-'));
  const previousEnv = process.env.AVA_TEST_OUTPUT_ROOT;
  t.after(async () => {
    if (previousEnv === undefined) delete process.env.AVA_TEST_OUTPUT_ROOT;
    else process.env.AVA_TEST_OUTPUT_ROOT = previousEnv;
    await rm(projectRoot, { recursive: true, force: true });
    await rm(externalRoot, { recursive: true, force: true });
  });

  // Seed a small file inside .tmp so capacity check fails when limitBytes=1.
  await mkdir(resolve(projectRoot, '.tmp'), { recursive: true });
  await writeFile(resolve(projectRoot, '.tmp/seed.bin'), Buffer.alloc(4096, 1));

  // Target inside .tmp creates directory with 0o700 when within capacity, and rejects when capacity exceeded.
  const insideTmp = resolve(projectRoot, '.tmp/custom-nested/out');
  process.env.AVA_TEST_OUTPUT_ROOT = insideTmp;
  await assert.rejects(beginTestArtifacts(projectRoot, 1), /Artifact capacity reached/);
  const tmpRun = await beginTestArtifacts(projectRoot);
  assert.equal(tmpRun.directory, insideTmp);
  assert.equal(tmpRun.owned, false);
  const tmpStat = await stat(insideTmp);
  assert.equal(tmpStat.isDirectory(), true);
  assert.equal(tmpStat.mode & 0o777, 0o700);

  // Target inside .local also enforces capacity check and creates directory.
  const insideLocal = resolve(projectRoot, '.local/custom-out');
  process.env.AVA_TEST_OUTPUT_ROOT = insideLocal;
  await assert.rejects(beginTestArtifacts(projectRoot, 1), /Artifact capacity reached/);
  const localRun = await beginTestArtifacts(projectRoot);
  assert.equal(localRun.directory, insideLocal);
  assert.equal((await stat(insideLocal)).mode & 0o777, 0o700);

  // Target outside .local/.tmp bypasses project capacity check while still creating the target directory with 0o700.
  const outsideTarget = resolve(externalRoot, 'custom-external/out');
  process.env.AVA_TEST_OUTPUT_ROOT = outsideTarget;
  const extRun = await beginTestArtifacts(projectRoot, 1);
  assert.equal(extRun.directory, outsideTarget);
  assert.equal((await stat(outsideTarget)).mode & 0o777, 0o700);
});

describe('hardening regressions (isolated batch 3)', { concurrency: 4 }, () => {
test('AvaQuery batched state history, q_events_event_order index plans, and rollback sync without redundant getBlock', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-query-batch-opt-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const dep = makeCoreDeployment();
  const formedEv = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const transEv = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateTransitioned')!;
  const bh = (n: bigint) => (n === 0n ? GENESIS : toHex(n + 100n, { size: 32 }));
  let head = 3n;
  const blockReads: bigint[] = [];

  const logsByHeight = new Map<bigint, Record<string, unknown>[]>([
    [1n, [
      {
        address: dep.addresses.kernel,
        topics: encodeEventTopics({ abi: [formedEv], eventName: 'RecognisedStateFormed', args: { id: 1n, governedObjectId: 1n, appId: APP_ID } }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
          [1n, 1, 1, 10n, SIGNER.address],
        ),
        blockNumber: '0x1', blockHash: bh(1n), transactionHash: `0x${'10'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x0', removed: false,
      },
      {
        address: dep.addresses.kernel,
        topics: encodeEventTopics({ abi: [transEv], eventName: 'RecognisedStateTransitioned', args: { transitionId: 11n, recognisedStateId: 1n, appId: APP_ID } }),
        data: encodeAbiParameters(
          [{ type: 'uint8' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'bytes32' }, { type: 'address' }],
          [1, 1, 1, 2, zeroHash, SIGNER.address],
        ),
        blockNumber: '0x1', blockHash: bh(1n), transactionHash: `0x${'11'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x1', removed: false,
      },
      {
        address: dep.addresses.kernel,
        topics: encodeEventTopics({ abi: [transEv], eventName: 'RecognisedStateTransitioned', args: { transitionId: 12n, recognisedStateId: 1n, appId: APP_ID } }),
        data: encodeAbiParameters(
          [{ type: 'uint8' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'bytes32' }, { type: 'address' }],
          [1, 1, 2, 3, zeroHash, SIGNER.address],
        ),
        blockNumber: '0x1', blockHash: bh(1n), transactionHash: `0x${'12'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x2', removed: false,
      },
    ]],
    [2n, [
      {
        address: dep.addresses.kernel,
        topics: encodeEventTopics({ abi: [formedEv], eventName: 'RecognisedStateFormed', args: { id: 2n, governedObjectId: 2n, appId: APP_ID } }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
          [1n, 1, 1, 20n, SIGNER.address],
        ),
        blockNumber: '0x2', blockHash: bh(2n), transactionHash: `0x${'20'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x0', removed: false,
      },
      {
        address: dep.addresses.kernel,
        topics: encodeEventTopics({ abi: [transEv], eventName: 'RecognisedStateTransitioned', args: { transitionId: 13n, recognisedStateId: 1n, appId: APP_ID } }),
        data: encodeAbiParameters(
          [{ type: 'uint8' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'bytes32' }, { type: 'address' }],
          [1, 1, 3, 4, zeroHash, SIGNER.address],
        ),
        blockNumber: '0x2', blockHash: bh(2n), transactionHash: `0x${'21'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x1', removed: false,
      },
    ]],
  ]);

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return toHex(head);
        if (method === 'eth_getBlockByNumber') {
          const n = BigInt((params as [string])[0]);
          blockReads.push(n);
          return { number: toHex(n), hash: bh(n), parentHash: n === 0n ? zeroHash : bh(n - 1n), logsBloom: ZERO_BLOOM, timestamp: toHex(1000n + n), transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [{ blockHash }] = params as [{ blockHash: Hex }];
          for (const [n, logs] of logsByHeight) {
            if (bh(n).toLowerCase() === blockHash.toLowerCase()) return logs;
          }
          return [];
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  const query = new AvaQuery({
    client,
    databasePath: join(dir, 'batch-opt.sqlite'),
    sources: { kernel: { address: dep.addresses.kernel, abi: avaAbis.kernel } },
  });
  t.after(() => query.close());
  await query.sync();

  // Batched formation metadata lookup respects maxBlock, deduplicates, and omits missing states.
  const metaAll = query.recognisedStateFormedMetaForStates([1n, 2n, 1n, 99n]);
  assert.deepEqual(metaAll.get(1n), { blockNumber: 1n, transitionId: 10n });
  assert.deepEqual(metaAll.get(2n), { blockNumber: 2n, transitionId: 20n });
  assert.equal(metaAll.has(99n), false);
  const metaAt1 = query.recognisedStateFormedMetaForStates([1n, 2n], 1n);
  assert.deepEqual(metaAt1.get(1n), { blockNumber: 1n, transitionId: 10n });
  assert.equal(metaAt1.has(2n), false);

  // Batched transition IDs lookup respects limitPerState truncation and maxBlock.
  const trLimited = query.recognisedStateTransitionIdsForStates([1n, 2n, 99n], undefined, 2);
  assert.deepEqual(trLimited.get(1n), { items: [11n, 12n], truncated: true });
  assert.deepEqual(trLimited.get(2n), { items: [], truncated: false });
  assert.deepEqual(trLimited.get(99n), { items: [], truncated: false });
  const trAt1 = query.recognisedStateTransitionIdsForStates([1n], 1n, 2);
  assert.deepEqual(trAt1.get(1n), { items: [11n, 12n], truncated: false });

  // Verify EXPLAIN QUERY PLAN for both batched queries and event-only query (no SCAN on q_events, no TEMP B-TREE).
  const db = (query as unknown as { db: DatabaseSync }).db;
  const maxHeight = '9'.padStart(78, '0');
  const formedMetaPlan = (db.prepare(`
    EXPLAIN QUERY PLAN
    SELECT ids.value AS state_id,
      (SELECT json_array(e.height, json_extract(e.args, '$.transitionId'))
        FROM q_events e
        WHERE e.source = 'kernel'
          AND e.event = 'RecognisedStateFormed'
          AND CAST(json_extract(e.args, '$.id') AS TEXT) = ids.value
          AND e.height <= ?
        ORDER BY e.height ASC, e.log_index ASC
        LIMIT 1) AS meta
    FROM json_each(?) AS ids
  `).all(maxHeight, JSON.stringify(['1', '2'])) as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(formedMetaPlan, /SEARCH e USING INDEX q_events_kernel_formed_by_id/);
  assert.doesNotMatch(formedMetaPlan, /\bSCAN\s+(?:e|q_events)\b/i);
  assert.doesNotMatch(formedMetaPlan, /TEMP B-TREE/i);

  const transitionsPlan = (db.prepare(`
    EXPLAIN QUERY PLAN
    SELECT ids.value AS group_id,
      (SELECT json_group_array(val) FROM (
        SELECT json_extract(e.args, '$.transitionId') AS val
        FROM q_events e
        WHERE e.source = 'kernel'
          AND e.event = 'RecognisedStateTransitioned'
          AND CAST(json_extract(e.args, '$.recognisedStateId') AS TEXT) = ids.value
          AND e.height <= ?
        ORDER BY e.height ASC, e.log_index ASC
        LIMIT ?
      )) AS vals
    FROM json_each(?) AS ids
  `).all(maxHeight, 201, JSON.stringify(['1', '2'])) as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(transitionsPlan, /SEARCH e USING INDEX q_events_kernel_state_transitions/);
  assert.doesNotMatch(transitionsPlan, /\bSCAN\s+(?:e|q_events)\b/i);
  assert.doesNotMatch(transitionsPlan, /TEMP B-TREE/i);

  const eventOnlyPlan = (db.prepare(
    'EXPLAIN QUERY PLAN SELECT e.*, b.hash, b.parent_hash FROM q_events e JOIN q_blocks b ON b.height = e.height WHERE e.event = ? ORDER BY e.height ASC, e.log_index ASC LIMIT 50',
  ).all('RecognisedStateFormed') as { detail: string }[]).map(r => r.detail).join(' | ');
  assert.match(eventOnlyPlan, /SEARCH e USING INDEX q_events_event_order/);
  assert.doesNotMatch(eventOnlyPlan, /\bSCAN\b/i);
  assert.doesNotMatch(eventOnlyPlan, /TEMP B-TREE/i);

  // Rollback sync (head 3 -> 1) verifies ancestor block 1 once and does NOT issue a redundant post-commit getBlock(1).
  blockReads.length = 0;
  head = 1n;
  const rolled = await query.sync();
  assert.equal(rolled.indexedBlock, '1');
  assert.equal(
    blockReads.filter(n => n === 1n).length,
    1,
    `expected single getBlock(1) during rollback sync, got ${JSON.stringify(blockReads.map(String))}`,
  );
});

test('concurrency helpers reject NaN and non-positive integer bounds instead of silently skipping work', async () => {
  let called = 0;
  const aborted = new AbortController();
  aborted.abort();
  for (const badConcurrency of [Number.NaN, 0, -1, 1.5, Number.POSITIVE_INFINITY]) {
    await assert.rejects(() => runBounded(3, badConcurrency, async () => { called++; }), RangeError);
    await assert.rejects(() => runBounded(0, badConcurrency, async () => { called++; }), RangeError);
    await assert.rejects(() => mapBounded([1, 2, 3], badConcurrency, async x => { called++; return x; }), RangeError);
    await assert.rejects(() => mapBounded([], badConcurrency, async x => { called++; return x; }), RangeError);
    await assert.rejects(() => mapBounded([1], badConcurrency, async x => { called++; return x; }, aborted.signal), RangeError);
    await assert.rejects(() => mapChunksBounded([1, 2, 3], 2, badConcurrency, async c => { called++; return c; }), RangeError);
    await assert.rejects(() => mapChunksBounded([], 2, badConcurrency, async c => { called++; return c; }), RangeError);
  }
  for (const badCount of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY]) {
    await assert.rejects(() => runBounded(badCount, 2, async () => { called++; }), RangeError);
  }
  for (const badChunk of [Number.NaN, 0, -2, 1.5, Number.POSITIVE_INFINITY]) {
    await assert.rejects(() => mapChunksBounded([1, 2, 3], badChunk, 2, async c => { called++; return c; }), RangeError);
  }
  assert.equal(called, 0);
});

test('inspectAnvilState hashes chunks inside pipeline without leaving dangling data listeners on failure', async () => {
  const payload = JSON.stringify({
    best_block_number: 2,
    blocks: [
      { header: { number: '0x0', timestamp: '0x65' } },
      { header: { number: '0x2', timestamp: '0x67' } },
    ],
  });
  const buf = Buffer.from(payload, 'utf8');
  const chunks = [buf.subarray(0, 17), buf.subarray(17, 51), buf.subarray(51)];
  const parsed = await inspectAnvilState(Readable.from(chunks), 2n);
  assert.equal(parsed.sha256, createHash('sha256').update(buf).digest('hex'));
  assert.equal(parsed.genesisTimestamp, 0x65n);
  assert.equal(parsed.bestBlockNumber, 2n);
  assert.equal(parsed.containsHead, true);

  const malformed = Readable.from([Buffer.from('{invalid-json', 'utf8')]);
  await assert.rejects(() => inspectAnvilState(malformed, 1n));
  assert.equal(malformed.listenerCount('data'), 0);
});

test('custodyOperatorMain sanitizes malformed JSON errors to E_CUSTODY without leaking file content', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-custody-op-malformed-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const badCfg = join(dir, 'bad.json');
  await writeFile(badCfg, '{"vaultPath": SYNTHETIC_CONFIG_SECRET_TOKEN}');
  const custodyOperatorUrl = new URL('../src/custody-operator.ts', import.meta.url).href;
  const probe = await execNode(
    [
      '--import', import.meta.resolve('tsx'),
      '--input-type=module',
      '-e',
      `import assert from 'node:assert/strict';
       import { custodyOperatorMain } from ${JSON.stringify(custodyOperatorUrl)};
       await assert.rejects(
         custodyOperatorMain(['inspect', 'bad.json']),
         err => err instanceof Error && err.message === 'E_CUSTODY',
       );`,
    ],
    { cwd: dir },
  );
  assert.equal(probe.status, 0, probe.stderr);
  assert.doesNotMatch(probe.stderr + probe.stdout, /SYNTHETIC_CONFIG_SECRET_TOKEN/);
});

test('AvaTransactions fails fast in constructor on persisted chainId, expectedGenesisHash, or chainAnchorBlock mismatch', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-tx-ctx-pin-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'relay.sqlite');
  const target = addr(77);
  const anchorHash = `0x${'aa'.repeat(32)}` as Hex;
  const otherHash = `0x${'bb'.repeat(32)}` as Hex;
  const offlineClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async () => { throw new Error('offline rpc'); },
    }, { retryCount: 0 }),
  });

  const initial = new AvaTransactions({
    client: offlineClient,
    databasePath: dbPath,
    allowedTargets: [target],
    chainId: 84532,
    expectedGenesisHash: anchorHash,
    chainAnchorBlock: 10n,
  });
  initial.bindChain(84532, anchorHash);
  initial.close();

  assert.throws(
    () => new AvaTransactions({
      client: offlineClient,
      databasePath: dbPath,
      allowedTargets: [target],
      chainId: 31337,
    }),
    TransactionValidationError,
  );
  assert.throws(
    () => new AvaTransactions({
      client: offlineClient,
      databasePath: dbPath,
      allowedTargets: [target],
      chainId: 84532,
      expectedGenesisHash: otherHash,
      chainAnchorBlock: 10n,
    }),
    TransactionValidationError,
  );
  assert.throws(
    () => new AvaTransactions({
      client: offlineClient,
      databasePath: dbPath,
      allowedTargets: [target],
      chainId: 84532,
      expectedGenesisHash: anchorHash,
      chainAnchorBlock: 11n,
    }),
    TransactionValidationError,
  );
  const matching = new AvaTransactions({
    client: offlineClient,
    databasePath: dbPath,
    allowedTargets: [target],
    chainId: 84532,
    expectedGenesisHash: anchorHash,
    chainAnchorBlock: 10n,
  });
  matching.close();
});

test('resolveSettledSupports and /v1/recognitions/:id/impact fail closed on mismatched batch result lengths', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ava-batch-len-guard-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dep = makeCoreDeployment();
  const sdk = new AvaSdk({ chainId: 31337, addresses: dep.addresses });
  const regEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'GovernedObjectRegistered')!;
  const formedEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const block1Logs = [
    {
      address: dep.addresses.kernel,
      topics: encodeEventTopics({ abi: [formedEvent], eventName: 'RecognisedStateFormed', args: { id: 1n, governedObjectId: 1n, appId: APP_ID } }),
      data: encodeAbiParameters([{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }], [1n, 1, 1, 1n, SIGNER.address]),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: `0x${'01'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
    {
      address: dep.addresses.kernel,
      topics: encodeEventTopics({ abi: [regEvent], eventName: 'GovernedObjectRegistered', args: { id: 2n, appId: APP_ID, objectTypeKey: WORKFLOW_KEY } }),
      data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }], [zeroHash, 0n, zeroHash, 1n, zeroHash, SIGNER.address]),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: `0x${'02'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x1', removed: false,
    },
    {
      address: dep.addresses.kernel,
      topics: encodeEventTopics({ abi: [formedEvent], eventName: 'RecognisedStateFormed', args: { id: 2n, governedObjectId: 2n, appId: APP_ID } }),
      data: encodeAbiParameters([{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }], [1n, 1, 1, 2n, SIGNER.address]),
      blockNumber: '0x1', blockHash: BLOCK1, transactionHash: `0x${'03'.repeat(32)}`, transactionIndex: '0x0', logIndex: '0x2', removed: false,
    },
  ];
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            timestamp: '0x1',
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash?.toLowerCase() === BLOCK1.toLowerCase() ? block1Logs : [];
        }
        if (method === 'eth_call') {
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          const abi = dep.abis[to.toLowerCase()]!;
          const { functionName, args = [] } = decodeFunctionData({ abi, data });
          if (functionName in dep.links) {
            return encodeFunctionResult({ abi, functionName, result: dep.links[functionName]! });
          }
          const base = defaultResult(abi, functionName);
          let res: unknown = base;
          if (functionName === 'getRecognisedState') {
            const sid = args[0] as bigint;
            res = { ...(base as Record<string, unknown>), id: sid, governedObjectId: sid, appId: APP_ID, workflowKey: WORKFLOW_KEY, packageId: 1n, lastTransitionId: sid };
          } else if (functionName === 'getDependencies') {
            res = [{ recognisedStateId: 1n, transitionId: 1n }];
          } else if (functionName === 'dependenciesCurrentBatch') {
            // Malformed truncated response (0 flags for 1 queried object) must fail closed with 503.
            res = [];
          }
          return encodeFunctionResult({ abi, functionName, result: res });
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });

  await assert.rejects(
    () => resolveSettledSupports(client, sdk, [1n, 2n], [{ status: 'success', result: undefined }], { blockHash: BLOCK1, requireCanonical: true }),
    AvaReadError,
  );

  const service = await buildAvaService({
    client,
    sdk,
    databasePath: join(dir, 'impact-len.sqlite'),
    token: TOKEN,
    readFreshness: 'cached',
  });
  t.after(() => service.app.close());

  const res = await service.app.inject({ method: 'GET', url: '/v1/recognitions/1/impact', headers: { host: '127.0.0.1' } });
  assert.equal(res.statusCode, 503, res.body);
  assert.deepEqual(res.json(), { error: 'chain_or_query_unavailable' });
});

test('bounded uint256 parsers reject oversized and out-of-range inputs across CLI, query cursor, offchain store, relay tx, and anvil state', async t => {
  // 1. Direct boundary checks on shared uint256 parsers.
  assert.equal(parseUint256Decimal('0'), 0n);
  assert.equal(parseUint256Decimal(MAX_UINT256.toString()), MAX_UINT256);
  assert.equal(parseUint256Decimal((MAX_UINT256 + 1n).toString()), undefined);
  assert.equal(parseUint256Decimal('01'), undefined);
  assert.equal(parseUint256Decimal(`1${'0'.repeat(50_000)}`), undefined);
  assert.equal(parseUint256Hex('0x0'), 0n);
  assert.equal(parseUint256Hex(`0x${'f'.repeat(64)}`), MAX_UINT256);
  assert.equal(parseUint256Hex(`0x1${'0'.repeat(64)}`), undefined);
  assert.equal(parseUint256Hex(`0x${'f'.repeat(50_000)}`), undefined);

  const dir = await mkdtemp(resolve(tmpdir(), 'ava-uint256-bounds-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  // 2. CLI rejects oversized / >uint256 startBlock and chainAnchorBlock before BigInt parsing.
  const cliCases = [
    ['huge-start.json', { startBlock: `1${'0'.repeat(200_000)}` }, /startBlock must be a nonnegative decimal string/],
    ['overflow-start.json', { startBlock: (MAX_UINT256 + 1n).toString() }, /startBlock must be a nonnegative decimal string/],
    ['huge-anchor.json', { chainPolicy: { chainAnchorBlock: `1${'0'.repeat(200_000)}` } }, /chainPolicy\.chainAnchorBlock must be a nonnegative decimal string/],
  ] as const;
  const tsxImport = import.meta.resolve('tsx');
  await Promise.all(cliCases.map(([name, payload]) => writeFile(resolve(dir, name), JSON.stringify(payload))));
  await Promise.all(cliCases.map(async ([name, , expected]) => {
    const proc = await execNode(['--import', tsxImport, cliPath, name], { cwd: dir });
    assert.equal(proc.status, 1, proc.stderr);
    assert.match(proc.stderr, expected);
  }));

  // 3. AvaQuery.events rejects crafted cursors whose block number exceeds uint256 or has leading zeros.
  const targetAddr = addr(44);
  const pingAbi = parseAbi(['event Ping(uint256 indexed id)']);
  const pingEv = pingAbi[0]!;
  const queryClient = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const isZero = (params as [string])[0] === '0x0';
          return {
            number: isZero ? '0x0' : '0x1',
            hash: isZero ? GENESIS : BLOCK1,
            parentHash: isZero ? zeroHash : GENESIS,
            logsBloom: ZERO_BLOOM,
            transactions: [],
          };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          if (filter.blockHash?.toLowerCase() !== BLOCK1.toLowerCase()) return [];
          return [0, 1].map(idx => ({
            address: targetAddr,
            topics: encodeEventTopics({ abi: [pingEv], eventName: 'Ping', args: { id: BigInt(idx + 1) } }),
            data: '0x',
            blockNumber: '0x1',
            blockHash: BLOCK1,
            transactionHash: `0x${'aa'.repeat(32)}`,
            transactionIndex: '0x0',
            logIndex: toHex(idx),
            removed: false,
          }));
        }
        throw new Error(`Unexpected RPC ${method}`);
      },
    }, { retryCount: 0 }),
  });
  const query = new AvaQuery({
    client: queryClient,
    databasePath: join(dir, 'cursor-bounds.sqlite'),
    sources: { ping: { address: targetAddr, abi: pingAbi } },
  });
  t.after(() => query.close());
  await query.sync();
  const page1 = query.events({ limit: 1 });
  assert.ok(page1.nextCursor);
  const decodedCursor = JSON.parse(Buffer.from(page1.nextCursor, 'base64url').toString('utf8')) as Record<string, unknown>;
  for (const badBlock of ['01', (MAX_UINT256 + 1n).toString(), '9'.repeat(1400)]) {
    const forged = Buffer.from(JSON.stringify({ ...decodedCursor, b: badBlock })).toString('base64url');
    assert.throws(() => query.events({ limit: 1, after: forged }), QueryCursorError);
  }

  // 4. AvaOffchainStore rejects >uint256 / oversized receipt fields and corrupted stored envelopes/checkpoints.
  const dep = makeCoreDeployment();
  const offchainDbPath = join(dir, 'offchain-bounds.sqlite');
  const offchainStore = new AvaOffchainStore({
    client: queryClient,
    databasePath: offchainDbPath,
    chainId: 31337,
    authorityMatrixAddress: dep.addresses.authority,
    anchorAddress: dep.offchainAnchor,
  });
  t.after(() => offchainStore.close());
  const baseObjEnvelope = {
    domain: { chainId: 31337, verifyingContract: dep.offchainAnchor },
    receipt: {
      version: 'ava.offchain-receipt.v1',
      kind: OffchainReceiptKind.Attestation,
      appId: APP_ID,
      workflowKey: WORKFLOW_KEY,
      packageId: '1',
      roleKey: ROLE_KEY,
      actionKey: ACTION_KEY,
      authorityId: AUTH_ID,
      signer: SIGNER.address,
      subjectId: AUTH_ID,
      commitment: zeroHash,
      scopeHash: zeroHash,
      parentReceiptHash: zeroHash,
      issuedAt: '1',
      expiresAt: '0',
      nonce: zeroHash,
      uri: 'ava://bounds',
    },
    signature: `0x${'11'.repeat(65)}`,
    digest: `0x${'22'.repeat(32)}`,
  };
  for (const badPkg of [(MAX_UINT256 + 1n).toString(), `1${'0'.repeat(50_000)}`, -1n, MAX_UINT256 + 1n]) {
    await assert.rejects(
      offchainStore.submit({ ...baseObjEnvelope, receipt: { ...baseObjEnvelope.receipt, packageId: badPkg } }),
      OffchainReceiptValidationError,
    );
  }
  const rawDb = new DatabaseSync(offchainDbPath);
  t.after(() => rawDb.close());
  const corruptDigest = `0x${'de'.repeat(32)}` as Hex;
  rawDb.prepare(`
    INSERT INTO o_receipts (
      digest, app_id, workflow_key, package_id, kind, signer, authority_id, role_key, action_key,
      issued_at, expires_at, envelope_json, status, batch_id, leaf_index, created_at
    ) VALUES (?, ?, ?, '1', 1, ?, ?, ?, ?, '1', '0', ?, 'signed', NULL, NULL, '2026-01-01T00:00:00.000Z')
  `).run(
    corruptDigest,
    APP_ID,
    WORKFLOW_KEY,
    SIGNER.address.toLowerCase(),
    AUTH_ID,
    ROLE_KEY,
    ACTION_KEY,
    JSON.stringify({
      ...baseObjEnvelope,
      receipt: { ...baseObjEnvelope.receipt, packageId: `1${'0'.repeat(10_000)}` },
    }),
  );
  assert.throws(() => offchainStore.get(corruptDigest), /Corrupted stored offchain receipt envelope/);
  rawDb.prepare("INSERT OR REPLACE INTO o_meta (key, value) VALUES ('reconcile_checkpoint', ?)").run(
    JSON.stringify({ block: '9'.repeat(1000), hash: BLOCK1 }),
  );
  assert.equal(offchainStore.getReconcileCheckpoint(), undefined);

  // 5. AvaTransactions rejects crafted RLP transactions with oversized (>32-byte) signature s before BigInt.
  const relay = new AvaTransactions({
    client: queryClient,
    databasePath: join(dir, 'tx-bounds.sqlite'),
    allowedTargets: [targetAddr],
  });
  t.after(() => relay.close());
  const oversizedSTx = toRlp([
    '0x',
    '0x01',
    '0x5208',
    targetAddr,
    '0x',
    '0x',
    '0x1b',
    '0x01',
    `0x${'ff'.repeat(4096)}`,
  ]);
  await assert.rejects(relay.submit('oversized-s', oversizedSTx), TransactionValidationError);

  // 6. inspectAnvilState ignores oversized (>uint256) decimal/hex numbers without unbounded BigInt parsing.
  const craftedDump = JSON.stringify({
    best_block_number: `1${'0'.repeat(100_000)}`,
    blocks: [
      { header: { number: `0x${'f'.repeat(100_000)}`, timestamp: '0x1' } },
      { header: { number: '0x0', timestamp: `0x${'f'.repeat(100_000)}` } },
    ],
  });
  const inspected = await inspectAnvilState(Readable.from([craftedDump]), 0n);
  assert.equal(inspected.bestBlockNumber, undefined);
  assert.equal(inspected.genesisTimestamp, undefined);
  assert.equal(inspected.containsHead, true);
});
});

test('rejects oversized decimal strings before BigInt conversion (direct parser and offchain store)', async t => {
  const dir = await mkdtemp(resolve(tmpdir(), 'ava-offchain-bigint-spy-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dep = makeCoreDeployment();
  const baseReceipt: OffchainReceipt = {
    version: 'ava.offchain-receipt.v1',
    kind: OffchainReceiptKind.Attestation,
    appId: APP_ID,
    workflowKey: WORKFLOW_KEY,
    packageId: 1n,
    roleKey: ROLE_KEY,
    actionKey: ACTION_KEY,
    authorityId: AUTH_ID,
    signer: SIGNER.address,
    subjectId: AUTH_ID,
    commitment: keccak256(toHex('bigint-spy-commit')),
    scopeHash: keccak256(toHex('bigint-spy-scope')),
    parentReceiptHash: zeroHash,
    issuedAt: 1_700_000_000n,
    expiresAt: 1_700_086_400n,
    nonce: keccak256(toHex('bigint-spy-nonce')),
    uri: 'ava://offchain/bigint-spy',
  };
  const signed = await signOffchainReceipt(SIGNER, { chainId: 31337, verifyingContract: dep.offchainAnchor }, baseReceipt);
  const store = new AvaOffchainStore({
    client: createPublicClient({
      cacheTime: 0,
      transport: custom({ request: async () => { throw new Error('unexpected RPC call'); } }),
    }),
    databasePath: join(dir, 'bigint-spy.sqlite'),
    chainId: 31337,
    authorityMatrixAddress: dep.addresses.authority,
    anchorAddress: dep.offchainAnchor,
  });
  t.after(() => store.close());

  const originalBigInt = globalThis.BigInt;
  const observed: unknown[] = [];
  const spyBigInt = ((value: string | number | bigint | boolean) => {
    observed.push(value);
    return originalBigInt(value);
  }) as unknown as BigIntConstructor;
  Object.setPrototypeOf(spyBigInt, originalBigInt);
  (globalThis as { BigInt: BigIntConstructor }).BigInt = spyBigInt;
  try {
    assert.equal(parseUint256Decimal('9'.repeat(79)), undefined);
    assert.equal(parseUint256Decimal('9'.repeat(120_000)), undefined);
    assert.equal(parseUint256Decimal('01'), undefined);
    assert.equal(observed.length, 0, `oversized or non-canonical decimals must never reach BigInt(), saw ${observed.length} call(s)`);

    for (const field of ['packageId', 'issuedAt', 'expiresAt'] as const) {
      await assert.rejects(
        store.submit({
          ...signed,
          receipt: {
            ...signed.receipt,
            packageId: signed.receipt.packageId.toString(),
            issuedAt: signed.receipt.issuedAt.toString(),
            expiresAt: signed.receipt.expiresAt.toString(),
            [field]: '9'.repeat(120_000),
          },
        }),
        err => err instanceof OffchainReceiptValidationError && err.message === `Invalid serialized bigint field ${field}`,
      );
    }
    assert.deepEqual(
      observed,
      ['1', '1', '1700000000'],
      'store.submit must only pass valid <=78-digit preceding fields to BigInt(), never oversized decimal fields',
    );

    assert.equal(parseUint256Decimal('0'), 0n);
    assert.equal(parseUint256Decimal(MAX_UINT256.toString()), MAX_UINT256);
    assert.equal(parseUint256Decimal((MAX_UINT256 + 1n).toString()), undefined);
    assert.equal(observed.length, 6);
  } finally {
    (globalThis as { BigInt: BigIntConstructor }).BigInt = originalBigInt;
  }
});
