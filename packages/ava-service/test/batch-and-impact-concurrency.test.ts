import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setImmediate as nextTurn, setTimeout as delay } from 'node:timers/promises';
import { describe, test } from 'node:test';
import Fastify from 'fastify';
import {
  createPublicClient, custom, decodeFunctionData, encodeAbiParameters, encodeErrorResult, encodeEventTopics,
  encodeFunctionResult, keccak256, multicall3Abi, toFunctionSelector, toHex, zeroHash,
  type Abi, type AbiFunction, type AbiParameter, type Address, type Hex,
} from 'viem';
import {
  AvaSdk, AvaExtensions, DELEGATION_SELECTORS, avaAbis, avaExtensionAbis, correctionsAbi, executionAbi,
  explainDependenciesAbi, requestsAbi,
  type CoreAddresses,
} from '@ava-protocol/sdk';
import { createBatchReaders, requestsSupportAbi } from '../src/batch-readers.ts';
import { registerExplainRoute, resolveIndexedStateHistory } from '../src/explain-route.ts';
import { buildAvaService } from '../src/server.ts';
import { WorkQueue, WorkQueueCancelledError } from '../src/work-queue.ts';
import { defaultResult as defaultReturn, emptyForParam as empty } from './_abi-defaults.ts';

const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const addresses = Object.fromEntries(Object.keys(avaAbis).map((name, i) => [name, address(i + 1)])) as CoreAddresses;
const optional = { decisions: address(20), procedure: address(22) };
const reviewPolicyAddress = address(23);
const correctionAddress = address(90);
const executionAddress = address(91);
const altExecutionAddress = address(92);
const dependenciesAddress = address(93);
const multicallAddress = address(99);
const genesis = `0x${'11'.repeat(32)}` as Hex;
const block1 = `0x${'22'.repeat(32)}` as Hex;
const appId = keccak256(toHex('batch.impact.concurrency.app.v1'));
const workflowKey = keccak256(toHex('batch.impact.concurrency.wf.v1'));
const token = 'batch-impact-concurrency-token-at-least-32-chars';

const abis: Record<string, Abi> = {
  ...Object.fromEntries(Object.keys(avaAbis).map(k => [addresses[k as keyof CoreAddresses].toLowerCase(), avaAbis[k as keyof CoreAddresses]])),
  [optional.decisions.toLowerCase()]: avaExtensionAbis.decisions,
  [optional.procedure.toLowerCase()]: avaExtensionAbis.procedure,
  [reviewPolicyAddress.toLowerCase()]: avaExtensionAbis.decisions,
  [correctionAddress.toLowerCase()]: correctionsAbi,
  [executionAddress.toLowerCase()]: executionAbi,
  [altExecutionAddress.toLowerCase()]: executionAbi,
  [dependenciesAddress.toLowerCase()]: explainDependenciesAbi,
};

describe('batch and impact concurrency', { concurrency: 4 }, () => {
test('unified batchCoreRequests covers matching/mismatched EXECUTION, support fallback, and corrections without support', async t => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'batch-req-'));
  let reportedExecution: Address = executionAddress;
  let misreportHeightAfterHydration = false;
  let misreportHeight = false;
  const reqEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestCreated')!;
  const caseEvent = correctionsAbi.find(i => i.type === 'event' && i.name === 'CaseAccepted')!;
  const block1Logs: unknown[] = [];
  for (let i = 1; i <= 3; i++) {
    block1Logs.push({
      address: addresses.requests,
      topics: encodeEventTopics({ abi: [reqEvent], eventName: 'RequestCreated', args: { requestId: BigInt(i), recognisedStateId: 1n, appId } }),
      data: encodeAbiParameters([{ type: 'address' }], [address(50)]),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, 'a')}`,
      transactionIndex: '0x0', logIndex: `0x${(i - 1).toString(16)}`, removed: false,
    });
  }
  block1Logs.push({
    address: correctionAddress,
    topics: encodeEventTopics({
      abi: [caseEvent],
      eventName: 'CaseAccepted',
      args: { caseId: 10n, origin: optional.procedure, originCaseId: 77n },
    }),
    data: encodeAbiParameters([{ type: 'uint8' }], [3]),
    blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'c'.repeat(64)}`,
    transactionIndex: '0x1', logIndex: '0x10', removed: false,
  });

  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = abis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;

    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = reportedExecution;
    else if (functionName === 'DECISION_REGISTRY') res = optional.decisions;
    else if (functionName === 'REVIEW_POLICY') res = reviewPolicyAddress;
    else if (functionName === 'REVIEW_POLICY_IDENTITY' || functionName === 'moduleIdentityHash') {
      res = keccak256(toHex('ava.test.review-policy.v1'));
    }
    else if (functionName === 'getRequest') {
      misreportHeight = misreportHeightAfterHydration;
      res = { ...(base as object), id: args[0], appId, workflowKey, packageId: 1n };
    } else if (functionName === 'lastResolutionIdByRequest') {
      // Requests 1 and 2 share resolution 5. Request 3 has no resolution.
      res = args[0] === 1n || args[0] === 2n ? 5n : 0n;
    } else if (functionName === 'getRequestChallenge') {
      res = { ...(base as object), id: args[0], requestId: 1n };
    } else if (functionName === 'validateCurrentSupport') {
      const reqId = args[0] as bigint;
      if (reqId === 2n) {
        return { ok: false, data: encodeErrorResult({ abi: avaAbis.requests, errorName: 'InvalidState', args: [reqId] }) };
      }
      if (reqId === 3n) {
        // Return an empty Multicall3 revert to exercise the direct support check.
        return { ok: false, data: '0x' };
      }
      res = zeroHash;
    } else if (functionName === 'isSplit') {
      res = args[0] === 1n;
    } else if (functionName === 'getDeclaration') {
      res = {
        ...(base as object),
        requestId: args[0],
        latestAttemptId: 101n,
        liveAttemptId: 101n,
        latestReportId: 202n,
        latestRecoveryId: 303n,
      };
    } else if (functionName === 'getAttempt') {
      res = { ...(base as object), id: args[0], requestId: 1n };
    } else if (functionName === 'getReport') {
      res = { ...(base as object), id: args[0], requestId: 1n };
    } else if (functionName === 'getRecovery') {
      res = { ...(base as object), id: args[0], requestId: 1n };
    } else if (functionName === 'getCase') {
      res = {
        ...(base as object),
        id: args[0],
        origin: optional.procedure,
        input: { ...(base as any).input, kind: 3, appId, originCaseId: 77n },
      };
    } else if (functionName === 'getChallenge') {
      res = { ...(base as object), id: args[0], decisionId: 88n, resolutionId: 0n };
    } else if (functionName === 'getDecision') {
      res = { ...(base as object), id: args[0], executionRequestId: 1n };
    }
    return {
      ok: true,
      data: encodeFunctionResult({ abi, functionName, result: res }),
    };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: num === '0x1' && misreportHeight ? '0x2' : '0x1', hash: block1,
                parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const results = calls.map(c => {
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        const out = handleCall(to, data);
        if (!out.ok) {
          throw { code: 3, message: 'execution reverted', data: out.data };
        }
        return out.data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const extensions = new AvaExtensions(sdk, optional);
  const service = await buildAvaService({
    client, sdk, extensions, confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'), token,
  });
  try {
    // The requests route reads support and split execution from the configured helper.
    const reqRes = await service.app.inject(`/v1/requests?appId=${appId}&limit=10`);
    assert.equal(reqRes.statusCode, 200, reqRes.body);
    const reqItems = reqRes.json().items;
    assert.equal(reqItems.length, 3);
    assert.deepEqual(reqItems.map((x: any) => x.record.id), ['1', '2', '3']);
    assert.equal(reqItems[0].resolution.id, '5');
    assert.equal(reqItems[1].resolution.id, '5');
    assert.equal(reqItems[2].resolution, null);
    assert.equal(reqItems[0].execution.helper.toLowerCase(), executionAddress.toLowerCase());
    assert.equal(reqItems[0].execution.latestAttempt.id, '101');
    assert.equal(reqItems[0].execution.liveAttempt.id, '101');
    assert.equal(reqItems[0].execution.latestReport.id, '202');
    assert.equal(reqItems[0].execution.latestRecovery.id, '303');
    assert.equal(reqItems[1].execution, null);
    assert.equal(reqItems[0].support.usable, true);
    assert.equal(reqItems[1].support.usable, false);
    assert.equal(reqItems[1].support.reason, 'contract_reverted');
    assert.equal(reqItems[1].support.errorName, 'InvalidState');
    assert.equal(reqItems[2].support.usable, false);
    assert.equal(reqItems[2].support.reason, 'contract_reverted');
    assert.equal(reqItems[2].support.errorName, undefined);

    // When the request contract reports a different helper, read execution from that address.
    reportedExecution = altExecutionAddress;
    const altRes = await service.app.inject(`/v1/requests?appId=${appId}&limit=10`);
    assert.equal(altRes.statusCode, 200, altRes.body);
    const altItems = altRes.json().items;
    assert.equal(altItems.length, 3);
    assert.equal(altItems[0].execution.helper.toLowerCase(), altExecutionAddress.toLowerCase());
    assert.equal(altItems[0].execution.latestAttempt.id, '101');
    assert.equal(altItems[1].execution, null);
    assert.equal(altItems[0].resolution.id, '5');
    assert.equal(altItems[1].resolution.id, '5');
    assert.equal(altItems[2].support.usable, false);
    assert.equal(altItems[2].support.reason, 'contract_reverted');

    // The corrections route reads the execution request for a procedural decision with support reads disabled.
    reportedExecution = executionAddress;
    const corrRes = await service.app.inject(`/v1/corrections?appId=${appId}&limit=10`);
    assert.equal(corrRes.statusCode, 200, corrRes.body);
    const corrItems = corrRes.json().items;
    assert.equal(corrItems.length, 1);
    const execReq = corrItems[0].originRecord.decision.execution;
    assert.equal(execReq.record.id, '1');
    assert.equal(execReq.resolution.id, '5');
    assert.equal(execReq.execution.helper.toLowerCase(), executionAddress.toLowerCase());
    assert.equal('support' in execReq, false, 'batchCoreRequests(includeSupport=false) must not include support');

    await t.test('a hydrated request page rejects a matching block hash returned at the wrong height', async () => {
      misreportHeightAfterHydration = true;
      const rejected = await service.app.inject(`/v1/requests?appId=${appId}`);
      assert.equal(rejected.statusCode, 503);
      assert.equal(rejected.json().error, 'chain_or_query_unavailable');

      misreportHeight = false;
      misreportHeightAfterHydration = false;
      const recovered = await service.app.inject(`/v1/requests?appId=${appId}`);
      assert.equal(recovered.statusCode, 200);
      assert.equal(recovered.json().asOf.indexedBlockHash, block1);
      assert.equal(recovered.json().items.length, 3);
    });
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('impact endpoint executes multi-chunk Multicalls with bounded concurrency (<=4) and deterministic ordering', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'impact-conc-'));
  const NUM_OBJECTS = 550; // 5 chunks of 128
  const NUM_REQUESTS = 300;
  const supportEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestSupportBound')!;

  const regEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'GovernedObjectRegistered')!;
  const formedEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const reqEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestCreated')!;

  const block1Logs: unknown[] = [];
  let logIndex = 0;
  // State 1 is the root and belongs to object 1.
  block1Logs.push({
    address: addresses.kernel,
    topics: encodeEventTopics({
      abi: [formedEvent],
      eventName: 'RecognisedStateFormed',
      args: { id: 1n, governedObjectId: 1n, appId },
    }),
    data: encodeAbiParameters(
      [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
      [1n, 1, 1, 1n, address(50)],
    ),
    blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'01'.repeat(32)}`,
    transactionIndex: '0x0', logIndex: `0x${(logIndex++).toString(16)}`, removed: false,
  });

  // Objects 2 through 551 each have a recognised state of the same ID.
  for (let i = 2; i <= NUM_OBJECTS + 1; i++) {
    const id = BigInt(i);
    block1Logs.push({
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [regEvent],
        eventName: 'GovernedObjectRegistered',
        args: { id, appId, objectTypeKey: workflowKey },
      }),
      data: encodeAbiParameters(
        [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }],
        [zeroHash, 0n, zeroHash, 1n, zeroHash, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, '1')}`,
      transactionIndex: '0x0', logIndex: `0x${(logIndex++).toString(16)}`, removed: false,
    });
    block1Logs.push({
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [formedEvent],
        eventName: 'RecognisedStateFormed',
        args: { id, governedObjectId: id, appId },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, id, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, '2')}`,
      transactionIndex: '0x0', logIndex: `0x${(logIndex++).toString(16)}`, removed: false,
    });
  }

  // Requests 1 through 300 are candidates for the impact report.
  for (let i = 1; i <= NUM_REQUESTS; i++) {
    const reqId = BigInt(i);
    // Odd-numbered requests name state 1 as their primary state. Even-numbered requests match through a witness.
    const primaryStateId = i % 2 === 1 ? 1n : 999999n;
    const transactionHash = `0x${i.toString(16).padStart(64, '3')}`;
    // 128 legacy requests have no binding. The next two bindings belong to a different transaction or request.
    if (i > 128) {
      block1Logs.push({
        address: addresses.requests,
        topics: encodeEventTopics({
          abi: [supportEvent], eventName: 'RequestSupportBound', args: { requestId: i === 130 ? 129n : reqId },
        }),
        data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'bool' }], [block1, i === 130 || (i > 130 && i % 2 === 1)]),
        blockNumber: '0x1', blockHash: block1, transactionHash: i === 129 ? block1 : transactionHash,
        transactionIndex: '0x0', logIndex: `0x${(logIndex++).toString(16)}`, removed: false,
      });
    }
    block1Logs.push({
      address: addresses.requests,
      topics: encodeEventTopics({
        abi: [reqEvent],
        eventName: 'RequestCreated',
        args: { requestId: reqId, recognisedStateId: primaryStateId, appId },
      }),
      data: encodeAbiParameters([{ type: 'address' }], [address(50)]),
      blockNumber: '0x1', blockHash: block1, transactionHash,
      transactionIndex: '0x0', logIndex: `0x${(logIndex++).toString(16)}`, removed: false,
    });
  }

  const activeByPhase = new Map<string, number>();
  const peakByPhase = new Map<string, number>();
  const chunkCounterByPhase = new Map<string, number>();
  const dependencyOrder: number[] = [];
  let releaseFirst!: () => void;
  const secondDependencyDone = new Promise<void>(resolve => { releaseFirst = resolve; });

  let modeReads = 0, witnessReads = 0;
  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = abis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;

    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
    else if (functionName === 'getRecognisedState') {
      const sid = args[0] as bigint;
      res = { ...(base as object), id: sid, governedObjectId: sid, appId, workflowKey, packageId: 1n, lastTransitionId: sid };
    } else if (functionName === 'getDependencies') {
      res = [{ recognisedStateId: 1n, transitionId: 1n }];
    } else if (functionName === 'dependenciesCurrentBatch') {
      const ids = args[0] as readonly bigint[];
      res = ids.map(id => id % 2n === 0n);
    } else if (functionName === 'scopedSupportByRequest') {
      modeReads++;
      const reqId = args[0] as bigint;
      res = reqId % 2n === 0n;
    } else if (functionName === 'getSupportWitness') {
      witnessReads++;
      res = [{ recognisedStateId: 1n, transitionId: 1n, scope: { claimHash: zeroHash, useHash: zeroHash, burdenHash: zeroHash } }];
    } else if (functionName === 'getRequest') {
      const reqId = args[0] as bigint;
      const completed = reqId % 10n === 0n;
      res = {
        ...(base as object),
        id: reqId,
        appId,
        workflowKey,
        packageId: 1n,
        completed,
        input: { ...(base as any).input, recognisedStateId: reqId % 2n === 1n ? 1n : 999999n },
      };
    } else if (functionName === 'validateCurrentSupport') {
      const reqId = args[0] as bigint;
      if (reqId % 3n === 0n) {
        return { ok: false, data: encodeErrorResult({ abi: avaAbis.requests, errorName: 'InvalidState', args: [reqId] }) };
      }
      if (reqId === 7n) {
        return { ok: false, data: '0x' };
      }
      res = zeroHash;
    }
    return {
      ok: true,
      data: encodeFunctionResult({ abi, functionName, result: res }),
    };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const firstAbi = abis[calls[0]!.target.toLowerCase()]!;
          const firstFn = decodeFunctionData({ abi: firstAbi, data: calls[0]!.callData }).functionName;
          const phase = calls.length > 10 ? firstFn : `small:${firstFn}`;
          const chunkIdx = chunkCounterByPhase.get(phase) ?? 0;
          chunkCounterByPhase.set(phase, chunkIdx + 1);
          const nowActive = (activeByPhase.get(phase) ?? 0) + 1;
          activeByPhase.set(phase, nowActive);
          peakByPhase.set(phase, Math.max(peakByPhase.get(phase) ?? 0, nowActive));

          // Let sibling chunks start, then finish the second dependency chunk before the first.
          if (calls.length > 10) await nextTurn();
          if (phase === 'getDependencies') {
            if (chunkIdx === 0) await secondDependencyDone;
            dependencyOrder.push(chunkIdx);
            if (chunkIdx === 1) releaseFirst();
          }
          activeByPhase.set(phase, activeByPhase.get(phase)! - 1);

          const results = calls.map(c => {
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        const out = handleCall(to, data);
        if (!out.ok) {
          throw { code: 3, message: 'execution reverted', data: out.data };
        }
        return out.data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const service = await buildAvaService({
    client, sdk, confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'), token,
  });
  try {
    const res = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(res.statusCode, 200, res.body);
    const report = res.json();

    // Read support mode for 130 requests with missing or unmatched records. Read witnesses for those and for 85 known scoped requests.
    assert.deepEqual({ modeReads, witnessReads }, { modeReads: 130, witnessReads: 215 });
    // Each of the five batched reads uses between two and four concurrent chunks.
    for (const phase of ['getDependencies', 'getRecognisedState', 'scopedSupportByRequest', 'getRequest', 'validateCurrentSupport']) {
      const peak = peakByPhase.get(phase) ?? 0;
      assert.ok(peak >= 2 && peak <= 4, `phase ${phase} peak concurrency=${peak} must be in [2, 4]`);
    }
    assert.deepEqual([...dependencyOrder].sort(), [0, 1, 2, 3, 4]);
    assert.ok(dependencyOrder.indexOf(1) < dependencyOrder.indexOf(0));

    // The report lists downstream states in ID order even though the reads finish out of order.
    assert.equal(report.downstreamStates.length, NUM_OBJECTS);
    assert.equal(report.summary.downstreamStateCount, NUM_OBJECTS);
    assert.equal(report.summary.invalidatedDownstreamStateCount, NUM_OBJECTS / 2);
    for (let i = 0; i < NUM_OBJECTS; i++) {
      const expectedId = String(i + 2);
      assert.equal(report.downstreamStates[i].stateId, expectedId);
      assert.equal(report.downstreamStates[i].governedObjectId, expectedId);
      assert.equal(report.downstreamStates[i].liveDependenciesCurrent, (i + 2) % 2 === 0);
    }

    // Check request order and whether each open request has usable support.
    assert.equal(report.downstreamRequests.length, NUM_REQUESTS);
    assert.equal(report.summary.downstreamRequestCount, NUM_REQUESTS);
    assert.equal(report.summary.completedEffectCount, NUM_REQUESTS / 10);
    assert.equal(report.summary.openRequestCount, NUM_REQUESTS - NUM_REQUESTS / 10);
    for (let i = 0; i < NUM_REQUESTS; i++) {
      const reqNum = i + 1;
      const item = report.downstreamRequests[i];
      assert.equal(item.requestId, String(reqNum));
      assert.equal(item.matchedVia, reqNum % 2 === 1 ? 'primary' : 'witness');
      const isCompleted = reqNum % 10 === 0;
      assert.equal(item.completed, isCompleted);
      if (isCompleted) {
        assert.equal(item.liveSupportCurrent, null);
      } else if (reqNum % 3 === 0 || reqNum === 7) {
        assert.equal(item.liveSupportCurrent, false);
        assert.equal(item.supportRejectionCode, 'contract_reverted');
      } else {
        assert.equal(item.liveSupportCurrent, true);
      }
    }
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('impact waits for root reads and stops before loading downstream records on failure', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'impact-rootmeta-fail-'));
  const regEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'GovernedObjectRegistered')!;
  const formedEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const reqEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestCreated')!;

  const block1Logs: unknown[] = [
    {
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [formedEvent],
        eventName: 'RecognisedStateFormed',
        args: { id: 1n, governedObjectId: 1n, appId },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, 1n, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'01'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
    {
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [regEvent],
        eventName: 'GovernedObjectRegistered',
        args: { id: 2n, appId, objectTypeKey: workflowKey },
      }),
      data: encodeAbiParameters(
        [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }],
        [zeroHash, 0n, zeroHash, 1n, zeroHash, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'02'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x1', removed: false,
    },
    {
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [formedEvent],
        eventName: 'RecognisedStateFormed',
        args: { id: 2n, governedObjectId: 2n, appId },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, 2n, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'03'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x2', removed: false,
    },
    {
      address: addresses.requests,
      topics: encodeEventTopics({
        abi: [reqEvent],
        eventName: 'RequestCreated',
        args: { requestId: 1n, recognisedStateId: 1n, appId },
      }),
      data: encodeAbiParameters([{ type: 'address' }], [address(50)]),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'04'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x3', removed: false,
    },
  ];

  let tracking = false;
  let rootMetaDelayMs = 0;
  let failWave2Deps = false;
  let rootMetaInFlight = 0;
  let rootMetaCalls = 0;
  const wave3Functions: string[] = [];
  const observedErrors: unknown[] = [];

  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = abis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    if (tracking) {
      if (
        (functionName === 'getRecognisedState' && args[0] !== 1n)
        || functionName === 'getGovernedObject'
        || functionName === 'dependenciesCurrentBatch'
        || functionName === 'getRequest'
        || functionName === 'validateCurrentSupport'
      ) {
        wave3Functions.push(functionName);
      }
    }
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;
    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
    else if (functionName === 'getRecognisedState') {
      const sid = args[0] as bigint;
      res = {
        ...(base as object),
        id: sid,
        governedObjectId: sid,
        appId,
        workflowKey,
        packageId: 1n,
        lastTransitionId: sid,
        evidenceReceiptId: 1n,
      };
    } else if (functionName === 'getDependencies') {
      res = [{ recognisedStateId: 1n, transitionId: 1n }];
    } else if (functionName === 'scopedSupportByRequest') {
      res = false;
    } else if (functionName === 'getSupportWitness') {
      res = [];
    }
    return {
      ok: true,
      data: encodeFunctionResult({ abi, functionName, result: res }),
    };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const fnNames = calls.map(c => decodeFunctionData({ abi: abis[c.target.toLowerCase()]!, data: c.callData }).functionName);
          if (tracking && fnNames.includes('getEvidenceReference')) {
            rootMetaCalls += 1;
            rootMetaInFlight += 1;
            try {
              if (rootMetaDelayMs > 0) await delay(rootMetaDelayMs);
              throw new Error('root_meta_rpc_failure');
            } finally {
              rootMetaInFlight -= 1;
            }
          }
          if (tracking && fnNames.includes('getDependencies')) {
            if (failWave2Deps) {
              await delay(2);
              throw new Error('wave2_deps_failure');
            }
            // Fail the root read while the dependency scan is still running.
            await delay(15);
          }
          const results = calls.map(c => {
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        const { functionName } = decodeFunctionData({ abi: abis[to.toLowerCase()]!, data });
        if (tracking && functionName === 'getEvidenceReference') {
          rootMetaCalls += 1;
          rootMetaInFlight += 1;
          try {
            if (rootMetaDelayMs > 0) await delay(rootMetaDelayMs);
            throw new Error('root_meta_rpc_failure');
          } finally {
            rootMetaInFlight -= 1;
          }
        }
        if (tracking && functionName === 'getDependencies') {
          if (failWave2Deps) {
            await delay(2);
            throw new Error('wave2_deps_failure');
          }
          // Fail the root read while the dependency scan is still running.
          await delay(15);
        }
        const out = handleCall(to, data);
        if (!out.ok) {
          throw { code: 3, message: 'execution reverted', data: out.data };
        }
        return out.data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const service = await buildAvaService({
    client,
    sdk,
    confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'),
    token,
    readFreshness: 'cached',
    onError: error => observedErrors.push(error),
  });
  try {
    // A failed root read stops downstream loading even when the scan succeeds.
    tracking = true;
    rootMetaDelayMs = 0;
    failWave2Deps = false;
    const res1 = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(res1.statusCode, 503);
    assert.deepEqual(res1.json(), { error: 'chain_or_query_unavailable' });
    assert.ok(rootMetaCalls > 0, 'root reads must start');
    assert.equal(rootMetaInFlight, 0, 'root reads must finish before the handler returns');
    assert.deepEqual(wave3Functions, [], 'a root failure must stop downstream reads');
    assert.equal(observedErrors.length, 1);
    assert.match(String(observedErrors[0]), /root_meta_rpc_failure/);

    // If the scan fails first, wait for root reads and report their error first.
    observedErrors.length = 0;
    wave3Functions.length = 0;
    rootMetaCalls = 0;
    rootMetaDelayMs = 20;
    failWave2Deps = true;
    const res2 = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(res2.statusCode, 503);
    assert.deepEqual(res2.json(), { error: 'chain_or_query_unavailable' });
    assert.ok(rootMetaCalls > 0, 'root reads must start');
    assert.equal(rootMetaInFlight, 0, 'slower root reads must finish before the handler returns');
    assert.deepEqual(wave3Functions, [], 'skip dependent reads when the preceding batch fails');
    assert.equal(observedErrors.length, 1);
    assert.match(String(observedErrors[0]), /root_meta_rpc_failure/);
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('impact aborts remaining sibling chunked RPC waves when root or a peer leg fails early', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'impact-linked-abort-'));
  const regEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'GovernedObjectRegistered')!;
  const formedEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const reqEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestCreated')!;

  const block1Logs: unknown[] = [
    {
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [formedEvent],
        eventName: 'RecognisedStateFormed',
        args: { id: 1n, governedObjectId: 1n, appId },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, 1n, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'01'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
  ];
  // 20 downstream objects and 20 candidate requests create 3 fallback waves (concurrency 8).
  for (let i = 2; i <= 21; i += 1) {
    const id = BigInt(i);
    block1Logs.push(
      {
        address: addresses.kernel,
        topics: encodeEventTopics({
          abi: [regEvent],
          eventName: 'GovernedObjectRegistered',
          args: { id, appId, objectTypeKey: workflowKey },
        }),
        data: encodeAbiParameters(
          [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }],
          [zeroHash, 0n, zeroHash, 1n, zeroHash, address(50)],
        ),
        blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, 'a')}`,
        transactionIndex: '0x0', logIndex: `0x${(i * 2).toString(16)}`, removed: false,
      },
      {
        address: addresses.kernel,
        topics: encodeEventTopics({
          abi: [formedEvent],
          eventName: 'RecognisedStateFormed',
          args: { id, governedObjectId: id, appId },
        }),
        data: encodeAbiParameters(
          [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
          [1n, 1, 1, id, address(50)],
        ),
        blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, 'b')}`,
        transactionIndex: '0x0', logIndex: `0x${(i * 2 + 1).toString(16)}`, removed: false,
      },
    );
  }
  for (let i = 1; i <= 20; i += 1) {
    block1Logs.push({
      address: addresses.requests,
      topics: encodeEventTopics({
        abi: [reqEvent],
        eventName: 'RequestCreated',
        args: { requestId: BigInt(i), recognisedStateId: 1n, appId },
      }),
      data: encodeAbiParameters([{ type: 'address' }], [address(50)]),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${i.toString(16).padStart(64, 'c')}`,
      transactionIndex: '0x0', logIndex: `0x${(100 + i).toString(16)}`, removed: false,
    });
  }

  let failMode: 'root' | 'witness' | 'hydrate-request' = 'root';
  const counts = { deps: 0, witness: 0, hydrateState: 0, hydrateReq: 0 };
  const observedErrors: unknown[] = [];

  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } => {
    const abi = abis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;
    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
    else if (functionName === 'getRecognisedState') {
      const sid = args[0] as bigint;
      res = {
        ...(base as object),
        id: sid,
        governedObjectId: sid,
        appId,
        workflowKey,
        packageId: 1n,
        lastTransitionId: sid,
        evidenceReceiptId: 1n,
      };
    } else if (functionName === 'getDependencies') {
      res = [{ recognisedStateId: 1n, transitionId: 1n }];
    } else if (functionName === 'dependenciesCurrentBatch') {
      res = (args[0] as readonly bigint[]).map(() => true);
    } else if (functionName === 'scopedSupportByRequest') {
      res = true;
    } else if (functionName === 'getSupportWitness') {
      res = [];
    } else if (functionName === 'getRequest') {
      res = {
        ...(base as object),
        id: args[0],
        appId,
        workflowKey,
        packageId: 1n,
        completed: true,
        input: { ...(base as Record<string, Record<string, unknown>>).input, recognisedStateId: 1n },
      };
    }
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: res }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()]!;
        const { functionName, args = [] } = decodeFunctionData({ abi, data });
        if (functionName === 'getEvidenceReference' && failMode === 'root') {
          throw new Error('root_early_boom');
        }
        if (functionName === 'getDependencies') {
          counts.deps += 1;
          await delay(failMode === 'witness' ? 30 : 10);
        } else if (functionName === 'scopedSupportByRequest' || functionName === 'getSupportWitness') {
          counts.witness += 1;
          if (failMode === 'witness' && counts.witness === 1) {
            throw new Error('witness_early_boom');
          }
          await delay(failMode === 'witness' ? 2 : 10);
        } else if (functionName === 'getRecognisedState' && args[0] !== 1n) {
          counts.hydrateState += 1;
          await delay(failMode === 'hydrate-request' ? 30 : 10);
        } else if (functionName === 'getRequest') {
          counts.hydrateReq += 1;
          if (failMode === 'hydrate-request' && counts.hydrateReq === 1) {
            throw new Error('hydrate_request_early_boom');
          }
          await delay(failMode === 'hydrate-request' ? 2 : 10);
        }
        return handleCall(to, data).data;
      },
    }, { retryCount: 0 }),
  });

  // Omit multicallAddress so each object/request runs as an individual chunk (FALLBACK_CONCURRENCY = 8).
  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const service = await buildAvaService({
    client,
    sdk,
    confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'),
    token,
    readFreshness: 'cached',
    onError: error => observedErrors.push(error),
  });
  try {
    await service.sync();

    failMode = 'root';
    counts.deps = 0; counts.witness = 0; counts.hydrateState = 0; counts.hydrateReq = 0; observedErrors.length = 0;
    const rootRes = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(rootRes.statusCode, 503);
    assert.ok(counts.deps <= 8, `root failure must abort remaining getDependencies waves (saw ${counts.deps})`);
    assert.ok(counts.witness <= 8, `root failure must abort remaining witness waves (saw ${counts.witness})`);
    assert.match(String(observedErrors[0]), /root_early_boom/);

    failMode = 'witness';
    counts.deps = 0; counts.witness = 0; counts.hydrateState = 0; counts.hydrateReq = 0; observedErrors.length = 0;
    const witnessRes = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(witnessRes.statusCode, 503);
    assert.ok(counts.deps <= 8, `witness failure must abort remaining getDependencies waves (saw ${counts.deps})`);
    assert.match(String(observedErrors[0]), /witness_early_boom/);

    failMode = 'hydrate-request';
    counts.deps = 0; counts.witness = 0; counts.hydrateState = 0; counts.hydrateReq = 0; observedErrors.length = 0;
    const hydrateRes = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(hydrateRes.statusCode, 503);
    assert.ok(counts.hydrateState <= 8, `request hydration failure must abort remaining state hydration waves (saw ${counts.hydrateState})`);
    assert.match(String(observedErrors[0]), /hydrate_request_early_boom/);
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('impact preserves root error precedence when downstream fails before both root reads reject', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'impact-root-both-fail-'));
  const formedEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const challengeEvent = avaAbis.challenges.find(i => i.type === 'event' && i.name === 'ChallengeFiled')!;
  const regEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'GovernedObjectRegistered')!;

  const block1Logs: unknown[] = [
    {
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [formedEvent],
        eventName: 'RecognisedStateFormed',
        args: { id: 1n, governedObjectId: 1n, appId },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, 1n, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'01'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
    {
      address: addresses.challenges,
      topics: encodeEventTopics({
        abi: [challengeEvent],
        eventName: 'ChallengeFiled',
        args: { challengeId: 1n, appId, challengedRecognisedStateId: 1n },
      }),
      data: encodeAbiParameters(
        [
          { type: 'uint256' },
          { type: 'uint256' },
          { type: 'uint256' },
          { type: 'bytes32' },
          { type: 'uint256' },
          { type: 'address' },
        ],
        [9n, 1n, 1n, zeroHash, 1n, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'02'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x1', removed: false,
    },
    {
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [regEvent],
        eventName: 'GovernedObjectRegistered',
        args: { id: 2n, appId, objectTypeKey: workflowKey },
      }),
      data: encodeAbiParameters(
        [{ type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'address' }],
        [zeroHash, 0n, zeroHash, 1n, zeroHash, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'03'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x2', removed: false,
    },
  ];

  const observedErrors: unknown[] = [];
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const abi = abis[to.toLowerCase()]!;
        const { functionName } = decodeFunctionData({ abi, data });
        if (functionName === 'getDependencies') {
          throw new Error('downstream_early_failure');
        }
        if (functionName === 'getEvidenceReference') {
          await delay(20);
          throw new Error('root_evidence_failure');
        }
        if (functionName === 'getChallenge') {
          await delay(25);
          throw new Error('root_challenge_failure');
        }
        const links: Record<string, Address> = {
          APPLICATION_REGISTRY: addresses.applications,
          IDENTITY_REGISTRY: addresses.identities,
          AUTHORITY_MATRIX: addresses.authority,
          RULE_PACKAGE_REGISTRY: addresses.packages,
          EVIDENCE_REGISTRY: addresses.evidence,
          DISCLOSURE_REGISTRY: addresses.disclosure,
          GOVERNANCE_KERNEL: addresses.kernel,
          REQUEST_ALLOCATION: addresses.requests,
          CORRECTIONS: correctionAddress,
          EXECUTION: executionAddress,
          DEPENDENCIES: dependenciesAddress,
        };
        if (functionName in links) {
          return encodeFunctionResult({ abi, functionName, result: links[functionName]! });
        }
        const base = defaultReturn(abi, functionName);
        if (functionName === 'getRecognisedState') {
          return encodeFunctionResult({
            abi,
            functionName,
            result: {
              ...(base as object),
              id: 1n,
              governedObjectId: 1n,
              appId,
              workflowKey,
              packageId: 1n,
              lastTransitionId: 1n,
              evidenceReceiptId: 1n,
            },
          });
        }
        return encodeFunctionResult({ abi, functionName, result: base });
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses });
  const service = await buildAvaService({
    client,
    sdk,
    confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'),
    token,
    readFreshness: 'cached',
    onError: error => observedErrors.push(error),
  });
  try {
    await service.sync();
    const res = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(res.statusCode, 503);
    assert.deepEqual(res.json(), { error: 'chain_or_query_unavailable' });
    assert.equal(observedErrors.length, 1);
    assert.match(String(observedErrors[0]), /root_evidence_failure/);
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});
});

test('request explanations read the delegated decision concurrently, reuse its ID and finish pending reads before a 404', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'explain-del-overlap-'));
  const delegationAddress = address(24);
  const extAddrs = { decisions: optional.decisions, delegation: delegationAddress };
  const localAbis: Record<string, Abi> = {
    ...abis,
    [delegationAddress.toLowerCase()]: avaExtensionAbis.delegation,
  };
  const creatorAddr = address(50);
  const allocatorAddr = address(51);
  const creatorAuth = keccak256(toHex('explain.overlap.auth.creator'));
  const allocatorAuth = keccak256(toHex('explain.overlap.auth.allocator'));
  const txHash = `0x${'ab'.repeat(32)}` as Hex;

  const encodeEventLog = (
    addr: Address,
    abi: Abi,
    eventName: string,
    overrides: Record<string, unknown>,
    logIndex: number,
  ) => {
    const ev = abi.find(i => i.type === 'event' && i.name === eventName);
    assert.ok(ev && ev.type === 'event', `missing event ${eventName}`);
    const indexedArgs: Record<string, unknown> = {};
    const nonIndexedParams: AbiParameter[] = [];
    const nonIndexedValues: unknown[] = [];
    for (const input of ev.inputs) {
      const name = input.name ?? '';
      const value = Object.hasOwn(overrides, name) ? overrides[name] : empty(input);
      if (input.indexed) indexedArgs[name] = value;
      else {
        nonIndexedParams.push(input);
        nonIndexedValues.push(value);
      }
    }
    return {
      address: addr,
      topics: encodeEventTopics({ abi: [ev], eventName, args: indexedArgs }),
      data: nonIndexedParams.length > 0 ? encodeAbiParameters(nonIndexedParams, nonIndexedValues) : '0x',
      blockNumber: '0x1',
      blockHash: block1,
      transactionHash: txHash,
      transactionIndex: '0x0',
      logIndex: `0x${logIndex.toString(16)}`,
      removed: false,
    };
  };

  const block1Logs = [
    encodeEventLog(delegationAddress, avaExtensionAbis.delegation, 'DelegatedActionExecuted', {
      mandateId: 2n,
      appId,
      principalSubjectId: allocatorAuth,
      target: optional.decisions,
      selector: DELEGATION_SELECTORS.decisionChoose,
    }, 0),
    encodeEventLog(optional.decisions, avaExtensionAbis.decisions, 'DecisionChosen', {
      decisionId: 1n,
      requestId: 1n,
      optionKey: keccak256(toHex('explain.overlap.opt')),
    }, 1),
    encodeEventLog(addresses.requests, avaAbis.requests, 'RequestApproved', {
      requestId: 1n,
    }, 2),
  ];

  let tracking = false;
  let revertRootGetRequest = false;
  let failGetDecision = false;
  let getDecisionDelayMs = 20;
  let getDecisionInFlight = 0;
  let wave1InFlight = 0;
  let getDecisionCalls = 0;
  let decisionReqIdCalls = 0;
  let explainGetBlockByHashCalls = 0;
  let explainGetBlockByNumberCalls = 0;
  let overlapObserved = false;
  const unhandledRejections: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandledRejections.push(reason); };
  process.on('unhandledRejection', onUnhandled);

  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = localAbis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;

    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
    else if (functionName === 'isAuthorisedSubject') res = false;
    else if (functionName === 'decisionRequestIdByExecution') {
      if (tracking) decisionReqIdCalls += 1;
      res = 1n;
    } else if (functionName === 'getRequest' && to.toLowerCase() === addresses.requests.toLowerCase()) {
      if (tracking && revertRootGetRequest) {
        return { ok: false, data: encodeErrorResult({ abi: avaAbis.requests, errorName: 'InvalidState', args: [args[0] as bigint] }) };
      }
      res = {
        ...(base as object),
        id: 1n,
        input: { ...(base as any).input, recognisedStateId: 1n, executor: address(60) },
        recognisedStateTransitionId: 10n,
        appId,
        workflowKey,
        packageId: 1n,
        subjectId: creatorAuth,
        evidenceReceiptId: 1n,
        creator: creatorAddr,
        creatorRoleKey: keccak256(toHex('role.creator')),
        creatorAuthorityId: creatorAuth,
        allocator: allocatorAddr,
        allocatorRoleKey: keccak256(toHex('role.allocator')),
        allocatorAuthorityId: allocatorAuth,
      };
    } else if (functionName === 'getRequest' && to.toLowerCase() === optional.decisions.toLowerCase()) {
      res = {
        ...(base as object),
        id: 1n,
        lastDecisionId: 1n,
        allocationDecisionId: 1n,
      };
    } else if (functionName === 'getDecision') {
      res = {
        ...(base as object),
        id: args[0],
        requestId: 1n,
        actor: allocatorAddr,
        authorityId: allocatorAuth,
        executionRequestId: 1n,
      };
    } else if (functionName === 'getRecognisedState') {
      res = {
        ...(base as object),
        id: 1n,
        governedObjectId: 1n,
        appId,
        workflowKey,
        packageId: 1n,
        stage: 2,
        status: 5,
        subjectId: creatorAuth,
        evidenceReceiptId: 1n,
        lastTransitionId: 10n,
      };
    } else if (functionName === 'getRecognisedStateTransition') {
      res = { ...(base as object), id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId, workflowKey, packageId: 1n, decisionPackageId: 1n };
    } else if (functionName === 'getEvidenceReference') {
      res = { ...(base as object), id: 1n, appId, workflowKey, packageId: 1n, status: 1 };
    } else if (functionName === 'dependenciesCurrentBatch' || functionName === 'areEvidenceAvailableForPackages') {
      res = (args[0] as readonly bigint[]).map(() => true);
    } else if (functionName === 'getRulePackageById') {
      res = { ...(base as object), packageId: 1n, appId, workflowKey, version: 1n, active: true };
    } else if (functionName === 'getActivePackageId') {
      res = 1n;
    } else if (functionName === 'getSubject') {
      res = { ...(base as object), subjectId: args[0], appId, account: allocatorAddr, active: true };
    } else if (functionName === 'getMandate') {
      res = { ...(base as object), id: args[0], appId, workflowKey, roleKey: keccak256(toHex('role.allocator')), principalSubjectId: allocatorAuth, principalAccount: allocatorAddr, delegate: address(70), target: optional.decisions, maxUses: 5, usedCount: 1 };
    } else if (functionName === 'isMandateActive') {
      res = true;
    } else if (functionName === 'isProcedureCurrent') {
      res = true;
    }
    return {
      ok: true,
      data: encodeFunctionResult({ abi, functionName, result: res }),
    };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          if (tracking) explainGetBlockByNumberCalls += 1;
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          if (tracking) explainGetBlockByHashCalls += 1;
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const fnNames = calls.map(c => decodeFunctionData({ abi: localAbis[c.target.toLowerCase()]!, data: c.callData }).functionName);
          if (tracking && fnNames.includes('decisionRequestIdByExecution')) {
            wave1InFlight += 1;
            try {
              if (getDecisionInFlight > 0) overlapObserved = true;
              await delay(5);
              if (getDecisionInFlight > 0) overlapObserved = true;
            } finally {
              wave1InFlight -= 1;
            }
          }
          const results = calls.map(c => {
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        const { functionName } = decodeFunctionData({ abi: localAbis[to.toLowerCase()]!, data });
        if (tracking && functionName === 'getDecision') {
          getDecisionCalls += 1;
          getDecisionInFlight += 1;
          try {
            if (wave1InFlight > 0) overlapObserved = true;
            if (getDecisionDelayMs > 0) await delay(getDecisionDelayMs);
            if (failGetDecision) throw new Error('overlapped_getDecision_rpc_failure');
          } finally {
            getDecisionInFlight -= 1;
          }
        }
        const out = handleCall(to, data);
        if (!out.ok) throw { code: 3, message: 'execution reverted', data: out.data };
        return out.data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const extensions = new AvaExtensions(sdk, extAddrs);
  const service = await buildAvaService({
    client,
    sdk,
    extensions,
    confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'),
    token,
    readFreshness: 'cached',
  });
  try {
    await service.sync();

    // The explanation reads the decision alongside the request, looks up the decision request once,
    // and attributes the allocation to mandate 2.
    tracking = true;
    revertRootGetRequest = false;
    failGetDecision = false;
    getDecisionDelayMs = 20;
    const okRes = await service.app.inject('/v1/requests/1/explain');
    assert.equal(okRes.statusCode, 200, okRes.body);
    const body = okRes.json();
    assert.equal(overlapObserved, true, 'read getDecision alongside the initial request explanation');
    assert.equal(decisionReqIdCalls, 1, 'decisionRequestIdByExecution must be called only once (no duplicate)');
    assert.equal(explainGetBlockByHashCalls, 0, 'synced /v1/requests/:id/explain must skip pre-Wave-1 eth_getBlockByHash');
    assert.equal(explainGetBlockByNumberCalls, 1, 'synced /v1/requests/:id/explain must only issue post-read eth_getBlockByNumber');
    assert.equal(getDecisionCalls, 1, 'standalone overlapped getDecision must execute once');
    assert.equal(getDecisionInFlight, 0, 'overlapped getDecision must be settled before handler returns');
    assert.equal(body.authorityChain[1].role, 'allocator');
    assert.equal(body.authorityChain[1].delegation?.mandateId, '2');

    // The missing request determines the 404. The service waits for the slower decision read
    // to finish and handles its RPC error before returning.
    overlapObserved = false;
    decisionReqIdCalls = 0;
    explainGetBlockByHashCalls = 0;
    explainGetBlockByNumberCalls = 0;
    getDecisionCalls = 0;
    revertRootGetRequest = true;
    failGetDecision = true;
    getDecisionDelayMs = 25;
    const notFoundRes = await service.app.inject('/v1/requests/1/explain');
    assert.equal(notFoundRes.statusCode, 404, notFoundRes.body);
    assert.deepEqual(notFoundRes.json(), { error: 'request_not_found' });
    assert.equal(decisionReqIdCalls, 1, 'reuse the original decisionRequestIdByExecution lookup');
    assert.equal(getDecisionCalls, 1, 'overlapped getDecision must have launched');
    assert.equal(getDecisionInFlight, 0, 'slower failing getDecision must be fully drained before 404 response returns');
    assert.deepEqual(unhandledRejections, [], 'draining overlapped getDecision must produce zero unhandled rejections');
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

describe('mandate batching and reorg/RPC 503 vs 404 classification', { concurrency: 4 }, () => {

test('mandate reads batch a known principal epoch and fall back when the hint is absent or wrong', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'mandate-multicall-'));
  const delegationAddress = address(24);
  const localAbis: Record<string, Abi> = {
    ...abis,
    [delegationAddress.toLowerCase()]: avaExtensionAbis.delegation,
  };
  const principalA = address(61);
  const principalWrong = address(62);
  const principalB = address(63);
  const principalC = address(64);
  const delegateAddr = address(65);
  const subjectId = keccak256(toHex('mandate.multicall.subject'));
  const txHash = `0x${'cd'.repeat(32)}` as Hex;

  const grantEv = avaExtensionAbis.delegation.find(i => i.type === 'event' && i.name === 'MandateGranted')!;
  const makeGrantLog = (mandateId: bigint, principalAccount: Address, logIndex: number) => ({
    address: delegationAddress,
    topics: encodeEventTopics({
      abi: [grantEv],
      eventName: 'MandateGranted',
      args: { mandateId, appId, principalSubjectId: subjectId },
    }),
    data: encodeAbiParameters(
      [
        { type: 'address' }, { type: 'address' }, { type: 'address' }, { type: 'bytes4' },
        { type: 'uint64' }, { type: 'uint64' }, { type: 'uint32' }, { type: 'bool' },
      ],
      [principalAccount, delegateAddr, addresses.requests, DELEGATION_SELECTORS.createRequest, 0n, 999999n, 5, false],
    ),
    blockNumber: '0x1',
    blockHash: block1,
    transactionHash: txHash,
    transactionIndex: '0x0',
    logIndex: `0x${logIndex.toString(16)}`,
    removed: false,
  });

  const block1Logs = [
    makeGrantLog(1n, principalA, 0),
    makeGrantLog(2n, principalWrong, 1),
  ];

  let tracking = false;
  const waves: string[][] = [];

  let principalEpochMode: 'ok' | 'revert' | 'decode-error' = 'ok';
  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = localAbis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;

    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'getMandate') {
      const mandateId = args[0] as bigint;
      if (mandateId === 404n) {
        return {
          ok: false,
          data: encodeErrorResult({ abi: avaExtensionAbis.delegation, errorName: 'UnknownReference', args: [mandateId] }),
        };
      }
      if (mandateId === 405n) {
        return { ok: false, data: '0x' };
      }
      const principalAccount = mandateId === 1n ? principalA : mandateId === 2n ? principalB : principalC;
      res = { ...(base as object), id: mandateId, appId, principalSubjectId: subjectId, principalAccount, delegate: delegateAddr, maxUses: 5 };
    } else if (functionName === 'isMandateActive') {
      res = true;
    } else if (functionName === 'principalEpoch') {
      const acct = (args[0] as Address).toLowerCase();
      if (principalEpochMode === 'revert' && acct === principalA.toLowerCase()) {
        return {
          ok: false,
          data: encodeErrorResult({ abi: avaExtensionAbis.delegation, errorName: 'UnknownReference', args: [1n] }),
        };
      }
      if (principalEpochMode === 'decode-error' && acct === principalA.toLowerCase()) {
        return { ok: true, data: '0x01' };
      }
      res = acct === principalA.toLowerCase() ? 7n
        : acct === principalB.toLowerCase() ? 9n
          : acct === principalC.toLowerCase() ? 11n
            : 0n;
    }
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: res }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const waveFns: string[] = [];
          const results = calls.map(c => {
            const fn = decodeFunctionData({ abi: localAbis[c.target.toLowerCase()]!, data: c.callData }).functionName;
            waveFns.push(fn);
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          if (tracking) waves.push(waveFns);
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        const { functionName } = decodeFunctionData({ abi: localAbis[to.toLowerCase()]!, data });
        if (tracking) waves.push([functionName]);
        const out = handleCall(to, data);
        if (!out.ok) throw { code: 3, message: 'execution reverted', data: out.data };
        return out.data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const extensions = new AvaExtensions(sdk, { delegation: delegationAddress });
  const service = await buildAvaService({
    client, sdk, extensions, confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'), token,
    readFreshness: 'cached',
  });
  try {
    await service.sync();
    tracking = true;

    // A correct principal hint fits all three reads in one Multicall3 call.
    waves.length = 0;
    const hitRes = await service.app.inject('/v1/delegation/mandates/1');
    assert.equal(hitRes.statusCode, 200, hitRes.body);
    const hitBody = hitRes.json();
    assert.equal(hitBody.mandate.principalAccount.toLowerCase(), principalA.toLowerCase());
    assert.equal(hitBody.active, true);
    assert.equal(hitBody.currentPrincipalEpoch, '7');
    assert.deepEqual(waves, [['getMandate', 'isMandateActive', 'principalEpoch']]);

    // An incorrect hint requires another read for the actual principal epoch.
    waves.length = 0;
    const mismatchRes = await service.app.inject('/v1/delegation/mandates/2');
    assert.equal(mismatchRes.statusCode, 200, mismatchRes.body);
    const mismatchBody = mismatchRes.json();
    assert.equal(mismatchBody.mandate.principalAccount.toLowerCase(), principalB.toLowerCase());
    assert.equal(mismatchBody.currentPrincipalEpoch, '9');
    assert.deepEqual(waves, [['getMandate', 'isMandateActive', 'principalEpoch'], ['principalEpoch']]);

    // Without an indexed hint, read the principal epoch after fetching the mandate.
    waves.length = 0;
    const missRes = await service.app.inject('/v1/delegation/mandates/3');
    assert.equal(missRes.statusCode, 200, missRes.body);
    const missBody = missRes.json();
    assert.equal(missBody.mandate.principalAccount.toLowerCase(), principalC.toLowerCase());
    assert.equal(missBody.currentPrincipalEpoch, '11');
    assert.deepEqual(waves, [['getMandate', 'isMandateActive'], ['principalEpoch']]);

    // An UnknownReference revert returns 404. Empty revert data requires a direct check before returning 404.
    waves.length = 0;
    const notFoundTyped = await service.app.inject('/v1/delegation/mandates/404');
    assert.equal(notFoundTyped.statusCode, 404, notFoundTyped.body);
    assert.deepEqual(notFoundTyped.json(), { error: 'mandate_not_found' });
    assert.deepEqual(waves, [['getMandate', 'isMandateActive']]);

    waves.length = 0;
    const notFoundEmpty = await service.app.inject('/v1/delegation/mandates/405');
    assert.equal(notFoundEmpty.statusCode, 404, notFoundEmpty.body);
    assert.deepEqual(notFoundEmpty.json(), { error: 'mandate_not_found' });

    // A matching-hint principalEpoch revert or RPC error must NOT trigger a redundant direct retry.
    principalEpochMode = 'revert';
    waves.length = 0;
    const epochRevertRes = await service.app.inject('/v1/delegation/mandates/1');
    assert.equal(epochRevertRes.statusCode, 404, epochRevertRes.body);
    assert.deepEqual(epochRevertRes.json(), { error: 'mandate_not_found' });
    assert.deepEqual(waves, [['getMandate', 'isMandateActive', 'principalEpoch']]);

    principalEpochMode = 'decode-error';
    waves.length = 0;
    const epochOutageRes = await service.app.inject('/v1/delegation/mandates/1');
    assert.equal(epochOutageRes.statusCode, 503, epochOutageRes.body);
    assert.deepEqual(waves, [['getMandate', 'isMandateActive', 'principalEpoch']]);
    principalEpochMode = 'ok';
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('explain and impact return 503 for a reorg or RPC failure and 404 for a confirmed missing record', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'reorg-no-false-404-'));
  const reorgedBlock1 = `0x${'99'.repeat(32)}` as Hex;

  let active = false;
  let block1Mode: 'canonical' | 'reorged' | 'outage' = 'canonical';
  let rootFailureMode: 'none' | 'rpc-block-not-found' | 'contract-revert' = 'none';
  const observedErrors: unknown[] = [];

  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = abis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;

    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
    else if (functionName === 'getRequest') {
      if (active && rootFailureMode === 'contract-revert') {
        return { ok: false, data: encodeErrorResult({ abi: avaAbis.requests, errorName: 'UnknownReference', args: [args[0] as bigint] }) };
      }
      res = { ...(base as object), id: args[0], input: { ...(base as any).input, recognisedStateId: 1n }, appId, workflowKey, packageId: 1n };
    } else if (functionName === 'getRecognisedState') {
      if (active && rootFailureMode === 'contract-revert') {
        return { ok: false, data: encodeErrorResult({ abi: avaAbis.kernel, errorName: 'UnknownReference', args: [args[0] as bigint] }) };
      }
      res = { ...(base as object), id: args[0], governedObjectId: args[0], appId, workflowKey, packageId: 1n, lastTransitionId: 1n };
    }
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: res }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          if (num === '0x0') return { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] };
          if (active && block1Mode === 'outage') throw new Error('post_read_getBlock_outage');
          return {
            number: '0x1',
            hash: active && block1Mode === 'reorged' ? reorgedBlock1 : block1,
            parentHash: genesis,
            timestamp: '0x1',
            transactions: [],
          };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') return [];
        assert.equal(method, 'eth_call');
        if (active && rootFailureMode === 'rpc-block-not-found') {
          throw Object.assign(new Error('header not found'), { code: -32603 });
        }
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const results = calls.map(c => {
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        const out = handleCall(to, data);
        if (!out.ok) throw { code: 3, message: 'execution reverted', data: out.data };
        return out.data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const service = await buildAvaService({
    client, sdk, confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'), token,
    readFreshness: 'cached',
    onError: err => observedErrors.push(err),
  });
  try {
    await service.sync();
    active = true;

    // A missing block after a reorg returns 503 from both routes.
    block1Mode = 'reorged';
    rootFailureMode = 'rpc-block-not-found';
    for (const url of ['/v1/requests/1/explain', '/v1/recognitions/1/impact']) {
      observedErrors.length = 0;
      const res = await service.app.inject(url);
      assert.equal(res.statusCode, 503, `${url} reorg + -32603 must return 503`);
      assert.deepEqual(res.json(), { error: 'chain_or_query_unavailable' });
      assert.equal(observedErrors.length, 1);
    }

    // A root contract revert on an orphaned block returns 503 from both routes.
    block1Mode = 'reorged';
    rootFailureMode = 'contract-revert';
    for (const url of ['/v1/requests/1/explain', '/v1/recognitions/1/impact']) {
      observedErrors.length = 0;
      const res = await service.app.inject(url);
      assert.equal(res.statusCode, 503, `${url} reorg + root revert must return 503, not 404`);
      assert.deepEqual(res.json(), { error: 'chain_or_query_unavailable' });
      assert.equal(observedErrors.length, 1);
    }

    // An RPC failure reading pruned state at a canonical block returns 503 from both routes.
    block1Mode = 'canonical';
    rootFailureMode = 'rpc-block-not-found';
    for (const url of ['/v1/requests/1/explain', '/v1/recognitions/1/impact']) {
      const res = await service.app.inject(url);
      assert.equal(res.statusCode, 503, `${url} -32603 on canonical block must return 503, not 404`);
      assert.deepEqual(res.json(), { error: 'chain_or_query_unavailable' });
    }

    // An outage during the canonicality recheck returns 503 from both routes.
    block1Mode = 'outage';
    rootFailureMode = 'contract-revert';
    for (const url of ['/v1/requests/1/explain', '/v1/recognitions/1/impact']) {
      const res = await service.app.inject(url);
      assert.equal(res.statusCode, 503, `${url} getBlock outage must return 503, not 404`);
      assert.deepEqual(res.json(), { error: 'chain_or_query_unavailable' });
    }

    // A missing target on a canonical block returns 404.
    block1Mode = 'canonical';
    rootFailureMode = 'contract-revert';
    const exp404 = await service.app.inject('/v1/requests/1/explain');
    assert.equal(exp404.statusCode, 404, exp404.body);
    assert.deepEqual(exp404.json(), { error: 'request_not_found' });
    const imp404 = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(imp404.statusCode, 404, imp404.body);
    assert.deepEqual(imp404.json(), { error: 'recognition_not_found' });
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});
});

test('explain and impact drain all pending RPCs before a 503 and leave no unhandled rejection', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'http-drain-zero-inflight-'));
  const delegationAddress = address(24);
  const extAddrs = { decisions: optional.decisions, delegation: delegationAddress };
  const localAbis: Record<string, Abi> = {
    ...abis,
    [delegationAddress.toLowerCase()]: avaExtensionAbis.delegation,
  };
  const creatorAddr = address(50);
  const allocatorAddr = address(51);
  const creatorAuth = keccak256(toHex('drain.auth.creator'));
  const allocatorAuth = keccak256(toHex('drain.auth.allocator'));
  const txHash = `0x${'ef'.repeat(32)}` as Hex;

  const encodeEventLog = (
    addr: Address,
    abi: Abi,
    eventName: string,
    overrides: Record<string, unknown>,
    logIndex: number,
  ) => {
    const ev = abi.find(i => i.type === 'event' && i.name === eventName);
    assert.ok(ev && ev.type === 'event', `missing event ${eventName}`);
    const indexedArgs: Record<string, unknown> = {};
    const nonIndexedParams: AbiParameter[] = [];
    const nonIndexedValues: unknown[] = [];
    for (const input of ev.inputs) {
      const name = input.name ?? '';
      const value = Object.hasOwn(overrides, name) ? overrides[name] : empty(input);
      if (input.indexed) indexedArgs[name] = value;
      else {
        nonIndexedParams.push(input);
        nonIndexedValues.push(value);
      }
    }
    return {
      address: addr,
      topics: encodeEventTopics({ abi: [ev], eventName, args: indexedArgs }),
      data: nonIndexedParams.length > 0 ? encodeAbiParameters(nonIndexedParams, nonIndexedValues) : '0x',
      blockNumber: '0x1',
      blockHash: block1,
      transactionHash: txHash,
      transactionIndex: '0x0',
      logIndex: `0x${logIndex.toString(16)}`,
      removed: false,
    };
  };

  let logIdx = 0;
  const block1Logs: unknown[] = [
    encodeEventLog(addresses.kernel, avaAbis.kernel, 'RecognisedStateFormed', {
      id: 1n, governedObjectId: 1n, appId, packageId: 1n, stage: 2, status: 5, transitionId: 10n, actor: creatorAddr,
    }, logIdx++),
    encodeEventLog(addresses.challenges, avaAbis.challenges, 'ChallengeFiled', {
      challengeId: 7n, challengedRecognisedStateId: 1n, challengeRecognisedStateId: 2n, appId,
    }, logIdx++),
    encodeEventLog(delegationAddress, avaExtensionAbis.delegation, 'DelegatedActionExecuted', {
      mandateId: 2n, appId, principalSubjectId: allocatorAuth, target: optional.decisions, selector: DELEGATION_SELECTORS.decisionChoose,
    }, logIdx++),
    encodeEventLog(optional.decisions, avaExtensionAbis.decisions, 'DecisionChosen', {
      decisionId: 1n, requestId: 1n, optionKey: keccak256(toHex('drain.opt')),
    }, logIdx++),
    encodeEventLog(addresses.requests, avaAbis.requests, 'RequestApproved', {
      requestId: 1n,
    }, logIdx++),
  ];
  // Use 260 downstream objects to exercise parallel reads across three chunks of up to 128.
  for (let i = 2; i <= 261; i++) {
    block1Logs.push(encodeEventLog(addresses.kernel, avaAbis.kernel, 'GovernedObjectRegistered', {
      id: BigInt(i), appId, objectTypeKey: workflowKey,
    }, logIdx++));
  }

  let scenario: 'idle' | 'explain-wave2-fail' | 'impact-rootmeta-sibling' | 'impact-chunk-fail' = 'idle';
  let inFlightRpcCount = 0;
  let challengeCalls = 0;
  let depChunkCalls = 0;
  const observedErrors: unknown[] = [];
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);

  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = localAbis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;

    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
    else if (functionName === 'decisionRequestIdByExecution') res = 1n;
    else if (functionName === 'getRequest' && to.toLowerCase() === addresses.requests.toLowerCase()) {
      res = {
        ...(base as object),
        id: 1n,
        input: { ...(base as any).input, recognisedStateId: 1n, executor: address(60) },
        recognisedStateTransitionId: 10n,
        appId, workflowKey, packageId: 1n, subjectId: creatorAuth, evidenceReceiptId: 1n,
        creator: creatorAddr, creatorAuthorityId: creatorAuth,
        allocator: allocatorAddr, allocatorAuthorityId: allocatorAuth,
      };
    } else if (functionName === 'getDecision') {
      res = { ...(base as object), id: args[0], requestId: 1n, actor: allocatorAddr, authorityId: allocatorAuth, executionRequestId: 1n };
    } else if (functionName === 'getRecognisedState') {
      res = {
        ...(base as object),
        id: args[0], governedObjectId: args[0], appId, workflowKey, packageId: 1n,
        stage: 2, status: 5, evidenceReceiptId: 1n, lastTransitionId: 10n,
      };
    } else if (functionName === 'getChallenge') {
      res = { ...(base as object), id: args[0], challengedRecognisedStateId: 1n, challengeRecognisedStateId: 2n };
    } else if (functionName === 'getDependencies') {
      res = [];
    }
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: res }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        inFlightRpcCount += 1;
        try {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getCode') return '0x6000';
          if (method === 'eth_blockNumber') return '0x1';
          if (method === 'eth_getBlockByNumber') {
            const [num] = params as [string];
            return num === '0x0'
              ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
              : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
          }
          if (method === 'eth_getBlockByHash') {
            const [hash] = params as [Hex];
            return hash === genesis
              ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
              : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
          }
          if (method === 'eth_getLogs') {
            const [filter] = params as [{ blockHash?: Hex }];
            return filter.blockHash === block1 ? block1Logs : [];
          }
          assert.equal(method, 'eth_call');
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          if (to.toLowerCase() === multicallAddress.toLowerCase()) {
            const { args } = decodeFunctionData({ abi: multicall3Abi, data });
            const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
            const fnNames = calls.map(c => decodeFunctionData({ abi: localAbis[c.target.toLowerCase()]!, data: c.callData }).functionName);

            if (scenario === 'explain-wave2-fail' && fnNames.includes('isSplit')) {
              await delay(2);
              throw new Error('explain_wave2_early_failure');
            }
            if (fnNames.includes('getChallenge')) {
              challengeCalls += 1;
              await delay(30);
            }
            if (scenario === 'impact-rootmeta-sibling' && fnNames.includes('getEvidenceReference')) {
              await delay(2);
              throw new Error('root_evidence_fast_failure');
            }
            if (scenario === 'impact-chunk-fail' && fnNames.includes('getDependencies')) {
              const idx = depChunkCalls++;
              if (idx === 0) {
                await delay(2);
                throw new Error('dep_chunk0_fast_failure');
              }
              await delay(30);
            }

            const results = calls.map(c => {
              const out = handleCall(c.target, c.callData);
              return { success: out.ok, returnData: out.data };
            });
            return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
          }
          const { functionName } = decodeFunctionData({ abi: localAbis[to.toLowerCase()]!, data });
          if (scenario === 'explain-wave2-fail' && functionName === 'isSplit') {
            await delay(2);
            throw new Error('explain_wave2_early_failure');
          }
          if (functionName === 'getChallenge') {
            challengeCalls += 1;
            await delay(30);
          }
          if (scenario === 'impact-rootmeta-sibling' && functionName === 'getEvidenceReference') {
            await delay(2);
            throw new Error('root_evidence_fast_failure');
          }
          if (scenario === 'impact-chunk-fail' && functionName === 'getDependencies') {
            await delay(2);
            throw new Error('dep_chunk0_fast_failure');
          }
          const out = handleCall(to, data);
          if (!out.ok) throw { code: 3, message: 'execution reverted', data: out.data };
          return out.data;
        } finally {
          inFlightRpcCount -= 1;
        }
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const extensions = new AvaExtensions(sdk, extAddrs);
  const service = await buildAvaService({
    client, sdk, extensions, confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'), token,
    readFreshness: 'cached',
    onError: err => observedErrors.push(err),
  });
  try {
    await service.sync();

    // When the split-execution read fails, the explanation waits for its slower challenge reads before returning 503.
    scenario = 'explain-wave2-fail';
    challengeCalls = 0;
    observedErrors.length = 0;
    const expRes = await service.app.inject('/v1/requests/1/explain');
    assert.equal(expRes.statusCode, 503);
    assert.deepEqual(expRes.json(), { error: 'chain_or_query_unavailable' });
    assert.equal(inFlightRpcCount, 0, 'explain 503 must return with 0 in-flight RPCs');
    assert.ok(challengeCalls >= 1, 'knownChallengesPromise must have launched');
    assert.match(String(observedErrors[0]), /explain_wave2_early_failure/);

    // The impact route lets correction reads finish before returning 503 for a failed evidence read.
    scenario = 'impact-rootmeta-sibling';
    challengeCalls = 0;
    observedErrors.length = 0;
    const impMetaRes = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(impMetaRes.statusCode, 503);
    assert.deepEqual(impMetaRes.json(), { error: 'chain_or_query_unavailable' });
    assert.equal(inFlightRpcCount, 0, 'impact must wait for the corrections read before returning 503');
    assert.ok(challengeCalls >= 1, 'rootCorrections sibling getChallenge must have launched');
    assert.match(String(observedErrors[0]), /root_evidence_fast_failure/);

    // When a dependency chunk fails, the impact route waits for other chunks and root reads to finish.
    scenario = 'impact-chunk-fail';
    challengeCalls = 0;
    depChunkCalls = 0;
    observedErrors.length = 0;
    const impChunkRes = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(impChunkRes.statusCode, 503);
    assert.deepEqual(impChunkRes.json(), { error: 'chain_or_query_unavailable' });
    assert.equal(inFlightRpcCount, 0, 'impact 503 must drain slower sibling mapChunksBounded RPCs before returning');
    assert.ok(depChunkCalls >= 2, 'multiple concurrent dependency chunks must have launched');
    assert.match(String(observedErrors[0]), /dep_chunk0_fast_failure/);

    assert.deepEqual(unhandled, [], 'expected zero unhandled rejections across all drain scenarios');
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('createBatchReaders short-circuits empty arrays with 0 RPC calls and aborts split execution waves cleanly', async () => {
  const pinned = { blockHash: block1, requireCanonical: true as const };
  let reportedExecution: Address = altExecutionAddress;
  const calledFunctions: string[] = [];
  let totalRpcCalls = 0;
  let onFunctionCall: ((fn: string) => void) | undefined;

  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } => {
    const abi = abis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    calledFunctions.push(functionName);
    onFunctionCall?.(functionName);
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;
    if (functionName === 'EXECUTION') res = reportedExecution;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'getRequest') res = { ...(base as object), id: args[0], appId, workflowKey, packageId: 1n };
    else if (functionName === 'lastResolutionIdByRequest') res = 0n;
    else if (functionName === 'isSplit') res = true;
    else if (functionName === 'getDeclaration') {
      res = {
        ...(base as object),
        requestId: args[0],
        latestAttemptId: 101n,
        liveAttemptId: 101n,
        latestReportId: 202n,
        latestRecoveryId: 303n,
      };
    } else if (functionName === 'getAttempt' || functionName === 'getReport' || functionName === 'getRecovery') {
      res = { ...(base as object), id: args[0], requestId: 1n };
    }
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: res }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        totalRpcCalls += 1;
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const results = calls.map(c => {
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        return handleCall(to, data).data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const readers = createBatchReaders({
    client,
    sdk,
    correctionsAddress: correctionAddress,
    executionAddress,
  });

  // 1. Empty arrays must return [] with 0 RPC calls.
  assert.deepEqual(await readers.batchCoreRequests([], pinned), []);
  assert.deepEqual(await readers.batchCoreRequests([], pinned, true), []);
  assert.deepEqual(await readers.batchRequests([], pinned), []);
  assert.deepEqual(await readers.batchCorrections([], appId, pinned), []);
  assert.equal(totalRpcCalls, 0, 'empty batch reader calls must issue 0 RPC calls');

  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(readers.batchCoreRequests([], pinned, false, preAborted.signal), WorkQueueCancelledError);
  await assert.rejects(readers.batchCorrections([], appId, pinned, preAborted.signal), WorkQueueCancelledError);
  assert.equal(totalRpcCalls, 0);

  // 2. Mismatched EXECUTION path (readSplitExecutions): abort during getDeclaration must prevent getAttempt/getReport/getRecovery wave.
  reportedExecution = altExecutionAddress;
  calledFunctions.length = 0;
  const mismatchController = new AbortController();
  onFunctionCall = fn => {
    if (fn === 'getDeclaration') mismatchController.abort();
  };
  await assert.rejects(
    readers.batchCoreRequests([1n], pinned, false, mismatchController.signal),
    WorkQueueCancelledError,
  );
  assert.ok(calledFunctions.includes('getDeclaration'));
  assert.equal(calledFunctions.includes('getAttempt'), false, 'aborted readSplitExecutions must not issue follow-up getAttempt wave');
  assert.equal(calledFunctions.includes('getReport'), false, 'aborted readSplitExecutions must not issue follow-up getReport wave');
  assert.equal(calledFunctions.includes('getRecovery'), false, 'aborted readSplitExecutions must not issue follow-up getRecovery wave');

  // 3. Matching EXECUTION path (readSplitExecutionDetails): abort during getAttempt wave must throw WorkQueueCancelledError.
  reportedExecution = executionAddress;
  calledFunctions.length = 0;
  const detailController = new AbortController();
  onFunctionCall = fn => {
    if (fn === 'getAttempt') detailController.abort();
  };
  await assert.rejects(
    readers.batchCoreRequests([1n], pinned, false, detailController.signal),
    WorkQueueCancelledError,
  );
  assert.ok(calledFunctions.includes('getAttempt'));
});

test('explain resolves approve delegation cleanly on decisionRequestId=0 requests despite unrelated decisions.choose logs', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'explain-dec0-delegation-'));
  const delegationAddress = address(24);
  const extAddrs = { decisions: optional.decisions, delegation: delegationAddress };
  const localAbis: Record<string, Abi> = {
    ...abis,
    [delegationAddress.toLowerCase()]: avaExtensionAbis.delegation,
  };
  const creatorAddr = address(50);
  const allocatorAddr = address(51);
  const creatorAuth = keccak256(toHex('dec0.auth.creator'));
  const allocatorAuth = keccak256(toHex('dec0.auth.allocator'));
  const txHash = `0x${'ab'.repeat(32)}` as Hex;
  const approveFn = (requestsAbi as Abi).find(
    (item): item is AbiFunction => item.type === 'function' && item.name === 'approve',
  )!;
  const approveSelector = toFunctionSelector(approveFn).toLowerCase() as Hex;

  const encodeEventLog = (
    addr: Address,
    abi: Abi,
    eventName: string,
    overrides: Record<string, unknown>,
    logIndex: number,
  ) => {
    const ev = abi.find(i => i.type === 'event' && i.name === eventName);
    assert.ok(ev && ev.type === 'event', `missing event ${eventName}`);
    const indexedArgs: Record<string, unknown> = {};
    const nonIndexedParams: AbiParameter[] = [];
    const nonIndexedValues: unknown[] = [];
    for (const input of ev.inputs) {
      const name = input.name ?? '';
      const value = Object.hasOwn(overrides, name) ? overrides[name] : empty(input);
      if (input.indexed) indexedArgs[name] = value;
      else {
        nonIndexedParams.push(input);
        nonIndexedValues.push(value);
      }
    }
    return {
      address: addr,
      topics: encodeEventTopics({ abi: [ev], eventName, args: indexedArgs }),
      data: nonIndexedParams.length > 0 ? encodeAbiParameters(nonIndexedParams, nonIndexedValues) : '0x',
      blockNumber: '0x1',
      blockHash: block1,
      transactionHash: txHash,
      transactionIndex: '0x0',
      logIndex: `0x${logIndex.toString(16)}`,
      removed: false,
    };
  };

  const makeMockClient = (
    logs: unknown[],
    opts: {
      delayGetDecisionMs?: number;
      failGetDecision?: boolean;
      onIsSplit?: () => void;
      onGetDecisionStart?: () => void;
      onGetDecisionEnd?: () => void;
    } = {},
  ) => {
    const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
      const abi = localAbis[to.toLowerCase()];
      assert.ok(abi, `unknown target ${to}`);
      const { functionName, args = [] } = decodeFunctionData({ abi, data });
      const base = defaultReturn(abi, functionName);
      let res: unknown = base;

      if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
      else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
      else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
      else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
      else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
      else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
      else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
      else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
      else if (functionName === 'CORRECTIONS') res = correctionAddress;
      else if (functionName === 'EXECUTION') res = executionAddress;
      else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
      else if (functionName === 'decisionRequestIdByExecution') res = 0n;
      else if (functionName === 'getRequest' && to.toLowerCase() === addresses.requests.toLowerCase()) {
        res = {
          ...(base as object),
          id: 1n,
          input: { ...(base as any).input, recognisedStateId: 1n, executor: address(60) },
          recognisedStateTransitionId: 10n,
          appId,
          workflowKey,
          packageId: 1n,
          subjectId: creatorAuth,
          evidenceReceiptId: 1n,
          creator: creatorAddr,
          creatorRoleKey: keccak256(toHex('role.creator')),
          creatorAuthorityId: creatorAuth,
          allocator: allocatorAddr,
          allocatorRoleKey: keccak256(toHex('role.allocator')),
          allocatorAuthorityId: allocatorAuth,
        };
      } else if (functionName === 'getRecognisedState') {
        res = {
          ...(base as object),
          id: 1n,
          governedObjectId: 1n,
          appId,
          workflowKey,
          packageId: 1n,
          stage: 2,
          status: 5,
          subjectId: creatorAuth,
          evidenceReceiptId: 1n,
          lastTransitionId: 10n,
        };
      } else if (functionName === 'getRecognisedStateTransition') {
        res = { ...(base as object), id: 10n, recognisedStateId: 1n, governedObjectId: 1n, appId, workflowKey, packageId: 1n, decisionPackageId: 1n };
      } else if (functionName === 'getEvidenceReference') {
        res = { ...(base as object), id: 1n, appId, workflowKey, packageId: 1n, status: 1 };
      } else if (functionName === 'dependenciesCurrentBatch' || functionName === 'areEvidenceAvailableForPackages') {
        res = (args[0] as readonly bigint[]).map(() => true);
      } else if (functionName === 'getRulePackageById') {
        res = { ...(base as object), packageId: 1n, appId, workflowKey, version: 1n, active: true };
      } else if (functionName === 'getActivePackageId') {
        res = 1n;
      } else if (functionName === 'getSubject') {
        res = { ...(base as object), subjectId: args[0], appId, account: allocatorAddr, active: true };
      } else if (functionName === 'getMandate') {
        res = { ...(base as object), id: args[0], appId, workflowKey, roleKey: keccak256(toHex('role.allocator')), principalSubjectId: allocatorAuth, principalAccount: allocatorAddr, delegate: address(70), target: addresses.requests, maxUses: 5, usedCount: 1 };
      } else if (functionName === 'isMandateActive') {
        res = true;
      }
      return { ok: true, data: encodeFunctionResult({ abi, functionName, result: res }) };
    };

    return createPublicClient({
      cacheTime: 0,
      transport: custom({
        request: async ({ method, params }) => {
          if (method === 'eth_chainId') return '0x7a69';
          if (method === 'eth_getCode') return '0x6000';
          if (method === 'eth_blockNumber') return '0x1';
          if (method === 'eth_getBlockByNumber') {
            const [num] = params as [string];
            return num === '0x0'
              ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
              : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
          }
          if (method === 'eth_getBlockByHash') {
            const [hash] = params as [Hex];
            return hash === genesis
              ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
              : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
          }
          if (method === 'eth_getLogs') {
            const [filter] = params as [{ blockHash?: Hex }];
            return filter.blockHash === block1 ? logs : [];
          }
          assert.equal(method, 'eth_call');
          const [{ to, data }] = params as [{ to: Address; data: Hex }];
          if (to.toLowerCase() === multicallAddress.toLowerCase()) {
            const { args } = decodeFunctionData({ abi: multicall3Abi, data });
            const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
            const fnNames = calls.map(c => decodeFunctionData({ abi: localAbis[c.target.toLowerCase()]!, data: c.callData }).functionName);
            if (fnNames.includes('isSplit')) opts.onIsSplit?.();
            const results = calls.map(c => {
              const out = handleCall(c.target, c.callData);
              return { success: out.ok, returnData: out.data };
            });
            return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
          }
          const { functionName } = decodeFunctionData({ abi: localAbis[to.toLowerCase()]!, data });
          if (functionName === 'isSplit') opts.onIsSplit?.();
          if (functionName === 'getDecision') {
            opts.onGetDecisionStart?.();
            try {
              if (opts.delayGetDecisionMs) await delay(opts.delayGetDecisionMs);
              if (opts.failGetDecision) throw new Error('speculative_getDecision_failure');
            } finally {
              opts.onGetDecisionEnd?.();
            }
          }
          const out = handleCall(to, data);
          if (!out.ok) throw { code: 3, message: 'execution reverted', data: out.data };
          return out.data;
        },
      }, { retryCount: 0 }),
    });
  };

  const unhandledRejections: unknown[] = [];
  const onUnhandled = (reason: unknown) => { unhandledRejections.push(reason); };
  process.on('unhandledRejection', onUnhandled);

  let multiDecisionSvc: Awaited<ReturnType<typeof buildAvaService>> | undefined;
  let speculativeDrainSvc: Awaited<ReturnType<typeof buildAvaService>> | undefined;
  let unindexedApp: ReturnType<typeof Fastify> | undefined;
  try {
    const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
    const extensions = new AvaExtensions(sdk, extAddrs);

    // Case 1: Batched tx with unrelated delegated decisions.choose + multiple DecisionChosen logs
    // before delegated requests.approve on a decisionRequestId === 0n request.
    const multiLogs = [
      encodeEventLog(delegationAddress, avaExtensionAbis.delegation, 'DelegatedActionExecuted', {
        mandateId: 1n, appId, principalSubjectId: allocatorAuth, target: optional.decisions, selector: DELEGATION_SELECTORS.decisionChoose,
      }, 0),
      encodeEventLog(optional.decisions, avaExtensionAbis.decisions, 'DecisionChosen', {
        decisionId: 1n, requestId: 99n, optionKey: keccak256(toHex('dec0.opt.1')),
      }, 1),
      encodeEventLog(optional.decisions, avaExtensionAbis.decisions, 'DecisionChosen', {
        decisionId: 2n, requestId: 100n, optionKey: keccak256(toHex('dec0.opt.2')),
      }, 2),
      encodeEventLog(delegationAddress, avaExtensionAbis.delegation, 'DelegatedActionExecuted', {
        mandateId: 2n, appId, principalSubjectId: allocatorAuth, target: addresses.requests, selector: approveSelector,
      }, 3),
      encodeEventLog(addresses.requests, avaAbis.requests, 'RequestApproved', {
        requestId: 1n,
      }, 4),
    ];
    multiDecisionSvc = await buildAvaService({
      client: makeMockClient(multiLogs),
      sdk,
      extensions,
      confirmations: 1,
      databasePath: resolve(dir, 'multi-decision.sqlite'),
      token,
      readFreshness: 'cached',
    });
    await multiDecisionSvc.sync();
    const multiRes = await multiDecisionSvc.app.inject('/v1/requests/1/explain');
    assert.equal(multiRes.statusCode, 200, multiRes.body);
    const multiBody = multiRes.json();
    assert.equal(multiBody.truncated, false);
    assert.equal(multiBody.authorityChain[1].role, 'allocator');
    assert.equal(multiBody.authorityChain[1].delegation?.mandateId, '2');
    assert.equal(
      multiBody.limitations.some((note: string) => /could not be uniquely determined|not indexed/i.test(note)),
      false,
      `Unexpected false ambiguity limitation: ${JSON.stringify(multiBody.limitations)}`,
    );

    // Case 2: Unrelated delegated decisions.choose with a unique DecisionChosen launches speculative
    // pendingDecisionRead, which must NOT block Wave 2 or fail the request when decisionRequestId === 0n,
    // yet must still be drained in finally before returning.
    let getDecisionInFlight = 0;
    let getDecisionCalls = 0;
    let isSplitRanWhileGetDecisionInFlight = false;
    const speculativeLogs = [
      encodeEventLog(delegationAddress, avaExtensionAbis.delegation, 'DelegatedActionExecuted', {
        mandateId: 1n, appId, principalSubjectId: allocatorAuth, target: optional.decisions, selector: DELEGATION_SELECTORS.decisionChoose,
      }, 0),
      encodeEventLog(optional.decisions, avaExtensionAbis.decisions, 'DecisionChosen', {
        decisionId: 1n, requestId: 99n, optionKey: keccak256(toHex('dec0.opt.unique')),
      }, 1),
      encodeEventLog(delegationAddress, avaExtensionAbis.delegation, 'DelegatedActionExecuted', {
        mandateId: 2n, appId, principalSubjectId: allocatorAuth, target: addresses.requests, selector: approveSelector,
      }, 2),
      encodeEventLog(addresses.requests, avaAbis.requests, 'RequestApproved', {
        requestId: 1n,
      }, 3),
    ];
    speculativeDrainSvc = await buildAvaService({
      client: makeMockClient(speculativeLogs, {
        delayGetDecisionMs: 30,
        failGetDecision: true,
        onGetDecisionStart: () => { getDecisionCalls += 1; getDecisionInFlight += 1; },
        onGetDecisionEnd: () => { getDecisionInFlight -= 1; },
        onIsSplit: () => { if (getDecisionInFlight > 0) isSplitRanWhileGetDecisionInFlight = true; },
      }),
      sdk,
      extensions,
      confirmations: 1,
      databasePath: resolve(dir, 'speculative-drain.sqlite'),
      token,
      readFreshness: 'cached',
    });
    await speculativeDrainSvc.sync();
    const specRes = await speculativeDrainSvc.app.inject('/v1/requests/1/explain');
    assert.equal(specRes.statusCode, 200, specRes.body);
    const specBody = specRes.json();
    assert.equal(specBody.truncated, false);
    assert.equal(specBody.authorityChain[1].role, 'allocator');
    assert.equal(specBody.authorityChain[1].delegation?.mandateId, '2');
    assert.equal(getDecisionCalls, 1, 'speculative getDecision launched');
    assert.equal(isSplitRanWhileGetDecisionInFlight, true, 'decisionRequestId=0 must not stall Wave 2 awaiting pendingDecisionRead');
    assert.equal(getDecisionInFlight, 0, 'finally must drain pendingDecisionRead before HTTP response returns');
    assert.deepEqual(unhandledRejections, []);

    // Case 3: Unindexed decisions source (hasDecisionsSource=false) with extensions.addresses.decisions set
    // must still resolve delegated requests.approve cleanly on a decisionRequestId === 0n request.
    unindexedApp = Fastify();
    const queue = new WorkQueue(2, 8);
    registerExplainRoute({
      app: unindexedApp,
      client: makeMockClient(multiLogs),
      sdk,
      extensions,
      query: multiDecisionSvc.query,
      hasDecisionsSource: false,
      recordQueryWork: queue,
      positiveIdParamsSchema: { params: { type: 'object', required: ['id'], properties: { id: { type: 'string' } } } },
      admittedQuery: async (_req, _reply, _queue, fn) => fn(new AbortController().signal),
      readSnapshot: async fn => fn(),
    });
    const unindexedRes = await unindexedApp.inject('/v1/requests/1/explain');
    assert.equal(unindexedRes.statusCode, 200, unindexedRes.body);
    const unindexedBody = unindexedRes.json();
    assert.equal(unindexedBody.truncated, false);
    assert.equal(unindexedBody.authorityChain[1].role, 'allocator');
    assert.equal(unindexedBody.authorityChain[1].delegation?.mandateId, '2');
    assert.equal(
      unindexedBody.limitations.some((note: string) => /could not be uniquely determined|not indexed/i.test(note)),
      false,
      `Unexpected false limitation with hasDecisionsSource=false: ${JSON.stringify(unindexedBody.limitations)}`,
    );
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await unindexedApp?.close();
    await speculativeDrainSvc?.app.close();
    await multiDecisionSvc?.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

describe('indexed history filtering and cross-kernel impact reverts', { concurrency: 4 }, () => {

test('resolveIndexedStateHistory skips transition queries and avoids false truncation when includeTransitions is false', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'explain-state-history-opt-'));
  const dbPath = resolve(dir, 'service.sqlite');
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') return [];
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        const handleStateHistoryCall = (target: Address, callData: Hex): Hex => {
          const abi = abis[target.toLowerCase()];
          assert.ok(abi, `unknown target ${target}`);
          const { functionName, args = [] } = decodeFunctionData({ abi, data: callData });
          const base = defaultReturn(abi, functionName);
          let res: unknown = base;
          if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
          else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
          else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
          else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
          else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
          else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
          else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
          else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
          else if (functionName === 'CORRECTIONS') res = correctionAddress;
          else if (functionName === 'EXECUTION') res = executionAddress;
          else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
          else if (functionName === 'getRequest' && target.toLowerCase() === addresses.requests.toLowerCase()) {
            res = {
              ...(base as object),
              id: 1n,
              input: { ...(base as any).input, recognisedStateId: 3n, executor: address(60) },
              recognisedStateTransitionId: 10n,
              appId,
              workflowKey,
              packageId: 1n,
              subjectId: keccak256(toHex('state-history.creator')),
              evidenceReceiptId: 1n,
              creator: address(50),
              creatorAuthorityId: keccak256(toHex('state-history.creator')),
            };
          } else if (functionName === 'getRecognisedState') {
            const stateId = args[0] as bigint;
            res = {
              ...(base as object),
              id: stateId,
              governedObjectId: stateId,
              appId,
              workflowKey,
              packageId: 1n,
              stage: 2,
              status: 5,
              evidenceReceiptId: 1n,
              lastTransitionId: 10n,
            };
          } else if (functionName === 'getDependencies') {
            const objId = args[0] as bigint;
            res = objId === 3n ? [{ recognisedStateId: 1n, transitionId: 10n }] : [];
          } else if (functionName === 'getRecognisedStateTransition') {
            res = { ...(base as object), id: args[0], recognisedStateId: 3n, governedObjectId: 3n, appId, workflowKey, packageId: 1n, decisionPackageId: 1n };
          } else if (functionName === 'getEvidenceReference') {
            res = { ...(base as object), id: 1n, appId, workflowKey, packageId: 1n, status: 1 };
          } else if (functionName === 'dependenciesCurrentBatch' || functionName === 'areEvidenceAvailableForPackages') {
            res = (args[0] as readonly bigint[]).map(() => true);
          } else if (functionName === 'getRulePackageById') {
            res = { ...(base as object), packageId: 1n, appId, workflowKey, version: 1n, active: true };
          } else if (functionName === 'getActivePackageId') {
            res = 1n;
          } else if (functionName === 'getSubject') {
            res = { ...(base as object), subjectId: args[0], appId, account: address(50), active: true };
          } else if (functionName === 'getChallenge') {
            res = { ...(base as object), id: args[0], challengedRecognisedStateId: 1n, challengeRecognisedStateId: 4n };
          }
          return encodeFunctionResult({ abi, functionName, result: res });
        };
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const results = calls.map(c => ({ success: true, returnData: handleStateHistoryCall(c.target, c.callData) }));
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        return handleStateHistoryCall(to, data);
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  let service: Awaited<ReturnType<typeof buildAvaService>> | undefined;
  try {
    const seed = await buildAvaService({
      client,
      sdk,
      confirmations: 1,
      databasePath: dbPath,
      token,
      readFreshness: 'cached',
    });
    await seed.sync();
    await seed.app.close();

    // Seed state #1 with 201 RecognisedStateTransitioned rows + 1 ChallengeFiled row,
    // and state #2 with 101 ChallengeFiled rows.
    const db = new DatabaseSync(dbPath);
    try {
      const tipRow = db.prepare('SELECT height FROM q_blocks ORDER BY height DESC LIMIT 1').get() as { height: string };
      const insertEv = db.prepare('INSERT OR IGNORE INTO q_events VALUES (?, ?, ?, ?, ?, ?, ?)');
      const txHash = keccak256(toHex('explain.state-history.opt.tx'));
      insertEv.run(
        tipRow.height,
        1,
        'kernel',
        addresses.kernel.toLowerCase(),
        'RecognisedStateFormed',
        JSON.stringify({ id: '1', governedObjectId: '1', transitionId: '10' }),
        txHash,
      );
      for (let i = 0; i < 201; i++) {
        insertEv.run(
          tipRow.height,
          100 + i,
          'kernel',
          addresses.kernel.toLowerCase(),
          'RecognisedStateTransitioned',
          JSON.stringify({ recognisedStateId: '1', transitionId: String(20 + i) }),
          txHash,
        );
      }
      insertEv.run(
        tipRow.height,
        500,
        'challenges',
        addresses.challenges.toLowerCase(),
        'ChallengeFiled',
        JSON.stringify({ challengedRecognisedStateId: '1', challengeId: '7' }),
        txHash,
      );
      for (let i = 0; i < 101; i++) {
        insertEv.run(
          tipRow.height,
          1000 + i,
          'challenges',
          addresses.challenges.toLowerCase(),
          'ChallengeFiled',
          JSON.stringify({ challengedRecognisedStateId: '2', challengeId: String(100 + i) }),
          txHash,
        );
      }
    } finally {
      db.close();
    }

    service = await buildAvaService({
      client,
      sdk,
      confirmations: 1,
      databasePath: dbPath,
      token,
      readFreshness: 'cached',
    });

    let singleFormedCalls = 0;
    let singleTransitionCalls = 0;
    let singleChallengeCalls = 0;
    let batchedFormedCalls = 0;
    let batchedTransitionCalls = 0;
    let batchedChallengeCalls = 0;
    const baseQuery = service.query;
    const spiedQuery = Object.assign(Object.create(baseQuery), {
      recognisedStateFormedMeta: (...args: Parameters<typeof baseQuery.recognisedStateFormedMeta>) => {
        singleFormedCalls += 1;
        return baseQuery.recognisedStateFormedMeta(...args);
      },
      recognisedStateFormedMetaForStates: (...args: Parameters<typeof baseQuery.recognisedStateFormedMetaForStates>) => {
        batchedFormedCalls += 1;
        return baseQuery.recognisedStateFormedMetaForStates(...args);
      },
      recognisedStateTransitionIds: (...args: Parameters<typeof baseQuery.recognisedStateTransitionIds>) => {
        singleTransitionCalls += 1;
        return baseQuery.recognisedStateTransitionIds(...args);
      },
      recognisedStateTransitionIdsForStates: (...args: Parameters<typeof baseQuery.recognisedStateTransitionIdsForStates>) => {
        batchedTransitionCalls += 1;
        return baseQuery.recognisedStateTransitionIdsForStates(...args);
      },
      coreChallengeIdsForState: (...args: Parameters<typeof baseQuery.coreChallengeIdsForState>) => {
        singleChallengeCalls += 1;
        return baseQuery.coreChallengeIdsForState(...args);
      },
      coreChallengeIdsForStates: (...args: Parameters<typeof baseQuery.coreChallengeIdsForStates>) => {
        batchedChallengeCalls += 1;
        return baseQuery.coreChallengeIdsForStates(...args);
      },
    });

    // Upstream state lookup with includeTransitions: false skips both transition SQLite queries,
    // batches coreChallengeIdsForStates into 1 query, and does NOT falsely truncate or emit transition cap limitations.
    const upstreamRes = resolveIndexedStateHistory(spiedQuery, 1n, [1n], { includeTransitions: false });
    assert.equal(singleFormedCalls, 0, 'resolveIndexedStateHistory must not call single-state recognisedStateFormedMeta');
    assert.equal(singleTransitionCalls, 0, 'resolveIndexedStateHistory must not call single-state recognisedStateTransitionIds');
    assert.equal(batchedFormedCalls, 0, 'includeTransitions: false must skip recognisedStateFormedMetaForStates');
    assert.equal(batchedTransitionCalls, 0, 'includeTransitions: false must skip recognisedStateTransitionIdsForStates');
    assert.equal(singleChallengeCalls, 0, 'resolveIndexedStateHistory must use batched coreChallengeIdsForStates');
    assert.equal(batchedChallengeCalls, 1, 'includeTransitions: false must run one batched coreChallengeIdsForStates');
    assert.equal(upstreamRes.transitionIdsByStateId.size, 0);
    assert.deepEqual(upstreamRes.coreChallengeIds, [7n]);
    assert.equal(upstreamRes.truncated, false, 'upstream state with >200 transitions must not set truncated when includeTransitions is false');
    assert.deepEqual(upstreamRes.limitations, []);

    // Default (omitted options) batches formation meta, transitions, and challenges into 3 constant queries even for multiple states.
    const defaultRes = resolveIndexedStateHistory(spiedQuery, 1n, [1n, 2n]);
    assert.equal(singleFormedCalls, 0);
    assert.equal(singleTransitionCalls, 0);
    assert.equal(singleChallengeCalls, 0);
    assert.equal(batchedFormedCalls, 1);
    assert.equal(batchedTransitionCalls, 1);
    assert.equal(batchedChallengeCalls, 2);
    assert.equal(defaultRes.truncated, true);
    assert.equal(defaultRes.transitionIdsByStateId.get(1n)?.length, 201);
    assert.equal(defaultRes.coreChallengeIds.length, 101);
    assert.equal(defaultRes.coreChallengeIds[0], 7n);
    assert.ok(
      defaultRes.limitations.some(note => note.includes('RecognisedStateTransitioned lookup for state #1 reached cap (200)')),
      `Expected transition cap limitation, got: ${JSON.stringify(defaultRes.limitations)}`,
    );

    // Core challenge cap (>100) still truncates even when includeTransitions is false, and multiple states still use 1 batched query.
    batchedFormedCalls = 0;
    batchedTransitionCalls = 0;
    batchedChallengeCalls = 0;
    const cappedChallengeRes = resolveIndexedStateHistory(spiedQuery, 1n, [1n, 2n], { includeTransitions: false });
    assert.equal(batchedFormedCalls, 0);
    assert.equal(batchedTransitionCalls, 0);
    assert.equal(singleChallengeCalls, 0);
    assert.equal(batchedChallengeCalls, 1, 'multiple stateIds must execute a single batched challenge query');
    assert.equal(cappedChallengeRes.truncated, true);
    assert.equal(cappedChallengeRes.coreChallengeIds.length, 101);
    assert.equal(cappedChallengeRes.coreChallengeIds[0], 7n);
    assert.ok(
      cappedChallengeRes.limitations.some(note => note.includes('ChallengeFiled lookup for state #2 reached cap (100)')),
      `Expected challenge cap limitation, got: ${JSON.stringify(cappedChallengeRes.limitations)}`,
    );

    // End-to-end /v1/requests/1/explain where primary state #3 depends on upstream state #1 (>200 transitions + challenge #7):
    // must NOT falsely truncate or emit transition cap limitations for upstream state #1, while still returning coreChallenge #7.
    const explainRes = await service.app.inject('/v1/requests/1/explain');
    assert.equal(explainRes.statusCode, 200, explainRes.body);
    const explainBody = explainRes.json();
    assert.equal(explainBody.truncated, false, `upstream state with >200 transitions must not truncate /explain: ${JSON.stringify(explainBody.limitations)}`);
    assert.deepEqual(explainBody.upstreamDependencies.map((n: { recognisedStateId: string }) => n.recognisedStateId), ['1']);
    assert.deepEqual(explainBody.challengesAndCorrections.coreChallenges.map((c: { challengeId: string }) => c.challengeId), ['7']);
    assert.equal(
      explainBody.limitations.some((note: string) => note.includes('RecognisedStateTransitioned lookup for state #1')),
      false,
      `Unexpected upstream transition cap limitation: ${JSON.stringify(explainBody.limitations)}`,
    );
  } finally {
    await service?.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('impact endpoint decodes cross-kernel policy reverts via Multicall3 without direct fallback eth_call', async () => {
  const dir = await mkdtemp(resolve(process.env.AVA_TEST_OUTPUT_ROOT ?? '.tmp', 'impact-ck-revert-'));
  const formedEvent = avaAbis.kernel.find(i => i.type === 'event' && i.name === 'RecognisedStateFormed')!;
  const reqEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestCreated')!;
  const supportEvent = avaAbis.requests.find(i => i.type === 'event' && i.name === 'RequestSupportBound')!;

  const block1Logs: unknown[] = [
    {
      address: addresses.kernel,
      topics: encodeEventTopics({
        abi: [formedEvent],
        eventName: 'RecognisedStateFormed',
        args: { id: 1n, governedObjectId: 1n, appId },
      }),
      data: encodeAbiParameters(
        [{ type: 'uint256' }, { type: 'uint8' }, { type: 'uint8' }, { type: 'uint256' }, { type: 'address' }],
        [1n, 1, 1, 1n, address(50)],
      ),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'01'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x0', removed: false,
    },
    {
      address: addresses.requests,
      topics: encodeEventTopics({ abi: [supportEvent], eventName: 'RequestSupportBound', args: { requestId: 1n } }),
      data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'bool' }], [block1, false]),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'02'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x1', removed: false,
    },
    {
      address: addresses.requests,
      topics: encodeEventTopics({
        abi: [reqEvent], eventName: 'RequestCreated', args: { requestId: 1n, recognisedStateId: 1n, appId },
      }),
      data: encodeAbiParameters([{ type: 'address' }], [address(50)]),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'02'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x2', removed: false,
    },
    {
      address: addresses.requests,
      topics: encodeEventTopics({ abi: [supportEvent], eventName: 'RequestSupportBound', args: { requestId: 2n } }),
      data: encodeAbiParameters([{ type: 'bytes32' }, { type: 'bool' }], [block1, false]),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'03'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x3', removed: false,
    },
    {
      address: addresses.requests,
      topics: encodeEventTopics({
        abi: [reqEvent], eventName: 'RequestCreated', args: { requestId: 2n, recognisedStateId: 1n, appId },
      }),
      data: encodeAbiParameters([{ type: 'address' }], [address(50)]),
      blockNumber: '0x1', blockHash: block1, transactionHash: `0x${'03'.repeat(32)}`,
      transactionIndex: '0x0', logIndex: '0x4', removed: false,
    },
  ];

  let multicallSupportCalls = 0;
  let directSupportCalls = 0;
  const handleCall = (to: Address, data: Hex): { ok: true; data: Hex } | { ok: false; data: Hex } => {
    const abi = abis[to.toLowerCase()];
    assert.ok(abi, `unknown target ${to}`);
    const { functionName, args = [] } = decodeFunctionData({ abi, data });
    const base = defaultReturn(abi, functionName);
    let res: unknown = base;
    if (functionName === 'APPLICATION_REGISTRY') res = addresses.applications;
    else if (functionName === 'IDENTITY_REGISTRY') res = addresses.identities;
    else if (functionName === 'AUTHORITY_MATRIX') res = addresses.authority;
    else if (functionName === 'RULE_PACKAGE_REGISTRY') res = addresses.packages;
    else if (functionName === 'EVIDENCE_REGISTRY') res = addresses.evidence;
    else if (functionName === 'DISCLOSURE_REGISTRY') res = addresses.disclosure;
    else if (functionName === 'GOVERNANCE_KERNEL') res = addresses.kernel;
    else if (functionName === 'REQUEST_ALLOCATION') res = addresses.requests;
    else if (functionName === 'CORRECTIONS') res = correctionAddress;
    else if (functionName === 'EXECUTION') res = executionAddress;
    else if (functionName === 'DEPENDENCIES') res = dependenciesAddress;
    else if (functionName === 'getRecognisedState') {
      res = { ...(base as object), id: args[0], governedObjectId: args[0], appId, workflowKey, packageId: 1n, lastTransitionId: 1n };
    } else if (functionName === 'getRequest') {
      res = { ...(base as object), id: args[0], appId, workflowKey, packageId: 1n, input: { ...(base as any).input, recognisedStateId: 1n } };
    } else if (functionName === 'validateCurrentSupport') {
      if (args[0] === 1n) {
        return {
          ok: false,
          data: encodeErrorResult({ abi: requestsSupportAbi, errorName: 'ForeignEvidenceNotLive', args: [7n, 8] }),
        };
      }
      return {
        ok: false,
        data: encodeErrorResult({ abi: requestsSupportAbi, errorName: 'ForeignProofNotRegistered', args: [appId, block1] }),
      };
    }
    return { ok: true, data: encodeFunctionResult({ abi, functionName, result: res }) };
  };

  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        if (method === 'eth_chainId') return '0x7a69';
        if (method === 'eth_getCode') return '0x6000';
        if (method === 'eth_blockNumber') return '0x1';
        if (method === 'eth_getBlockByNumber') {
          const [num] = params as [string];
          return num === '0x0'
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getBlockByHash') {
          const [hash] = params as [Hex];
          return hash === genesis
            ? { number: '0x0', hash: genesis, parentHash: zeroHash, timestamp: '0x0', transactions: [] }
            : { number: '0x1', hash: block1, parentHash: genesis, timestamp: '0x1', transactions: [] };
        }
        if (method === 'eth_getLogs') {
          const [filter] = params as [{ blockHash?: Hex }];
          return filter.blockHash === block1 ? block1Logs : [];
        }
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === multicallAddress.toLowerCase()) {
          const { args } = decodeFunctionData({ abi: multicall3Abi, data });
          const calls = args[0] as readonly { target: Address; allowFailure: boolean; callData: Hex }[];
          const results = calls.map(c => {
            const firstAbi = abis[c.target.toLowerCase()]!;
            if (decodeFunctionData({ abi: firstAbi, data: c.callData }).functionName === 'validateCurrentSupport') {
              multicallSupportCalls += 1;
            }
            const out = handleCall(c.target, c.callData);
            return { success: out.ok, returnData: out.data };
          });
          return encodeFunctionResult({ abi: multicall3Abi, functionName: 'aggregate3', result: results });
        }
        if (to.toLowerCase() === addresses.requests.toLowerCase()) {
          const decoded = decodeFunctionData({ abi: requestsAbi, data });
          if (decoded.functionName === 'validateCurrentSupport') directSupportCalls += 1;
        }
        const out = handleCall(to, data);
        if (!out.ok) throw { code: 3, message: 'execution reverted', data: out.data };
        return out.data;
      },
    }, { retryCount: 0 }),
  });

  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress });
  const service = await buildAvaService({
    client, sdk, confirmations: 1,
    databasePath: resolve(dir, 'service.sqlite'), token,
  });
  try {
    const res = await service.app.inject('/v1/recognitions/1/impact');
    assert.equal(res.statusCode, 200, res.body);
    const report = res.json();
    assert.equal(multicallSupportCalls, 2);
    assert.equal(directSupportCalls, 0, 'impact validateCurrentSupport must decode cross-kernel errors in Multicall3 without fallback eth_call');
    assert.equal(report.downstreamRequests.length, 2);
    for (const req of report.downstreamRequests) {
      assert.equal(req.liveSupportCurrent, false);
      assert.equal(req.supportRejectionCode, 'contract_reverted');
    }
  } finally {
    await service.app.close();
    await rm(dir, { recursive: true, force: true });
  }
});
});
