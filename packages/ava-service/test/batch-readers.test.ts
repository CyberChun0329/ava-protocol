import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  BaseError,
  ContractFunctionRevertedError,
  InternalRpcError,
  createPublicClient,
  custom,
  decodeFunctionData,
  encodeErrorResult,
  encodeFunctionResult,
  parseAbi,
  type Address,
  type Hex,
} from 'viem';
import { AvaReadError, AvaSdk, avaAbis, readContractsCanonicalSettled, readRejection, type CoreAddresses } from '@ava-protocol/sdk';
import { requestsSupportAbi, resolveSettledSupports } from '../src/batch-readers.ts';
import { runLinkedPair } from '../src/concurrency.ts';
import { isRevertError } from '../src/settled-read.ts';
import { WorkQueueCancelledError } from '../src/work-queue.ts';

const MULTICALL3 = '0x000000000000000000000000000000000000cA11' as Address;
const EXECUTION_ADDR = '0x00000000000000000000000000000000000000e1' as Address;
const MULTICALL3_ABI = parseAbi([
  'function aggregate3((address target, bool allowFailure, bytes callData)[] calls) view returns ((bool success, bytes returnData)[] returnData)',
]);

test('requestsSupportAbi decodes AVACrossKernelEvidencePolicy ForeignEvidenceNotLive inside Multicall3 without direct fallback', async () => {
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress: MULTICALL3 });
  const point = { blockHash: `0x${'11'.repeat(32)}` as Hex, requireCanonical: true as const };

  let multicallCalls = 0;
  let directRequestsCalls = 0;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        assert.equal(method, 'eth_call');
        const [{ to, data }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === MULTICALL3.toLowerCase()) {
          multicallCalls += 1;
          const decoded = decodeFunctionData({ abi: MULTICALL3_ABI, data });
          assert.equal(decoded.functionName, 'aggregate3');
          const calls = decoded.args[0];
          assert.equal(calls.length, 2);
          return encodeFunctionResult({
            abi: MULTICALL3_ABI,
            functionName: 'aggregate3',
            result: [
              {
                success: true,
                returnData: encodeFunctionResult({
                  abi: requestsSupportAbi,
                  functionName: 'EXECUTION',
                  result: EXECUTION_ADDR,
                }),
              },
              {
                success: false,
                returnData: encodeErrorResult({
                  abi: requestsSupportAbi,
                  errorName: 'ForeignEvidenceNotLive',
                  args: [7n, 8], // ProofFailureReason.FreshnessExpired
                }),
              },
            ],
          });
        }
        if (to.toLowerCase() === addresses.requests.toLowerCase()) {
          directRequestsCalls += 1;
        }
        throw new Error(`Unexpected eth_call target ${to}`);
      },
    }, { retryCount: 0 }),
  });

  const settled = await readContractsCanonicalSettled(
    client,
    [
      { address: addresses.requests, abi: requestsSupportAbi, functionName: 'EXECUTION' },
      { address: addresses.requests, abi: requestsSupportAbi, functionName: 'validateCurrentSupport', args: [42n] },
    ],
    point,
    sdk.batchOptions,
  );
  const supports = await resolveSettledSupports(client, sdk, [42n], [settled[1]!], point);

  assert.equal(multicallCalls, 1);
  assert.equal(directRequestsCalls, 0);
  assert.deepEqual(supports, [
    { usable: false, reason: 'contract_reverted', errorName: 'ForeignEvidenceNotLive' },
  ]);
});

test('runLinkedPair aborts sibling leg on failure, preserves originating error, and handles pre-aborted signals', async () => {
  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () => runLinkedPair(async () => 1, async () => 2, preAborted.signal),
    WorkQueueCancelledError,
  );

  assert.deepEqual(await runLinkedPair(async () => 'a', async () => 42), ['a', 42]);

  const boom = new Error('second-leg-boom');
  let firstSawAbort = false;
  await assert.rejects(
    () => runLinkedPair(
      legSignal => new Promise<never>((_, reject) => {
        legSignal.addEventListener('abort', () => {
          firstSawAbort = true;
          reject(new WorkQueueCancelledError());
        }, { once: true });
      }),
      async () => {
        await Promise.resolve();
        throw boom;
      },
    ),
    error => error === boom,
  );
  assert.equal(firstSawAbort, true);

  const syncBoom = new Error('sync-boom');
  let secondStarted = false;
  await assert.rejects(
    () => runLinkedPair(
      () => { throw syncBoom; },
      async () => {
        secondStarted = true;
        return 1;
      },
    ),
    error => error === syncBoom,
  );
  assert.equal(secondStarted, false);

  const secondSyncBoom = new Error('second-sync-boom');
  let firstSawSyncAbort = false;
  await assert.rejects(
    () => runLinkedPair(
      legSignal => new Promise<never>((_, reject) => {
        legSignal.addEventListener('abort', () => {
          firstSawSyncAbort = true;
          reject(new WorkQueueCancelledError());
        }, { once: true });
      }),
      () => { throw secondSyncBoom; },
    ),
    error => error === secondSyncBoom,
  );
  assert.equal(firstSawSyncAbort, true);
});

test('resolveSettledSupports retries undecoded multicall reverts directly and fails closed on unverified RPC errors', async () => {
  const addresses = Object.fromEntries(
    Object.keys(avaAbis).map((name, i) => [name, `0x${(i + 1).toString(16).padStart(40, '0')}`]),
  ) as CoreAddresses;
  const sdk = new AvaSdk({ chainId: 31337, addresses }, { multicallAddress: MULTICALL3 });
  const point = { blockHash: `0x${'22'.repeat(32)}` as Hex, requireCanonical: true as const };

  let directMode: 'revert' | 'rpc-error' = 'revert';
  let directCalls = 0;
  const client = createPublicClient({
    cacheTime: 0,
    transport: custom({
      request: async ({ method, params }) => {
        assert.equal(method, 'eth_call');
        const [{ to }] = params as [{ to: Address; data: Hex }];
        if (to.toLowerCase() === addresses.requests.toLowerCase()) {
          directCalls += 1;
          if (directMode === 'revert') {
            throw Object.assign(new Error('execution reverted'), {
              code: 3,
              data: encodeErrorResult({ abi: requestsSupportAbi, errorName: 'ForeignEvidenceNotLive', args: [9n, 8] }),
            });
          }
          throw new Error('upstream timeout');
        }
        throw new Error(`Unexpected eth_call target ${to}`);
      },
    }, { retryCount: 0 }),
  });

  // Construct an undecoded revert without code 3 or ABI revert data so resolveSettledSupports must retry directly.
  const undecodedError = new BaseError('execution reverted', {
    cause: new ContractFunctionRevertedError({
      abi: requestsSupportAbi,
      functionName: 'validateCurrentSupport',
      message: 'execution reverted',
      cause: new InternalRpcError(new Error('missing revert data')),
    }),
  });
  assert.equal(readRejection(undecodedError), undefined);
  assert.equal(isRevertError(undecodedError), true);
  const settled = [{ status: 'failure' as const, error: undecodedError }];

  const resolved = await resolveSettledSupports(client, sdk, [7n], settled, point);
  assert.equal(directCalls, 1);
  assert.deepEqual(resolved, [
    { usable: false, reason: 'contract_reverted', errorName: 'ForeignEvidenceNotLive' },
  ]);

  directMode = 'rpc-error';
  await assert.rejects(
    () => resolveSettledSupports(client, sdk, [7n], settled, point),
    AvaReadError,
  );
  assert.equal(directCalls, 2);
});
